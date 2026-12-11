import { afterEach, describe, it, expect, expectTypeOf, vi } from "vitest";
import { type H3Event, H3, HTTPError } from "h3";

import type {
  JWEAsymmetricPrivateJWK,
  JWK_HMAC,
  JWK_oct,
  JWKSet,
  JWSAlgorithm,
  JWSAsymmetricPublicJWK,
  JWSHeaderParameters,
  KeyManagementAlgorithm,
} from "../src/core/types/index.ts";
import { type KnownJWTErrorCode, JWTError, isJWTError } from "../src/error.ts";
import { generateJWK, generateKey, importKey, importPEM } from "../src/core/jwk/index.ts";
import { rsa } from "./keys.ts";
import { base64UrlParse, base64UrlStringify } from "../src/utils/base64.ts";
import { sign } from "../src/core/jws/index.ts";
import { encrypt } from "../src/core/jwe/index.ts";
import {
  type CookieAttributes,
  type CookieJar,
  type JWESessionKey,
  type JWESessionKeyLookup,
  type JWESessionOctJWK,
  type JWSSessionKey,
  type JWSSessionKeyLookup,
  type SessionConfigChecks,
  type SessionConfigJWE,
  type SessionConfigJWS,
  type OpenedSessionState,
  type ReadonlyConfig,
  type SessionClaims,
  type SessionDefinition,
  type SessionErrorTrigger,
  type SessionDriver,
  type SessionHooksJWE,
  type SessionHooksJWS,
  type SessionManager,
  type SessionJWE,
  type SessionJWS,
  type SessionRoll,
  type SessionSource,
  type SessionTransport,
  type SessionTransportOptions,
  type WebSessionEvent,
  DEFAULT_SESSION_COOKIE,
  assertSessionConfig,
  assertSessionTokenSource,
  assertSessionWritable,
  claimSessionName,
  defineJWESession,
  defineJWSSession,
  defineSessionDriver,
  frozenCopy,
  parseCookie,
  replaceSetCookie,
  resolveSessionTransport,
  serializeCookie,
  sessionTransportOptions,
  webCookieJar,
  webSessionDriver,
} from "../src/session/index.ts";
import { MAX_CHUNK_COUNT } from "../src/session/_internal/chunked-cookie.ts";
import { defaultWebSessionDriver } from "../src/session/_internal/web-driver.ts";

const [jwsKey, jweKey] = await Promise.all([generateJWK("HS256"), generateJWK("A128KW")]);
const nowSeconds = () => Math.floor(Date.now() / 1000);

type Family = "jws" | "jwe";
type Definition = SessionDefinition<Record<string, unknown>>;

interface FamilyCase {
  family: Family;
  define: (config?: Record<string, unknown>) => Definition;
}

const FAMILIES: FamilyCase[] = [
  {
    family: "jws",
    define: (config) => defineJWSSession({ name: "web", key: jwsKey, ...config }),
  },
  {
    family: "jwe",
    define: (config) => defineJWESession({ name: "web", key: jweKey, ...config }),
  },
];

describe("unjwt/session over a Web request", () => {
  it.each(FAMILIES)(
    "$family: writes the cookie with the codec defaults and reads it back",
    async ({ define }) => {
      const session = define();
      const headers = new Headers();
      const written = await session.use({ req: get(), res: { headers } });
      await written.update({ user: "ada" });

      const [line = ""] = headers.getSetCookie();
      expect(line.startsWith(`web=${written.token}`)).toBe(true);
      expect(line).toContain("Path=/");
      expect(line).toContain("Secure");
      expect(line).toContain("SameSite=Lax");
      expect(line.includes("HttpOnly")).toBe(true);

      const read = await session.use({ req: get({ cookie: replay(headers) }) });
      expect(read.id).toBe(written.id);
      expect(read.data).toEqual({ user: "ada" });
    },
  );

  it("names the two families __Host-unjwt-jws and __Host-unjwt-jwe, side by side on one request", async () => {
    const jws = defineJWSSession({ key: jwsKey, sessionHeader: true });
    const jwe = defineJWESession({ key: jweKey, sessionHeader: true });
    const headers = new Headers();
    const event = { req: get(), res: { headers } };
    await (await jws.use(event)).update({ family: "jws" });
    await (await jwe.use(event)).update({ family: "jwe" });

    const names = headers.getSetCookie().map((line) => line.split("=", 1)[0]);
    expect(names).toEqual(["__Host-unjwt-jws", "__Host-unjwt-jwe"]);
    const cookie = replay(headers);
    expect((await jws.use({ req: get({ cookie }) })).data).toEqual({ family: "jws" });
    expect((await jwe.use({ req: get({ cookie }) })).data).toEqual({ family: "jwe" });

    const token = await jws.issue({ via: "header" });
    const read = await jws.use({ req: get({ "x-unjwt-jws-session": token }) });
    expect(read.data).toEqual({ via: "header" });
  });

  it.each(FAMILIES)(
    "$family: cookie.httpOnly false is the explicit opt-out of HttpOnly",
    async ({ define }) => {
      const session = define({ cookie: { httpOnly: false } });
      const headers = new Headers();
      await (await session.use({ req: get(), res: { headers } })).update({ user: "ada" });

      const [line = ""] = headers.getSetCookie();
      expect(line).toContain("Secure");
      expect(line.includes("HttpOnly")).toBe(false);
    },
  );

  it.each(FAMILIES)(
    "$family: replaces its own Set-Cookie line and keeps the others",
    async ({ define }) => {
      const session = define();
      const headers = new Headers();
      headers.append("set-cookie", "theme=dark; Path=/");
      const manager = await session.use({ req: get(), res: { headers } });

      await manager.update({ step: 1 });
      const first = manager.token;
      await manager.update({ step: 2 });

      expect(linesOf(headers, "web")).toEqual([expect.stringContaining(`web=${manager.token}`)]);
      expect(headers.getSetCookie()).toContain("theme=dark; Path=/");

      await manager.clear();
      const [cleared = ""] = linesOf(headers, "web");
      expect(linesOf(headers, "web")).toHaveLength(1);
      expect(cleared).toContain("Max-Age=0");
      expect(cleared).not.toContain(first);
      expect(cleared).not.toContain(String(manager.token));
    },
  );

  it.each(FAMILIES)(
    "$family: chunks a long token over Headers and expires the surplus",
    async ({ define }) => {
      const session = define({ cookie: { chunkMaxLength: 64 } });
      const headers = new Headers();
      const manager = await session.use({ req: get(), res: { headers } });

      await manager.update({ pad: "x".repeat(400) });
      const count = chunkCount(headers);
      expect(count).toBeGreaterThan(2);
      for (let index = 1; index <= count; index++) {
        expect(linesOf(headers, `web.${index}`)).toHaveLength(1);
      }
      const read = await session.use({ req: get({ cookie: replay(headers) }) });
      expect(read.data).toEqual({ pad: "x".repeat(400) });

      await manager.update({ pad: "" });
      const shorter = chunkCount(headers);
      expect(shorter).toBeLessThan(count);
      for (let index = shorter + 1; index <= count; index++) {
        expect(linesOf(headers, `web.${index}`)).toEqual([expect.stringContaining("Max-Age=0")]);
      }
      const reread = await session.use({ req: get({ cookie: replay(headers) }) });
      expect(reread.data).toEqual({ pad: "" });
    },
  );

  it.each(FAMILIES)("$family: is read-only without response headers", async ({ define }) => {
    const session = define();
    const token = await session.issue({ user: "ada" });
    const manager = await session.use({ req: get({ cookie: `web=${token}` }) });

    expect(manager.data).toEqual({ user: "ada" });
    const update = await caught(manager.update({}));
    expect(isJWTError(update, "ERR_SESSION_READONLY_EVENT")).toBe(true);
    expect((update as Error).message).toBe(
      "[unjwt/session] Cannot update session on read-only event.",
    );

    const headerOnly = define({ cookie: false, sessionHeader: true });
    const reissued = await headerOnly.use({ req: get({ "x-web-session": token }) });
    await reissued.update({ user: "grace" });
    expect(reissued.token).toBeTypeOf("string");
    expect(reissued.token).not.toBe(token);
    expect((await headerOnly.open(String(reissued.token))).data).toEqual({ user: "grace" });
  });

  it.each(FAMILIES)(
    "$family: clear() without response headers empties the session for the request",
    async ({ family, define }) => {
      const onClear = vi.fn();
      const lookup = vi.fn(() => (family === "jws" ? jwsKey : jweKey));
      const session = define({
        hooks: {
          onClear,
          onKeyLookup: lookup,
        },
      });
      const request = get({ cookie: `web=${await session.issue({ user: "ada" })}` });
      const manager = await session.use({ req: request });
      const id = manager.id;

      expect(await caught(manager.clear())).toBeUndefined();
      expect(onClear).toHaveBeenCalledOnce();
      expect(onClear.mock.calls[0]?.[0]).toMatchObject({ oldSession: { id } });
      expect(manager.id).toBeUndefined();

      const again = await session.use({ req: request });
      expect(again.id).toBeUndefined();
      expect(again.data).toEqual({});
      expect(lookup).toHaveBeenCalledOnce();
      expect(isJWTError(await caught(again.update({})), "ERR_SESSION_READONLY_EVENT")).toBe(true);
    },
  );

  it.each(FAMILIES)(
    "$family: an onRead hook clears a revoked session without response headers",
    async ({ define }) => {
      const revoked = new Set<string | undefined>();
      const session = define({
        hooks: {
          onRead: async ({ session: current }: { session: SessionManager }) => {
            if (revoked.has(current.id)) await current.clear();
          },
        },
      });
      const token = await session.issue({ user: "ada" });
      revoked.add((await session.open(token)).id);

      const manager = await session.use({ req: get({ cookie: `web=${token}` }) });
      expect(manager.id).toBeUndefined();
      expect(manager.data).toEqual({});
    },
  );

  it.each(FAMILIES)("$family: reads the configured session header", async ({ define }) => {
    const token = await define().issue({ user: "ada" });

    const bearer = define({ cookie: false, sessionHeader: "authorization" });
    const viaBearer = await bearer.use({ req: get({ authorization: `Bearer ${token}` }) });
    expect(viaBearer.data).toEqual({ user: "ada" });

    const named = define({ sessionHeader: true });
    const viaNamed = await named.use({
      req: get({ "x-web-session": token }),
      res: { headers: new Headers() },
    });
    expect(viaNamed.data).toEqual({ user: "ada" });
  });

  it.each(FAMILIES)("$family: keeps the state of each Request apart", async ({ define }) => {
    const session = define();
    const request = get();
    const headers = new Headers();
    const first = await session.use({ req: request, res: { headers } });
    await first.update({ user: "ada" });

    const other = await session.use({ req: get(), res: { headers: new Headers() } });
    expect(other.id).toBeUndefined();

    const again = await session.use({ req: request, res: { headers } });
    expect(again.id).toBe(first.id);
    expect(again.data).toEqual({ user: "ada" });
  });

  it.each(FAMILIES)(
    "$family: keeps the state on the event's context when it has one",
    async ({ define }) => {
      const session = define();
      const context: Record<string, unknown> = {};
      const request = get();
      const headers = new Headers();
      const first = await session.use({ req: request, res: { headers }, context });
      await first.update({ user: "ada" });
      expect(context.unjwt).toBeTypeOf("object");
      expect(context.sessions).toBeUndefined();

      const again = await session.use({ req: request, context });
      expect(again.id).toBe(first.id);

      const elsewhere = await session.use({ req: get(), context });
      expect(elsewhere.id).toBe(first.id);
    },
  );

  it.each(FAMILIES)(
    "$family: reads a bare Request, and a headers-only object with its context",
    async ({ define }) => {
      const session = define();
      const token = await session.issue({ user: "ada" });
      const request = get({ cookie: `web=${token}` });

      const direct = await session.use(request);
      expect(direct.data).toEqual({ user: "ada" });
      expect(isJWTError(await caught(direct.update({})), "ERR_SESSION_READONLY_EVENT")).toBe(true);
      expect((await session.use(request)).id).toBe(direct.id);

      const context: Record<string, unknown> = {};
      const upgrade = { headers: request.headers, url: "/ws", context };
      const atUpgrade = await session.use(upgrade);
      expect(atUpgrade.id).toBe(direct.id);
      const peer = await session.use({ headers: request.headers, context });
      expect(peer.id).toBe(direct.id);
      expect(context.unjwt).toBeTypeOf("object");
    },
  );

  it.each(FAMILIES)(
    "$family: a headers-only request with a res writes, as a WebSocket upgrade returns its headers",
    async ({ family, define }) => {
      const session = define({ maxAge: 3600, rolling: "15m" });
      const issuedAt = nowSeconds() - 20 * 60;
      const old = await foreignToken(family, {
        jti: "old",
        iat: issuedAt,
        exp: issuedAt + 3600,
        user: "ada",
      });
      const headers = new Headers();
      const upgrade = { headers: new Headers({ cookie: `web=${old}` }), url: "/ws", context: {} };
      const rolled = await session.use({ ...upgrade, res: { headers } });
      expect(rolled.data).toEqual({ user: "ada" });
      expect(rolled.token).not.toBe(old);
      expect(linesOf(headers, "web")).toEqual([expect.stringContaining(`web=${rolled.token}`)]);

      await rolled.clear();
      expect(linesOf(headers, "web")).toEqual([expect.stringContaining("Max-Age=0")]);
    },
  );

  it.each(FAMILIES)(
    "$family: reuses an existing context.unjwt object and leaves context.sessions untouched",
    async ({ define }) => {
      const session = define();
      const unjwt: Record<string, unknown> = Object.create(Object.create(null));
      const sessions: Record<string, unknown> = Object.create(Object.create(null));
      sessions.other = { id: "theirs" };
      const context: Record<string, unknown> = { unjwt, sessions };
      const request = get();
      const manager = await session.use({ req: request, res: { headers: new Headers() }, context });
      await manager.update({ user: "ada" });

      expect(context.unjwt).toBe(unjwt);
      expect(Object.keys(unjwt)).not.toHaveLength(0);
      expect(context.sessions).toBe(sessions);
      expect(Object.keys(sessions)).toEqual(["other"]);
      expect(sessions.other).toEqual({ id: "theirs" });

      const again = await session.use({ req: request, context });
      expect(again.id).toBe(manager.id);
    },
  );

  it.each(FAMILIES)(
    "$family: refuses an event with neither a request nor its headers",
    async ({ define }) => {
      const session = define();
      const token = await session.issue({ user: "ada" });

      for (const event of [{}, { token }, { context: {}, res: { headers: new Headers() } }]) {
        const error = await caught(session.use(event as never));
        expect(isJWTError(error, "ERR_SESSION_INVALID")).toBe(true);
        expect((error as Error).message).toContain("neither");
      }
    },
  );

  it.each(FAMILIES)(
    "$family: refuses a runtime event whose req is not a web Request",
    async ({ define }) => {
      const h3v1Like = { req: { headers: { cookie: "web=x" } }, context: {} };
      const error = await caught(define().use(h3v1Like as never));
      expect(isJWTError(error, "ERR_SESSION_INVALID")).toBe(true);
      expect((error as Error).message).toContain('got an event whose "req" is not a web Request');
    },
  );

  it.each(FAMILIES)(
    "$family: refuses a request event with neither req nor headers",
    async ({ define }) => {
      const error = await caught(define().use({ req: undefined } as never));
      expect(isJWTError(error, "ERR_SESSION_INVALID")).toBe(true);
      expect((error as Error).message).toContain(
        'use() got a request event with neither "req" nor "headers".',
      );
    },
  );

  it("refuses a JWS and a JWE under one name on one Request, and allows them on two", async () => {
    const jws = defineJWSSession({ name: "web", key: jwsKey });
    const jwe = defineJWESession({ name: "web", key: jweKey });
    const request = get();
    await jws.use({ req: request });
    const error = await caught(jwe.use({ req: request }));
    expect(isJWTError(error, "ERR_SESSION_CONFIG_INVALID")).toBe(true);
    expect((await jwe.use({ req: get() })).id).toBeUndefined();
  });
});

describe("unjwt/session with res.errHeaders", () => {
  it.each(FAMILIES)(
    "$family: mirrors every cookie write and drop into errHeaders",
    async ({ define }) => {
      const session = define({ cookie: { chunkMaxLength: 64 } });
      const headers = new Headers();
      const errHeaders = new Headers();
      errHeaders.append("set-cookie", "other=1; Path=/");
      errHeaders.append("set-cookie", "web.theme=dark; Path=/");
      const manager = await session.use({ req: get(), res: { headers, errHeaders } });

      await manager.update({ pad: "x".repeat(200) });
      const sessionLines = (target: Headers) =>
        target.getSetCookie().filter((line) => /^web(\.\d+)?=/.test(line));
      expect(chunkCount(headers)).toBeGreaterThan(1);
      expect(sessionLines(errHeaders)).toEqual(sessionLines(headers));

      await manager.update({ pad: "" });
      expect(sessionLines(errHeaders)).toEqual(sessionLines(headers));

      await manager.clear();
      expect(linesOf(errHeaders, "web")).toEqual([expect.stringContaining("Max-Age=0")]);
      expect(sessionLines(errHeaders)).toEqual(sessionLines(headers));
      expect(errHeaders.getSetCookie()).toContain("other=1; Path=/");
      expect(errHeaders.getSetCookie()).toContain("web.theme=dark; Path=/");
    },
  );

  it.each(FAMILIES)(
    "$family: an h3 v2 handler that throws after a write still sends the cookie",
    async ({ define }) => {
      const session = define();
      const app = new H3()
        .post("/login", async (event) => {
          await (await session.use(event)).update({ user: "ada" });
          throw new HTTPError({ status: 418 });
        })
        .post("/logout", async (event) => {
          await (await session.use(event)).clear();
          throw new HTTPError({ status: 401 });
        });

      const login = await app.request("/login", { method: "POST" });
      expect(login.status).toBe(418);
      const [issued = ""] = linesOf(login.headers, "web");
      expect(issued).toMatch(/^web=ey/);

      const logout = await app.request("/logout", {
        method: "POST",
        headers: { cookie: issued.split(";", 1)[0] ?? "" },
      });
      expect(logout.status).toBe(401);
      expect(linesOf(logout.headers, "web")).toEqual([expect.stringContaining("Max-Age=0")]);
    },
  );
});

describe("unjwt/session cache headers", () => {
  const define = (config?: Record<string, unknown>) =>
    defineJWSSession({ name: "web", key: jwsKey, ...config });

  /** A response that already carries `headers`, as the app staged them. */
  const response = (headers: Record<string, string> = {}) => ({ headers: new Headers(headers) });

  describe("Vary", () => {
    it.each(FAMILIES)(
      "$family: lists the cookie on a request without one, and adds no Cache-Control on a read",
      async ({ define: defineFamily }) => {
        const res = response();

        await defineFamily().use({ req: get(), res });

        expect(res.headers.get("vary")).toBe("cookie");
        expect(res.headers.get("cache-control")).toBeNull();
      },
    );

    it("lists the cookie and the session header, whichever the request sends", async () => {
      const session = define({ sessionHeader: true });
      const token = await session.issue({ user: "ada" });
      const withHeader = response();
      const withCookie = response();

      await session.use({ req: get({ "x-web-session": token }), res: withHeader });
      await session.use({ req: get({ cookie: `web=${token}` }), res: withCookie });

      expect(withHeader.headers.get("vary")).toBe("cookie, x-web-session");
      expect(withCookie.headers.get("vary")).toBe("cookie, x-web-session");
    });

    it("lists the session header alone without a cookie", async () => {
      const res = response();

      await define({ cookie: false, sessionHeader: "Authorization" }).use({ req: get(), res });

      expect(res.headers.get("vary")).toBe("authorization");
    });

    it("is declared by token(event) as well", () => {
      const res = response();

      define().token({ req: get(), res });

      expect(res.headers.get("vary")).toBe("cookie");
    });

    it.each([
      {
        label: "adds to the fields already listed",
        vary: "accept-encoding",
        expected: "accept-encoding, cookie",
      },
      {
        label: "keeps a field listed in any case",
        vary: "Accept-Encoding, Cookie",
        expected: "Accept-Encoding, Cookie",
      },
      { label: "collapses a list holding * to a bare *", vary: "accept, *", expected: "*" },
    ])("$label", async ({ vary, expected }) => {
      const res = response({ vary });

      await define().use({ req: get(), res });

      expect(res.headers.get("vary")).toBe(expected);
    });

    it("merges into errHeaders from their own value", async () => {
      const res = {
        headers: new Headers({ vary: "accept" }),
        errHeaders: new Headers({ vary: "origin" }),
      };

      await define().use({ req: get(), res });

      expect(res.headers.get("vary")).toBe("accept, cookie");
      expect(res.errHeaders.get("vary")).toBe("origin, cookie");
    });

    it("leaves a response already sent as it is", async () => {
      const res = response();
      const driver = defineSessionDriver({ ...webSessionDriver(), writable: () => false });

      await defineJWSSession({ name: "web", key: jwsKey }, { driver }).use({ req: get(), res });

      expect(res.headers.get("vary")).toBeNull();
    });
  });

  describe("Cache-Control on a cookie write", () => {
    it.each(FAMILIES)(
      "$family: update(), clear() and a dropped cookie each make the response private",
      async ({ family, define: defineFamily }) => {
        const session = defineFamily({ maxAge: 1 });
        const issued = response();
        const cleared = response();
        const expired = response();

        const manager = await session.use({ req: get(), res: issued });
        await manager.update({ user: "ada" });
        await (
          await session.use({ req: get({ cookie: replay(issued.headers) }), res: cleared })
        ).clear();
        const token = await foreignToken(family, {
          jti: "expired",
          iat: nowSeconds() - 10,
          exp: nowSeconds() - 5,
        });
        await session.use({ req: get({ cookie: `web=${token}` }), res: expired });

        expect(issued.headers.get("cache-control")).toBe("private, no-cache");
        expect(cleared.headers.get("cache-control")).toBe("private, no-cache");
        expect(expired.headers.get("cache-control")).toBe("private, no-cache");
      },
    );

    it("marks a rolled session private", async () => {
      const session = define({ maxAge: 3600, rolling: true });
      const token = await session.issue({ user: "ada" });
      const res = response();

      await session.use({ req: get({ cookie: `web=${token}` }), res });

      expect(linesOf(res.headers, "web")).toHaveLength(1);
      expect(res.headers.get("cache-control")).toBe("private, no-cache");
    });

    it.each([
      {
        label: "drops what lets a shared cache store it",
        current: "public, max-age=60, s-maxage=600",
        expected: "max-age=60, private",
      },
      {
        label: "keeps a no-store",
        current: "no-store, max-age=0",
        expected: "no-store, max-age=0",
      },
      {
        label: "keeps a private in any case",
        current: "Private, max-age=5",
        expected: "Private, max-age=5",
      },
      {
        label: "adds private next to a qualified one",
        current: 'private="x-user", max-age=5',
        expected: 'private="x-user", max-age=5, private',
      },
      {
        label: "splits outside quoted arguments",
        current: 'no-cache="set-cookie, x-user", max-age=5',
        expected: 'no-cache="set-cookie, x-user", max-age=5, private',
      },
      {
        label: "takes a value without a directive as none",
        current: " , ",
        expected: "private, no-cache",
      },
      {
        label: "takes a value with an unterminated quoted string as none",
        current: 'x-tag="a, public, max-age=60',
        expected: "private, no-cache",
      },
    ])("$label", async ({ current, expected }) => {
      const res = response({ "cache-control": current });

      await (await define().use({ req: get(), res })).update({ user: "ada" });

      expect(res.headers.get("cache-control")).toBe(expected);
    });

    it("adds private to CDN-Cache-Control when the response has one", async () => {
      const res = response({
        "cache-control": "max-age=60",
        "cdn-cache-control": "public, max-age=600",
      });
      const bare = response();

      await (await define().use({ req: get(), res })).update({ user: "ada" });
      await (await define().use({ req: get(), res: bare })).update({ user: "ada" });

      expect(res.headers.get("cdn-cache-control")).toBe("max-age=600, private");
      expect(bare.headers.has("cdn-cache-control")).toBe(false);
    });

    it("takes a CDN-Cache-Control member set to ?0 as absent", async () => {
      const res = response({ "cdn-cache-control": "max-age=600, no-store=?0" });

      await (await define().use({ req: get(), res })).update({ user: "ada" });

      expect(res.headers.get("cdn-cache-control")).toBe("max-age=600, no-store=?0, private");
    });

    it("marks a mirrored header session, which writes its cookie, private", async () => {
      const session = define({ sessionHeader: true });
      const token = await session.issue({ user: "ada" });
      const res = response();

      const manager = await session.use({
        req: get({ "cookie": `web=${token}`, "x-web-session": token }),
        res,
      });
      await manager.update({ user: "grace" });

      expect(manager.source).toBe("cookie");
      expect(res.headers.get("cache-control")).toBe("private, no-cache");
    });

    it("leaves Cache-Control unset after an update that fails before the write", async () => {
      const refused = new Error("refused");
      const session = define({ hooks: { onUpdate: () => Promise.reject(refused) } });
      const res = response();

      const manager = await session.use({ req: get(), res });

      await expect(manager.update({ user: "ada" })).rejects.toBe(refused);
      expect(res.headers.has("cache-control")).toBe(false);
      expect(linesOf(res.headers, "web")).toEqual([]);
    });

    it("marks the response before it writes the cookie", async () => {
      const jar = new Headers();
      const failure = new Error("header refused");
      const driver = defineSessionDriver({
        ...webSessionDriver(),
        rewriteHeader: (_event, name) => {
          if (name === "cache-control") throw failure;
        },
      });
      const session = defineJWSSession({ name: "web", key: jwsKey }, { driver });

      const manager = await session.use({ req: get(), res: { headers: jar } });

      await expect(manager.update({ user: "ada" })).rejects.toBe(failure);
      expect(linesOf(jar, "web")).toEqual([]);
    });

    it("lands in errHeaders from their own value", async () => {
      const res = {
        headers: new Headers(),
        errHeaders: new Headers({ "cache-control": "max-age=60" }),
      };

      await (await define().use({ req: get(), res })).update({ user: "ada" });

      expect(res.headers.get("cache-control")).toBe("private, no-cache");
      expect(res.errHeaders.get("cache-control")).toBe("max-age=60, private");
    });
  });

  describe("Cache-Control on a token the caller sends", () => {
    it("makes a header session's update() no-store, and its clear() writes none", async () => {
      const session = define({ sessionHeader: true });
      const token = await session.issue({ user: "ada" });
      const updated = response({ "cache-control": "public, max-age=60" });
      const cleared = response();

      await (
        await session.use({ req: get({ "x-web-session": token }), res: updated })
      ).update({ user: "grace" });
      await (await session.use({ req: get({ "x-web-session": token }), res: cleared })).clear();

      expect(updated.headers.get("cache-control")).toBe("max-age=60, no-store");
      expect(cleared.headers.has("cache-control")).toBe(false);
    });

    it("marks nothing for a token in hand, even with a request event for its hooks", async () => {
      const session = define();
      const token = await session.issue({ user: "ada" });
      const headers = new Headers();

      const manager = await session.useToken(token, { event: { req: get(), res: { headers } } });
      await manager.update({ user: "grace" });

      expect([...headers]).toEqual([]);
    });

    it("lands no-store in errHeaders and CDN-Cache-Control", async () => {
      const session = define({ sessionHeader: true });
      const token = await session.issue({ user: "ada" });
      const res = {
        headers: new Headers({ "cdn-cache-control": "max-age=600" }),
        errHeaders: new Headers({ "cache-control": "private" }),
      };

      await (
        await session.use({ req: get({ "x-web-session": token }), res })
      ).update({
        user: "grace",
      });

      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("cdn-cache-control")).toBe("max-age=600, no-store");
      expect(res.errHeaders.get("cache-control")).toBe("private, no-store");
    });

    it("marks nothing once the response was sent", async () => {
      const session = defineJWSSession(
        { name: "web", key: jwsKey, sessionHeader: true },
        { driver: defineSessionDriver({ ...webSessionDriver(), writable: () => false }) },
      );
      const token = await session.issue({ user: "ada" });
      const res = response();

      await (
        await session.use({ req: get({ "x-web-session": token }), res })
      ).update({
        user: "grace",
      });

      expect([...res.headers]).toEqual([]);
    });
  });

  it("reaches an h3 v2 response, on a read and on a thrown error", async () => {
    const session = define();
    const app = new H3()
      .get("/me", async (event) => (await session.use(event)).data)
      .post("/login", async (event) => {
        await (await session.use(event)).update({ user: "ada" });
        throw new HTTPError({ status: 418 });
      });

    const read = await app.request("/me");
    const login = await app.request("/login", { method: "POST" });

    expect(read.headers.get("vary")).toBe("cookie");
    expect(read.headers.get("cache-control")).toBeNull();
    expect(login.status).toBe(418);
    expect(login.headers.get("vary")).toBe("cookie");
    expect(login.headers.get("cache-control")).toBe("private, no-cache");
  });
});

describe("unjwt/session token sources", () => {
  it.each(FAMILIES)(
    "$family: a session header the request presents wins over the cookie",
    async ({ define }) => {
      const session = define({ sessionHeader: true });
      const fromCookie = await session.issue({ who: "cookie" });
      const fromHeader = await session.issue({ who: "header" });

      const manager = await session.use({
        req: get({ "cookie": `web=${fromCookie}`, "x-web-session": `Bearer ${fromHeader}` }),
        res: { headers: new Headers() },
      });
      expect(manager.data).toEqual({ who: "header" });
      expect(manager.token).toBe(fromHeader);
    },
  );

  it.each(FAMILIES)(
    "$family: a malformed session header is a token failure that leaves the cookie alone",
    async ({ define }) => {
      const onError = vi.fn();
      const onRead = vi.fn();
      const session = define({ sessionHeader: true, hooks: { onError, onRead } });
      const fromCookie = await session.issue({ who: "cookie" });
      const headers = new Headers();
      const event = {
        req: get({ "cookie": `web=${fromCookie}`, "x-web-session": "Basic dXNlcjpwYXNz" }),
        res: { headers },
      };

      const manager = await session.use(event);
      expect(manager.id).toBeUndefined();
      expect(manager.data).toEqual({});
      expect(manager.token).toBeUndefined();
      expect(session.token(event)).toBeUndefined();
      expect(onRead).not.toHaveBeenCalled();
      expect(onError).toHaveBeenCalledOnce();
      const [{ error }] = onError.mock.calls[0] as [{ error: unknown }];
      expect(isJWTError(error, "ERR_SESSION_TOKEN_INVALID")).toBe(true);
      expect(headers.getSetCookie()).toEqual([]);
    },
  );

  it.each(FAMILIES)(
    "$family: rolling reissues a cookie session and leaves a header session as sent",
    async ({ family, define }) => {
      const onUpdate = vi.fn();
      const session = define({
        maxAge: 3600,
        rolling: true,
        sessionHeader: true,
        hooks: { onUpdate },
      });
      const iat = nowSeconds() - 30 * 60;
      const old = await foreignToken(family, { jti: "old", iat, exp: iat + 3600, who: "ada" });

      const headers = new Headers();
      const fromHeader = await session.use({
        req: get({ "x-web-session": old }),
        res: { headers },
      });
      expect(fromHeader.id).toBe("old");
      expect(fromHeader.token).toBe(old);
      expect(onUpdate).not.toHaveBeenCalled();
      expect(headers.getSetCookie()).toEqual([]);

      const fromCookie = await session.use({
        req: get({ cookie: `web=${old}` }),
        res: { headers },
      });
      expect(fromCookie.id).not.toBe("old");
      expect(fromCookie.data).toEqual({ who: "ada" });
      expect(onUpdate).toHaveBeenCalledOnce();
      expect(onUpdate.mock.calls[0]?.[0]).toMatchObject({ trigger: "rolling" });
      expect(linesOf(headers, "web")).toEqual([expect.stringContaining(`web=${fromCookie.token}`)]);
    },
  );

  it.each(FAMILIES)(
    "$family: update() and clear() on a header session write no cookie",
    async ({ define }) => {
      const onClear = vi.fn();
      const session = define({ sessionHeader: true, hooks: { onClear } });
      const fromCookie = await session.issue({ who: "cookie" });
      const fromHeader = await session.issue({ who: "header" });
      const headers = new Headers();
      const event = {
        req: get({ "cookie": `web=${fromCookie}`, "x-web-session": fromHeader }),
        res: { headers },
      };

      const manager = await session.use(event);
      await manager.update({ who: "updated" });
      expect(manager.token).not.toBe(fromHeader);
      expect(session.token(event)).toBe(manager.token);
      expect((await session.open(String(manager.token))).data).toEqual({ who: "updated" });
      expect(headers.getSetCookie()).toEqual([]);

      await manager.clear();
      expect(manager.id).toBeUndefined();
      expect(manager.data).toEqual({});
      expect(manager.token).toBeUndefined();
      expect(session.token(event)).toBeUndefined();
      expect(onClear).toHaveBeenCalledOnce();
      expect(headers.getSetCookie()).toEqual([]);
    },
  );

  it.each(["jws", "jwe"] as const)(
    "%s: a header session updates and clears after the response was sent, and the client keeps its token",
    async (family) => {
      const driver = { ...defaultWebSessionDriver, writable: () => false };
      const config = { name: "web", sessionHeader: true };
      const session =
        family === "jws"
          ? defineJWSSession({ ...config, key: jwsKey }, { driver })
          : defineJWESession({ ...config, key: jweKey }, { driver });
      const fromHeader = await session.issue({ who: "header" });
      const headers = new Headers();

      const manager = await session.use({
        req: get({ "x-web-session": fromHeader }),
        res: { headers },
      });
      await manager.update({ who: "updated" });
      expect(manager.token).not.toBe(fromHeader);
      await manager.clear();
      expect(manager.token).toBeUndefined();
      expect(headers.getSetCookie()).toEqual([]);

      const next = await session.use({ req: get({ "x-web-session": fromHeader }) });
      expect(next.data).toEqual({ who: "header" });
    },
  );

  it.each(FAMILIES)(
    "$family: a header session updates without response headers",
    async ({ define }) => {
      const session = define({ sessionHeader: true });
      const fromHeader = await session.issue({ who: "header" });

      const manager = await session.use({ req: get({ "x-web-session": fromHeader }) });
      await manager.update({ who: "updated" });
      expect((await session.open(String(manager.token))).data).toEqual({ who: "updated" });
    },
  );

  it.each(FAMILIES)(
    "$family: with sessionHeader unset a session with cookies reads only its cookie",
    async ({ define }) => {
      const session = define();
      const fromCookie = await session.issue({ who: "cookie" });
      const fromHeader = await session.issue({ who: "header" });
      const event = { req: get({ "cookie": `web=${fromCookie}`, "x-web-session": fromHeader }) };

      expect((await session.use(event)).data).toEqual({ who: "cookie" });
      expect(session.token(event)).toBe(fromCookie);
      expect(
        (await define().use({ req: get({ "x-web-session": fromHeader }) })).id,
      ).toBeUndefined();
    },
  );

  it.each(FAMILIES)(
    "$family: without the session header the cookie is read",
    async ({ define }) => {
      const session = define({ sessionHeader: true });
      const fromCookie = await session.issue({ who: "cookie" });

      const manager = await session.use({ req: get({ cookie: `web=${fromCookie}` }) });
      expect(manager.data).toEqual({ who: "cookie" });
    },
  );
});

describe("unjwt/session decides the token source once per request", () => {
  const SOURCES = [
    {
      label: "the header alone",
      event: { req: get({ "x-web-session": "abc" }) },
      config: { sessionHeader: true },
      source: "header",
    },
    {
      label: "the cookie alone",
      event: { req: get({ cookie: "web=abc" }) },
      config: { sessionHeader: true },
      source: "cookie",
    },
    {
      label: "the header and the cookie holding the same token",
      event: { req: get({ "cookie": "web=abc", "x-web-session": "Bearer abc" }) },
      config: { sessionHeader: true },
      source: "cookie",
    },
    {
      label: "the header and a chunked cookie holding the same token",
      event: {
        req: get({ "cookie": "web=__chunked__2; web.1=ab; web.2=c", "x-web-session": "abc" }),
      },
      config: { sessionHeader: true },
      source: "cookie",
    },
    {
      label: "the header and a cookie holding another token",
      event: { req: get({ "cookie": "web=abc", "x-web-session": "abd" }) },
      config: { sessionHeader: true },
      source: "header",
    },
    {
      label: "a malformed header and a cookie",
      event: { req: get({ "cookie": "web=abc", "x-web-session": "Basic abc" }) },
      config: { sessionHeader: true },
      source: "header",
    },
    {
      label: "the header and the same token with cookies off",
      event: { req: get({ "cookie": "web=abc", "x-web-session": "abc" }) },
      config: { sessionHeader: true, cookie: false },
      source: "header",
    },
    {
      label: "the header with sessionHeader unset",
      event: { req: get({ "cookie": "web=abc", "x-web-session": "abd" }) },
      config: {},
      source: "cookie",
    },
  ] as const;

  it.each(SOURCES)("$label: $source", ({ event, config, source }) => {
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      event,
      transportOptions(config),
    );
    expect(transport.source).toBe(source);
  });

  it.each(FAMILIES)(
    "$family: a header holding the cookie's token is a cookie session",
    async ({ define }) => {
      const session = define({ sessionHeader: true });
      const token = await session.issue({ who: "both" });
      const headers = new Headers();
      const manager = await session.use({
        req: get({ "cookie": `web=${token}`, "x-web-session": token }),
        res: { headers },
      });
      expect(manager.data).toEqual({ who: "both" });

      await manager.update({ who: "updated" });
      const [line = ""] = linesOf(headers, "web");
      expect(line.startsWith(`web=${manager.token}`)).toBe(true);
    },
  );

  it.each(FAMILIES)(
    "$family: a header holding the chunked cookie's token is a cookie session",
    async ({ define }) => {
      const session = define({ sessionHeader: true, cookie: { chunkMaxLength: 64 } });
      const signIn = new Headers();
      const signedIn = await session.use({ req: get(), res: { headers: signIn } });
      await signedIn.update({ who: "chunked" });
      expect(chunkCount(signIn)).toBeGreaterThan(1);

      const headers = new Headers();
      const manager = await session.use({
        req: get({ "cookie": replay(signIn), "x-web-session": String(signedIn.token) }),
        res: { headers },
      });
      expect(manager.data).toEqual({ who: "chunked" });
      await manager.update({ who: "updated" });
      expect(chunkCount(headers)).toBeGreaterThan(1);
    },
  );

  it.each(FAMILIES)(
    "$family: a bad token in both the header and the cookie drops the cookie",
    async ({ define }) => {
      const onError = vi.fn();
      const session = define({ sessionHeader: true, hooks: { onError } });
      const headers = new Headers();
      const manager = await session.use({
        req: get({ "cookie": "web=garbage", "x-web-session": "garbage" }),
        res: { headers },
      });
      expect(manager.id).toBeUndefined();
      expect(onError).toHaveBeenCalledOnce();
      expect(linesOf(headers, "web")).toEqual([expect.stringContaining("Max-Age=0")]);
    },
  );

  it.each(FAMILIES)(
    "$family: a header holding another token leaves the cookie untouched",
    async ({ define }) => {
      const session = define({ sessionHeader: true });
      const fromCookie = await session.issue({ who: "cookie" });
      const fromHeader = await session.issue({ who: "header" });
      const headers = new Headers();
      const event = {
        req: get({ "cookie": `web=${fromCookie}`, "x-web-session": fromHeader }),
        res: { headers },
      };

      const manager = await session.use(event);
      expect(manager.data).toEqual({ who: "header" });
      await manager.update({ who: "updated" });
      expect(headers.getSetCookie()).toEqual([]);
    },
  );

  it.each(FAMILIES)(
    "$family: a header token that fails to open does not fall back to the cookie",
    async ({ define }) => {
      const onError = vi.fn();
      const onRead = vi.fn();
      const session = define({ sessionHeader: true, hooks: { onError, onRead } });
      const fromCookie = await session.issue({ who: "cookie" });
      const headers = new Headers();
      const event = {
        req: get({ "cookie": `web=${fromCookie}`, "x-web-session": "garbage" }),
        res: { headers },
      };

      const manager = await session.use(event);
      expect(manager.id).toBeUndefined();
      expect(manager.data).toEqual({});
      expect(session.token(event)).toBe("garbage");
      expect(onRead).not.toHaveBeenCalled();
      expect(onError).toHaveBeenCalledOnce();
      expect(headers.getSetCookie()).toEqual([]);
    },
  );
});

describe("unjwt/session reports the token source", () => {
  const SOURCES = [
    {
      source: "cookie",
      label: "a cookie",
      read: (session: Definition, token: string) =>
        session.use({
          req: get({ cookie: `web=${token}` }),
          res: { headers: new Headers() },
        }),
    },
    {
      source: "cookie",
      label: "a header holding the cookie's token",
      read: (session: Definition, token: string) =>
        session.use({
          req: get({ "cookie": `web=${token}`, "x-web-session": token }),
          res: { headers: new Headers() },
        }),
    },
    {
      source: "header",
      label: "a header",
      read: (session: Definition, token: string) =>
        session.use({
          req: get({ "x-web-session": token }),
          res: { headers: new Headers() },
        }),
    },
    {
      source: "token",
      label: "a token in hand",
      read: (session: Definition, token: string) => session.useToken(token),
    },
  ] as const;
  const cases = FAMILIES.flatMap((family) => SOURCES.map((entry) => ({ ...family, ...entry })));

  it.each(cases)(
    "$family, $label: the manager, onRead, onUpdate and onClear see $source",
    async ({ define, read, source }) => {
      const onRead = vi.fn();
      const onUpdate = vi.fn();
      const onClear = vi.fn();
      const session = define({ sessionHeader: true, hooks: { onRead, onUpdate, onClear } });
      const manager = await read(session, await session.issue({ user: "ada" }));

      expect(manager.source).toBe(source);
      expect(onRead.mock.calls[0]?.[0].session.source).toBe(source);

      await manager.update({ user: "grace" });
      expect(manager.source).toBe(source);
      expect(onUpdate.mock.calls[0]?.[0].session.source).toBe(source);
      expect(onUpdate.mock.calls[0]?.[0].oldSession).toMatchObject({
        source,
        data: { user: "ada" },
      });

      await manager.clear();
      expect(manager.source).toBe(source);
      expect(onClear.mock.calls[0]?.[0].oldSession).toMatchObject({
        source,
        data: { user: "grace" },
      });
    },
  );

  it.each(cases)(
    "$family, $label: onExpire and onError see $source",
    async ({ family, define, read, source }) => {
      const onExpire = vi.fn();
      const onError = vi.fn();
      const session = define({ sessionHeader: true, hooks: { onExpire, onError } });
      const expired = await foreignToken(family, {
        jti: "gone",
        iat: nowSeconds() - 120,
        exp: nowSeconds() - 60,
      });

      await read(session, expired);
      expect(onExpire.mock.calls[0]?.[0].session).toMatchObject({ id: "gone", source });

      await read(session, "garbage");
      expect(onError.mock.calls[0]?.[0].session.source).toBe(source);
    },
  );

  it.each(FAMILIES)("$family: open() reports a token in hand", async ({ define }) => {
    const session = define();
    expect((await session.open(await session.issue())).source).toBe("token");
  });

  it("types the source on the manager, the state and every hook", () => {
    expectTypeOf<SessionManager["source"]>().toEqualTypeOf<SessionSource>();
    expectTypeOf<SessionJWS["source"]>().toEqualTypeOf<SessionSource>();
    expectTypeOf<SessionJWE["source"]>().toEqualTypeOf<SessionSource>();
    expectTypeOf<
      OpenedSessionState<SessionClaims, undefined>["source"]
    >().toEqualTypeOf<SessionSource>();
    expectTypeOf<SessionSource>().toEqualTypeOf<"cookie" | "header" | "token">();
    defineJWSSession({
      key: jwsKey,
      hooks: {
        onRead: ({ session }) => {
          expectTypeOf(session.source).toEqualTypeOf<SessionSource>();
        },
        onUpdate: ({ session, oldSession }) => {
          expectTypeOf(session.source).toEqualTypeOf<SessionSource>();
          expectTypeOf(oldSession.source).toEqualTypeOf<SessionSource>();
        },
        onClear: ({ oldSession }) => {
          expectTypeOf(oldSession?.source).toEqualTypeOf<SessionSource | undefined>();
        },
        onExpire: ({ session }) => {
          expectTypeOf(session.source).toEqualTypeOf<SessionSource>();
        },
        onError: ({ session }) => {
          expectTypeOf(session.source).toEqualTypeOf<SessionSource>();
        },
      },
    });
  });
});

describe("unjwt/session bounds a token by maxAge", () => {
  const HOUR = 3600;
  const DAY = 24 * HOUR;

  it.each(FAMILIES)(
    "$family: a token past iat + maxAge is expired whatever its exp",
    async ({ family, define }) => {
      const onExpire = vi.fn();
      const onRead = vi.fn();
      const session = define({ maxAge: "1h", hooks: { onExpire, onRead } });
      const iat = nowSeconds() - 2 * HOUR;
      const token = await foreignToken(family, { jti: "long", iat, exp: iat + 10 * DAY });
      const headers = new Headers();

      const manager = await session.use({ req: get({ cookie: `web=${token}` }), res: { headers } });

      expect(manager.id).toBeUndefined();
      expect(manager.data).toEqual({});
      expect(onRead).not.toHaveBeenCalled();
      expect(onExpire).toHaveBeenCalledOnce();
      const [{ session: expired, error }] = onExpire.mock.calls[0] as [
        { session: { id: string; createdAt: number; expiresAt: number }; error: unknown },
      ];
      expect(expired).toMatchObject({ id: "long", createdAt: iat * 1000 });
      expect(expired.expiresAt).toBe((iat + HOUR) * 1000);
      expect(isJWTError(error, "ERR_JWT_EXPIRED")).toBe(true);
      expect(linesOf(headers, "web")).toEqual([expect.stringContaining("Max-Age=0")]);

      const opened = await caught(session.open(token));
      expect(isJWTError(opened, "ERR_JWT_EXPIRED")).toBe(true);
    },
  );

  it.each(FAMILIES)(
    "$family: a token within maxAge ends at iat + maxAge, not at its exp",
    async ({ family, define }) => {
      const session = define({ maxAge: "1h" });
      const iat = nowSeconds() - 30 * 60;
      const token = await foreignToken(family, {
        jti: "long",
        iat,
        exp: iat + 10 * DAY,
        user: "ada",
      });

      const manager = await session.use({ req: get({ cookie: `web=${token}` }) });
      expect(manager.id).toBe("long");
      expect(manager.data).toEqual({ user: "ada" });
      expect(manager.expiresAt).toBe((iat + HOUR) * 1000);
      expect((await session.open(token)).expiresAt).toBe((iat + HOUR) * 1000);
    },
  );

  it.each(FAMILIES)(
    "$family: a reissue under rolling writes the cookie from the fresh lifetime",
    async ({ family, define }) => {
      const session = define({ maxAge: "1h", rolling: true });
      const iat = nowSeconds() - 30 * 60;
      const token = await foreignToken(family, { jti: "long", iat, exp: iat + 10 * DAY });
      const headers = new Headers();

      const manager = await session.use({ req: get({ cookie: `web=${token}` }), res: { headers } });
      const expiresAt = Number(manager.expiresAt);
      expect(manager.id).not.toBe("long");
      expect(expiresAt - manager.createdAt).toBe(HOUR * 1000);
      const [line = ""] = linesOf(headers, "web");
      expect(line).toContain(`Expires=${new Date(expiresAt).toUTCString()}`);
    },
  );

  describe("at the instant it expires", () => {
    afterEach(() => {
      vi.useRealTimers();
    });

    it.each(FAMILIES)("$family: a session is expired when expiresAt is now", async ({ define }) => {
      vi.useFakeTimers({ toFake: ["Date"], now: Date.UTC(2030, 0, 1) });
      const onExpire = vi.fn();
      const session = define({ maxAge: 60, hooks: { onExpire } });
      const headers = new Headers();
      const event = { req: get(), res: { headers } };
      const issued = await session.use(event);
      await issued.update({ user: "ada" });
      const expiresAt = Number(issued.expiresAt);

      vi.setSystemTime(expiresAt - 1);
      expect((await session.use(event)).id).toBe(issued.id);
      expect(onExpire).not.toHaveBeenCalled();

      vi.setSystemTime(expiresAt);
      const expired = await session.use(event);
      expect(expired.id).toBeUndefined();
      expect(isJWTError(expired.error, "ERR_JWT_EXPIRED")).toBe(true);
      expect(onExpire).toHaveBeenCalledOnce();
      expect(linesOf(headers, "web").at(-1)).toContain("Max-Age=0");
    });
  });

  it.each(FAMILIES)(
    "$family: without maxAge the token's exp alone decides",
    async ({ family, define }) => {
      const session = define();
      const iat = nowSeconds() - 2 * HOUR;
      const token = await foreignToken(family, { jti: "long", iat, exp: iat + 10 * DAY });

      const manager = await session.use({ req: get({ cookie: `web=${token}` }) });
      expect(manager.id).toBe("long");
      expect(manager.expiresAt).toBe((iat + 10 * DAY) * 1000);
    },
  );
});

describe("unjwt/session with a token in hand", () => {
  const CONFIGS = [
    { label: "token only", config: { cookie: false, sessionHeader: false } },
    { label: "cookie", config: {} },
  ];
  const cases = FAMILIES.flatMap((family) =>
    CONFIGS.map(({ label, config }) => ({ ...family, label, config })),
  );

  it.each(cases)("$family, $label: reads, re-mints and clears", async ({ define, config }) => {
    const onRead = vi.fn();
    const session = define({ ...config, hooks: { onRead } });
    const token = await session.issue({ user: "ada" });

    const manager = await session.useToken(token);
    expect(manager.source).toBe("token");
    expect(manager.data).toEqual({ user: "ada" });
    expect(manager.token).toBe(token);
    expect(onRead).toHaveBeenCalledOnce();
    expect(onRead.mock.calls[0]?.[0].event).toBeUndefined();

    await manager.update({ user: "grace" });
    expect(manager.token).not.toBe(token);
    expect((await session.open(String(manager.token))).data).toEqual({ user: "grace" });

    await manager.clear();
    expect(manager.id).toBeUndefined();
    expect(manager.token).toBeUndefined();
  });

  it.each(cases)(
    "$family, $label: hands the event to the hooks and reads nothing from it",
    async ({ define, config }) => {
      const onRead = vi.fn();
      const onUpdate = vi.fn();
      const session = define({ ...config, hooks: { onRead, onUpdate } });
      const [token, other] = await Promise.all([
        session.issue({ user: "ada" }),
        session.issue({ user: "grace" }),
      ]);
      const headers = new Headers();
      const event = {
        req: get({ "cookie": `web=${other}`, "x-web-session": other }),
        res: { headers },
      };

      const manager = await session.useToken(token, { event });
      await manager.update({ user: "lin" });

      expect(manager.data).toEqual({ user: "lin" });
      expect(onRead.mock.calls[0]?.[0].event).toBe(event);
      expect(onUpdate.mock.calls[0]?.[0].event).toBe(event);
      expect([...headers]).toEqual([]);
    },
  );

  it.each(FAMILIES)(
    "$family: leaves the session of the event's request as it was",
    async ({ define }) => {
      const session = define();
      const [token, other] = await Promise.all([
        session.issue({ user: "ada" }),
        session.issue({ user: "grace" }),
      ]);
      const event = { req: get({ cookie: `web=${other}` }), res: { headers: new Headers() } };

      await (await session.useToken(token, { event })).update({ user: "lin" });

      expect((await session.use(event)).data).toEqual({ user: "grace" });
    },
  );

  it.each(FAMILIES)("$family: each call has a state of its own", async ({ define }) => {
    const onRead = vi.fn();
    const session = define({ hooks: { onRead } });
    const token = await session.issue({ user: "ada" });

    const first = await session.useToken(token);
    await first.update({ user: "grace" });
    const second = await session.useToken(token);

    expect(second.data).toEqual({ user: "ada" });
    expect(onRead).toHaveBeenCalledTimes(2);
  });

  it.each(cases)("$family, $label: no token is an empty session", async ({ define, config }) => {
    const manager = await define(config).useToken(undefined);
    expect(manager.id).toBeUndefined();
    expect(manager.token).toBeUndefined();
    await manager.update({ user: "ada" });
    expect(manager.token).toBeTypeOf("string");
  });

  it.each(cases)(
    "$family, $label: never rolls a token in hand",
    async ({ family, define, config }) => {
      const onUpdate = vi.fn();
      const session = define({ ...config, maxAge: 3600, rolling: true, hooks: { onUpdate } });
      const iat = nowSeconds() - 30 * 60;
      const old = await foreignToken(family, { jti: "old", iat, exp: iat + 3600, user: "ada" });
      const manager = await session.useToken(old);

      expect(onUpdate).not.toHaveBeenCalled();
      expect(manager.id).toBe("old");
      expect(manager.token).toBe(old);
      expect(manager.data).toEqual({ user: "ada" });
    },
  );

  it.each(cases)(
    "$family, $label: reports an expired token to onExpire and garbage to onError",
    async ({ family, define, config }) => {
      const onExpire = vi.fn();
      const onError = vi.fn();
      const session = define({ ...config, hooks: { onExpire, onError } });

      const expired = await foreignToken(family, {
        jti: "gone",
        iat: nowSeconds() - 120,
        exp: nowSeconds() - 60,
      });
      const afterExpiry = await session.useToken(expired);
      expect(afterExpiry.id).toBeUndefined();
      expect(onExpire).toHaveBeenCalledOnce();
      expect(onExpire.mock.calls[0]?.[0]).toMatchObject({
        session: { id: "gone", token: expired },
      });

      const afterGarbage = await session.useToken("garbage");
      expect(afterGarbage.id).toBeUndefined();
      expect(onError).toHaveBeenCalledOnce();
      expect(isJWTError(onError.mock.calls[0]?.[0]?.error, "ERR_SESSION_TOKEN_INVALID")).toBe(true);
    },
  );
});

describe("defineSessionDriver", () => {
  interface PlainEvent {
    locals: Record<string, unknown>;
    headers: Record<string, string>;
    cookies: Map<string, string>;
  }

  const plainDriver = defineSessionDriver<PlainEvent>({
    prefix: "[plain]",
    state: (event) => event.locals,
    header: (event, name) =>
      name === "cookie"
        ? [...event.cookies].map(([cookie, value]) => `${cookie}=${value}`).join("; ")
        : event.headers[name],
    cookies: (event): CookieJar => ({
      write: (name, value, attrs) => {
        if (attrs.maxAge === 0) event.cookies.delete(name);
        else event.cookies.set(name, value);
      },
    }),
    rewriteHeader: () => {},
  });

  const plain = (cookies = new Map<string, string>()): PlainEvent => ({
    locals: {},
    headers: {},
    cookies,
  });

  it.each(["jws", "jwe"] as const)("%s: reads and writes through the driver", async (family) => {
    const onRead = vi.fn();
    const session =
      family === "jws"
        ? defineJWSSession({ key: jwsKey, hooks: { onRead } }, { driver: plainDriver })
        : defineJWESession({ key: jweKey, hooks: { onRead } }, { driver: plainDriver });
    const cookies = new Map<string, string>();

    const written = await session.use(plain(cookies));
    await written.update({ user: "ada" });
    expect(cookies.get(`__Host-unjwt-${family}`)).toBe(written.token);

    const event = plain(cookies);
    const read = await session.use(event);
    expect(read.data).toEqual({ user: "ada" });
    expect(onRead).toHaveBeenCalledOnce();
    expect(onRead.mock.calls[0]?.[0]?.event).toBe(event);

    await read.clear();
    expect(cookies.has(`__Host-unjwt-${family}`)).toBe(false);
  });

  it("types the event from the driver, and as WebSessionEvent without one", () => {
    expectTypeOf(plainDriver).toEqualTypeOf<SessionDriver<PlainEvent>>();

    const custom = defineJWSSession(
      {
        key: jwsKey,
        hooks: {
          onRead: ({ event }) => {
            expectTypeOf(event).toEqualTypeOf<PlainEvent | undefined>();
          },
        },
      },
      { driver: plainDriver },
    );
    expectTypeOf(custom.use).parameter(0).toEqualTypeOf<PlainEvent>();
    expectTypeOf(custom.useToken).parameter(1).toEqualTypeOf<{ event?: PlainEvent } | undefined>();

    const web = defineJWESession({
      key: jweKey,
      hooks: {
        onRead: ({ event }) => {
          expectTypeOf(event).toEqualTypeOf<WebSessionEvent | undefined>();
        },
      },
    });
    expectTypeOf(web.use).parameter(0).toEqualTypeOf<WebSessionEvent>();
  });
});

describe("unjwt/session types", () => {
  it("carries the data and maxAge generics to the manager", () => {
    const session = defineJWESession<{ userId: string }, "7D">({ key: jweKey, maxAge: "7D" });
    expectTypeOf(session.useToken(undefined)).toEqualTypeOf<
      Promise<SessionManager<{ userId: string }, "7D">>
    >();
  });

  it("narrows use() and the hooks to a framework's event through the third generic", () => {
    interface FrameworkEvent {
      req: Request;
      res: { headers: Headers; errHeaders: Headers };
      context: Record<string, unknown>;
    }
    const narrowed = defineJWESession<{ user: string }, "1h", FrameworkEvent>({
      key: jweKey,
      maxAge: "1h",
      hooks: {
        onUpdate: ({ event }) => {
          expectTypeOf(event).toEqualTypeOf<FrameworkEvent | undefined>();
        },
      },
    });
    expectTypeOf(narrowed.use).parameter(0).toEqualTypeOf<FrameworkEvent>();
    // @ts-expect-error a bare Request is no longer accepted once narrowed
    void narrowed.use(new Request("http://localhost/"));
  });

  it("hands onUpdate the session state with an id and a token on both families", () => {
    defineJWSSession<SessionClaims, 3600>({
      key: jwsKey,
      maxAge: 3600,
      hooks: {
        onUpdate: ({ session, oldSession }) => {
          expectTypeOf(session).toEqualTypeOf<
            SessionJWS<SessionClaims, 3600> & { id: string; token: string }
          >();
          expectTypeOf(session).toExtend<typeof oldSession>();
          expectTypeOf(session).not.toHaveProperty("update");
          expectTypeOf(session).not.toHaveProperty("clear");
          expectTypeOf(session.id).toEqualTypeOf<string>();
          expectTypeOf(session.token).toEqualTypeOf<string>();
        },
      },
    });
    defineJWESession<SessionClaims, 3600>({
      key: jweKey,
      maxAge: 3600,
      hooks: {
        onUpdate: ({ session, oldSession }) => {
          expectTypeOf(session).toEqualTypeOf<
            SessionJWE<SessionClaims, 3600> & { id: string; token: string }
          >();
          expectTypeOf(session).toExtend<typeof oldSession>();
          expectTypeOf(session).not.toHaveProperty("update");
          expectTypeOf(session).not.toHaveProperty("clear");
          expectTypeOf(session.id).toEqualTypeOf<string>();
          expectTypeOf(session.token).toEqualTypeOf<string>();
        },
      },
    });
  });

  it("hands onRead a read-only roll with a due flag and a detachable skip on both families", () => {
    expectTypeOf<SessionRoll>().toEqualTypeOf<{
      readonly due: boolean;
      readonly skip: () => void;
    }>();
    defineJWSSession({
      key: jwsKey,
      hooks: {
        onRead: ({ roll, roll: { due, skip } }) => {
          expectTypeOf(roll).toEqualTypeOf<SessionRoll>();
          expectTypeOf(due).toEqualTypeOf<boolean>();
          expectTypeOf(skip).toEqualTypeOf<() => void>();
          // @ts-expect-error due is read-only
          roll.due = false;
        },
      },
    });
    defineJWESession({
      key: jweKey,
      hooks: {
        onRead: ({ roll, roll: { due, skip } }) => {
          expectTypeOf(roll).toEqualTypeOf<SessionRoll>();
          expectTypeOf(due).toEqualTypeOf<boolean>();
          expectTypeOf(skip).toEqualTypeOf<() => void>();
        },
      },
    });
  });

  it("hands onError a copy of the session, and an oldSession only when an update or a roll fails, on both families", () => {
    expectTypeOf<SessionErrorTrigger>().toEqualTypeOf<"read" | "update" | "rolling">();
    defineJWSSession<SessionClaims, 3600>({
      key: jwsKey,
      maxAge: 3600,
      hooks: {
        onError: (args) => {
          expectTypeOf(args.trigger).toEqualTypeOf<SessionErrorTrigger>();
          expectTypeOf(args.session).toExtend<SessionJWS<SessionClaims, 3600>>();
          expectTypeOf(args.session).not.toHaveProperty("update");
          expectTypeOf(args.session).not.toHaveProperty("clear");
          // @ts-expect-error oldSession is undefined on a read
          void args.oldSession.id;
          if (args.trigger === "read") {
            expectTypeOf(args.oldSession).toEqualTypeOf<undefined>();
            expectTypeOf(args.session).toEqualTypeOf<SessionJWS<SessionClaims, 3600>>();
          } else {
            expectTypeOf(args.trigger).toEqualTypeOf<"update" | "rolling">();
            expectTypeOf(args.oldSession).toEqualTypeOf<SessionJWS<SessionClaims, 3600>>();
            expectTypeOf(args.session.id).toEqualTypeOf<string>();
          }
        },
      },
    });
    defineJWESession<SessionClaims, 3600>({
      key: jweKey,
      maxAge: 3600,
      hooks: {
        onError: (args) => {
          expectTypeOf(args.trigger).toEqualTypeOf<SessionErrorTrigger>();
          expectTypeOf(args.session).toExtend<SessionJWE<SessionClaims, 3600>>();
          expectTypeOf(args.session).not.toHaveProperty("update");
          expectTypeOf(args.session).not.toHaveProperty("clear");
          // @ts-expect-error oldSession is undefined on a read
          void args.oldSession.id;
          if (args.trigger === "read") {
            expectTypeOf(args.oldSession).toEqualTypeOf<undefined>();
            expectTypeOf(args.session).toEqualTypeOf<SessionJWE<SessionClaims, 3600>>();
          } else {
            expectTypeOf(args.trigger).toEqualTypeOf<"update" | "rolling">();
            expectTypeOf(args.oldSession).toEqualTypeOf<SessionJWE<SessionClaims, 3600>>();
            expectTypeOf(args.session.id).toEqualTypeOf<string>();
          }
        },
      },
    });
  });

  it("takes a request event by its Request or its Headers, never a token or an empty object", () => {
    expectTypeOf<{ req: Request }>().toExtend<WebSessionEvent>();
    expectTypeOf<{ headers: Headers }>().toExtend<WebSessionEvent>();
    expectTypeOf<{ req: Request; headers: Headers }>().toExtend<WebSessionEvent>();
    expectTypeOf<Request>().toExtend<WebSessionEvent>();
    expectTypeOf<{ res: { headers: Headers } }>().not.toExtend<WebSessionEvent>();
    expectTypeOf<{
      req: Request;
      res: { headers: Headers; errHeaders: Headers };
    }>().toExtend<WebSessionEvent>();
    expectTypeOf<H3Event>().toExtend<WebSessionEvent>();
    expectTypeOf<{ token: string }>().not.toExtend<WebSessionEvent>();
    expectTypeOf<{}>().not.toExtend<WebSessionEvent>();
  });

  it("hands the hooks a config that refuses assignment at every level, its parts passing on as typed", () => {
    const takesJWSKey = (key: JWSSessionKey) => key;
    const takesJWSAlgorithms = (algorithms: JWSAlgorithm[]) => algorithms;
    const takesJWSConfig = (config: SessionConfigJWS<SessionClaims, 3600>) => config;
    defineJWSSession<SessionClaims, 3600>({
      name: "typed",
      key: jwsKey,
      maxAge: 3600,
      cookie: { secure: false },
      jws: { verifyOptions: { algorithms: ["HS256"] } },
      hooks: {
        onRead: ({ config }) => {
          // @ts-expect-error the config a hook receives is read-only
          config.maxAge = 3600;
          // @ts-expect-error the config a hook receives is read-only
          delete config.rolling;
          if (config.cookie) {
            // @ts-expect-error nested options are read-only too
            config.cookie.secure = true;
          }
          if (config.jws?.verifyOptions) {
            // @ts-expect-error nested options are read-only too
            config.jws.verifyOptions.algorithms = ["HS384"];
          }
          if (config.hooks) {
            // @ts-expect-error hooks are read-only too
            config.hooks.onRead = undefined;
          }
          takesJWSKey(config.key);
          takesJWSAlgorithms(config.jws?.verifyOptions?.algorithms ?? []);
          takesJWSConfig(config);
          expectTypeOf(config.jws?.verifyOptions?.algorithms).toEqualTypeOf<
            JWSAlgorithm[] | undefined
          >();
          expectTypeOf(config.generateId).toEqualTypeOf<(() => string) | undefined>();
        },
        onKeyLookup: ({ config }) => {
          // @ts-expect-error the config a key lookup receives is read-only
          config.key = jwsKey;
          return takesJWSKey(config.key) === jwsKey ? jwsKey : undefined;
        },
      },
    });

    type HeldKey = Parameters<NonNullable<SessionHooksJWS["onRead"]>>[0]["config"]["key"];
    type HeldPublicList = Extract<
      Extract<HeldKey, { privateKey: unknown }>["publicKey"],
      readonly unknown[]
    >;
    expectTypeOf<HeldPublicList>().toExtend<JWSAsymmetricPublicJWK[]>();
    void ((list: HeldPublicList) => {
      // @ts-expect-error JWKs inside a list are read-only too
      list[0].alg = "RS384";
      list.push(list[0]);
    });

    const takesJWEKey = (key: JWESessionKey) => key;
    const takesJWEAlgorithms = (algorithms: KeyManagementAlgorithm[]) => algorithms;
    const takesJWEConfig = (config: SessionConfigJWE<SessionClaims, 3600>) => config;
    defineJWESession<SessionClaims, 3600>({
      key: jweKey,
      maxAge: 3600,
      jwe: { decryptOptions: { algorithms: ["A128KW"] } },
      hooks: {
        onUpdate: ({ config }) => {
          // @ts-expect-error the config a hook receives is read-only
          config.maxAge = 3600;
          if (config.jwe?.decryptOptions) {
            // @ts-expect-error nested options are read-only too
            config.jwe.decryptOptions.algorithms = [];
          }
          if ("keys" in config.key) {
            // @ts-expect-error JWKs inside a JWK Set are read-only too
            config.key.keys[0].k = "";
          }
          takesJWEKey(config.key);
          takesJWEAlgorithms(config.jwe?.decryptOptions?.algorithms ?? []);
          takesJWEConfig(config);
        },
        onKeyLookup: ({ config }) => {
          // @ts-expect-error the config a key lookup receives is read-only
          config.jwe = undefined;
          return takesJWEKey(config.key) === jweKey ? jweKey : undefined;
        },
      },
    });
  });

  it("takes an HMAC JWK, a CryptoKey or a pair as a JWS session key", () => {
    expectTypeOf<typeof jwsKey>().toExtend<JWSSessionKey>();
    expectTypeOf<CryptoKey>().toExtend<JWSSessionKey>();
    expectTypeOf<{ privateKey: CryptoKey; publicKey: CryptoKey }>().toExtend<JWSSessionKey>();
    expectTypeOf<typeof jweKey>().not.toExtend<JWSSessionKey>();
  });
});

describe("unjwt/session checks its config when defined", () => {
  type Code = "ERR_SESSION_CONFIG_INVALID" | "ERR_SESSION_KEY_INVALID" | "ERR_INVALID_OPTION";
  const refusals: {
    label: string;
    config: Record<string, unknown>;
    code: Code;
    message: string;
  }[] = [
    {
      label: "rolling without a maxAge",
      config: { rolling: true },
      code: "ERR_SESSION_CONFIG_INVALID",
      message: '"rolling" needs a "maxAge" to extend.',
    },
    {
      label: "rolling not shorter than maxAge",
      config: { maxAge: 60, rolling: "1m" },
      code: "ERR_SESSION_CONFIG_INVALID",
      message: '"rolling" must be shorter than "maxAge".',
    },
    {
      label: "rolling neither true nor a duration",
      config: { maxAge: 60, rolling: false },
      code: "ERR_INVALID_OPTION",
      message: '"rolling" must be true or a duration.',
    },
    {
      label: "a name that is not a cookie name",
      config: { name: "bad name" },
      code: "ERR_SESSION_CONFIG_INVALID",
      message: 'Session "name" must be a valid cookie name',
    },
    {
      label: "a name spelling a chunk cookie",
      config: { name: "web.1" },
      code: "ERR_SESSION_CONFIG_INVALID",
      message: "cannot end in a dot and digits",
    },
    {
      label: "a sessionHeader that is not a header name",
      config: { sessionHeader: "x session" },
      code: "ERR_SESSION_CONFIG_INVALID",
      message: 'Session "sessionHeader" must be true, false or a header name',
    },
    {
      label: "a __Host- name with a Domain",
      config: { name: "__Host-web", cookie: { domain: "example.com" } },
      code: "ERR_SESSION_CONFIG_INVALID",
      message: 'a "__Host-" cookie must be Secure, with Path=/ and no Domain',
    },
    {
      label: "a missing key",
      config: { key: undefined },
      code: "ERR_SESSION_KEY_INVALID",
      message: 'Session "key" is required.',
    },
    {
      label: "a password string as key",
      config: { key: "secret" },
      code: "ERR_SESSION_KEY_INVALID",
      message: 'Session "key" cannot be a string',
    },
  ];

  it.each(FAMILIES.flatMap((family) => refusals.map((refusal) => ({ ...family, ...refusal }))))(
    "$family: refuses $label",
    ({ define, config, code, message }) => {
      const error = thrown(() => define(config));
      expect(isJWTError(error, code)).toBe(true);
      expect((error as Error).message).toContain(message);
    },
  );

  it("refuses a JWS key pair whose halves are not what they are named", async () => {
    const [{ publicKey }, ecdsa, hmac] = await Promise.all([
      generateJWK("RS256"),
      generateKey("ES256"),
      generateKey("HS256"),
    ]);
    const signer =
      '[unjwt/session] Invalid JWS session key: "privateKey" must be a private JWK or a private CryptoKey.';
    const verifier =
      '[unjwt/session] Invalid JWS session key: "publicKey" must be a public JWK, a non-empty list or JWK Set of them, or a public CryptoKey.';
    const halves = [
      { key: { privateKey: publicKey, publicKey }, message: signer },
      { key: { privateKey: ecdsa.publicKey, publicKey: ecdsa.publicKey }, message: signer },
      { key: { privateKey: hmac, publicKey: hmac }, message: signer },
      { key: { privateKey: ecdsa.privateKey, publicKey: ecdsa.privateKey }, message: verifier },
      { key: { privateKey: ecdsa.privateKey, publicKey: [] }, message: verifier },
    ];
    for (const { key, message } of halves) {
      expect(refusedWith(() => defineJWSSession({ key: key as never }))).toEqual({
        code: "ERR_SESSION_KEY_INVALID",
        message,
      });
    }
  });

  it.each(FAMILIES)(
    "$family: defines a key that fails only on import, and throws on use",
    async ({ family, define }) => {
      const key =
        family === "jws"
          ? { kty: "oct", k: "!!!not-base64url!!!", alg: "HS256" }
          : { kty: "oct", k: "A".repeat(27), alg: "A128KW" };
      const session = define({ key });
      const errors = [
        await caught(session.use({ req: get(), res: { headers: new Headers() } })),
        await caught(session.issue({ user: "ada" })),
      ];
      for (const error of errors) expect(isJWTError(error, "ERR_SESSION_KEY_INVALID")).toBe(true);
    },
  );

  it.each(FAMILIES)(
    "$family: defines a session without a token source, refused per request",
    async ({ define }) => {
      const session = define({ cookie: false, sessionHeader: false });
      const error = await caught(session.use({ req: get() }));
      expect(isJWTError(error, "ERR_SESSION_CONFIG_INVALID")).toBe(true);
      expect((await session.open(await session.issue({ user: "ada" }))).data).toEqual({
        user: "ada",
      });
    },
  );

  it.each(FAMILIES)(
    "$family: a valid rolling session defines, reads and rolls as before",
    async ({ define }) => {
      const session = define({ maxAge: 60, rolling: true });
      const token = await session.issue({ user: "ada" });
      const headers = new Headers();
      const manager = await session.use({ req: get({ cookie: `web=${token}` }), res: { headers } });
      expect(manager.data).toEqual({ user: "ada" });
      expect(headers.getSetCookie().some((line) => line.startsWith("web="))).toBe(true);
    },
  );
});

describe("JWE session keys", () => {
  const asymmetric = (error: unknown) =>
    isJWTError(error, "ERR_SESSION_KEY_INVALID") &&
    error.message.includes("an asymmetric key seals with its public half") &&
    error.message.includes("defineJWSSession");

  const defined = (key: unknown) =>
    thrown(() => defineJWESession({ name: "web", key: key as JWESessionKey }));

  it("refuses a key pair, a lone private or public JWK and a non-secret CryptoKey at definition", async () => {
    const [jwkPair, cryptoPair] = await Promise.all([
      generateJWK("RSA-OAEP-256"),
      generateKey("RSA-OAEP-256"),
    ]);
    const pem = await importPEM(rsa.pem.pkcs8, "RSA-OAEP-256", { pemType: "pkcs8" });
    const refused = [
      jwkPair,
      { privateKey: jwkPair.privateKey },
      jwkPair.privateKey,
      jwkPair.publicKey,
      cryptoPair,
      { privateKey: cryptoPair.privateKey },
      cryptoPair.publicKey,
      pem,
    ];

    for (const key of refused) expect(asymmetric(defined(key))).toBe(true);
  });

  it("never opens a token sealed with the public half of a former pair", async () => {
    const { publicKey } = await generateJWK("RSA-OAEP-256");
    const onError = vi.fn();
    const session = defineJWESession({ name: "web", key: jweKey, hooks: { onError } });
    const forged = await encrypt({ jti: "forged", iat: nowSeconds(), user: "mallory" }, publicKey, {
      protectedHeader: { typ: "session+jwt" },
    });

    const manager = await session.use({ req: get({ cookie: `web=${forged}` }) });
    expect(manager.id).toBeUndefined();
    expect(manager.data).toEqual({});
    expect(onError).toHaveBeenCalledOnce();
    await expect(session.open(forged)).rejects.toSatisfy((error) =>
      isJWTError(error, "ERR_SESSION_TOKEN_INVALID"),
    );
  });

  it("types: an oct JWK or a secret CryptoKey, never a pair", () => {
    expectTypeOf<JWESessionKey>().toEqualTypeOf<
      JWESessionOctJWK | CryptoKey | JWKSet<JWESessionOctJWK[]>
    >();
    expectTypeOf<typeof jweKey>().toExtend<JWESessionKey>();
    expectTypeOf<{ privateKey: JWEAsymmetricPrivateJWK }>().not.toExtend<JWESessionKey>();
    expectTypeOf<{ privateKey: CryptoKey; publicKey: CryptoKey }>().not.toExtend<JWESessionKey>();
    expectTypeOf<JWEAsymmetricPrivateJWK>().not.toExtend<JWESessionKey>();
  });
});

function get(headers: Record<string, string> = {}): Request {
  return new Request("http://localhost/", { headers });
}

/** The `Cookie` header a browser sends back after a response with these `Set-Cookie` lines. */
function replay(headers: Headers): string {
  return headers
    .getSetCookie()
    .filter((line) => !/max-age=0/i.test(line))
    .map((line) => line.split(";", 1)[0])
    .join("; ");
}

/** The transport options of a session called `web`, its cookie without attributes unless `cookie` is `false`. */
function transportOptions(config: {
  sessionHeader?: boolean | string;
  cookie?: false;
}): SessionTransportOptions {
  const { sessionHeader, cookie } = config;
  return { name: "web", sessionHeader, cookie: cookie === false ? false : { attrs: {} } };
}

function linesOf(headers: Headers, name: string): string[] {
  return headers.getSetCookie().filter((line) => line.startsWith(`${name}=`));
}

function chunkCount(headers: Headers): number {
  const [line = ""] = linesOf(headers, "web");
  const match = /^web=__chunked__(\d+)/.exec(line);
  return match ? Number(match[1]) : 0;
}

async function caught(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  return undefined;
}

/** A session-shaped token sealed with the session key, minted outside the session. */
function foreignToken(family: Family, claims: Record<string, unknown>): Promise<string> {
  const options = { protectedHeader: { typ: "session+jwt" } };
  return family === "jws" ? sign(claims, jwsKey, options) : encrypt(claims, jweKey, options);
}

describe("a session read that fails", () => {
  const throwing = (error: unknown) => () => {
    throw error;
  };
  const expiredCookie = (headers: Headers) =>
    linesOf(headers, "web").filter((line) => /max-age=0/i.test(line));

  it.each(FAMILIES)(
    "$family: a lookup that throws an Error reports ERR_SESSION_READ_FAILED and keeps the cookie",
    async ({ define }) => {
      const boom = new Error("vault unreachable");
      const onError = vi.fn();
      const session = define({ hooks: { onKeyLookup: throwing(boom), onError } });
      const token = await define().issue({ user: "ada" });
      const headers = new Headers();
      const event = { req: get({ cookie: `web=${token}` }), res: { headers } };

      const manager = await session.use(event);
      expect(manager.id).toBeUndefined();
      expect(manager.data).toEqual({});
      expect(manager.token).toBeUndefined();
      expect(manager.source).toBe("cookie");
      expect(session.token(event)).toBe(token);
      expect(onError).toHaveBeenCalledOnce();
      const [{ error }] = onError.mock.calls[0] as [{ error: Error }];
      expect(error).toMatchObject({
        code: "ERR_SESSION_READ_FAILED",
        message: "[unjwt/session] Session could not be read: vault unreachable",
      });
      expect(error.cause).toBe(boom);
      expect(headers.getSetCookie()).toEqual([]);
    },
  );

  it.each(
    FAMILIES.flatMap((family) =>
      (["ERR_JWK_KEY_NOT_FOUND", "ERR_JWT_EXPIRED"] as const).map((code) => ({ ...family, code })),
    ),
  )(
    "$family: a lookup that throws a $code JWTError is a read failure that keeps the cookie",
    async ({ define, code }) => {
      const fromHook = new JWTError("thrown by the hook", code);
      const onError = vi.fn();
      const onExpire = vi.fn();
      const session = define({ hooks: { onKeyLookup: throwing(fromHook), onError, onExpire } });
      const token = await define().issue({ user: "ada" });
      const headers = new Headers();

      const manager = await session.use({ req: get({ cookie: `web=${token}` }), res: { headers } });
      expect(manager.id).toBeUndefined();
      expect(onExpire).not.toHaveBeenCalled();
      expect(onError).toHaveBeenCalledOnce();
      const [{ error }] = onError.mock.calls[0] as [{ error: Error }];
      expect(error).toMatchObject({
        code: "ERR_SESSION_READ_FAILED",
        message: "[unjwt/session] Session could not be read: thrown by the hook",
      });
      expect(error.cause).toBe(fromHook);
      expect(headers.getSetCookie()).toEqual([]);
    },
  );

  it.each(FAMILIES)(
    "$family: a lookup that returns undefined fails the token and expires the cookie",
    async ({ define }) => {
      const onError = vi.fn();
      const session = define({ hooks: { onKeyLookup: () => undefined, onError } });
      const token = await define().issue({ user: "ada" });
      const headers = new Headers();

      const manager = await session.use({ req: get({ cookie: `web=${token}` }), res: { headers } });
      expect(manager.id).toBeUndefined();
      const [{ error }] = onError.mock.calls[0] as [{ error: Error }];
      expect(isJWTError(error, "ERR_SESSION_TOKEN_INVALID")).toBe(true);
      expect(isJWTError(error.cause, "ERR_JWK_KEY_NOT_FOUND")).toBe(true);
      expect(expiredCookie(headers)).toHaveLength(1);
    },
  );

  it.each(FAMILIES)(
    "$family: a token that fails its signature or typ check, or expires, still expires the cookie",
    async ({ family, define }) => {
      const onError = vi.fn();
      const onExpire = vi.fn();
      const session = define({ hooks: { onError, onExpire } });
      const token = await session.issue({ user: "ada" });
      const other = await session.issue({ user: "eve" });
      const tampered = [...token.split(".").slice(0, -1), other.split(".").at(-1)].join(".");
      const claims = { jti: "s", iat: nowSeconds() - 60 };
      const untyped =
        family === "jws"
          ? await sign(claims, jwsKey, { protectedHeader: { typ: "JWT" } })
          : await encrypt(claims, jweKey, { protectedHeader: { typ: "JWT" } });
      const expired = await foreignToken(family, { ...claims, exp: nowSeconds() - 10 });

      for (const sent of [tampered, untyped, expired]) {
        const headers = new Headers();
        const manager = await session.use({
          req: get({ cookie: `web=${sent}` }),
          res: { headers },
        });
        expect(manager.id).toBeUndefined();
        expect(expiredCookie(headers)).toHaveLength(1);
      }
      expect(onError).toHaveBeenCalledTimes(2);
      for (const [{ error }] of onError.mock.calls as [{ error: unknown }][]) {
        expect(isJWTError(error, "ERR_SESSION_TOKEN_INVALID")).toBe(true);
      }
      expect(onExpire).toHaveBeenCalledOnce();
    },
  );

  const unusableLookups = (family: Family) =>
    family === "jws"
      ? [
          {
            label: "an oct key for an ES256 token",
            setup: async () => ({ key: await generateJWK("ES256"), onKeyLookup: () => jwsKey }),
          },
          {
            label: "a key with an undecodable k",
            setup: async () => ({ onKeyLookup: () => ({ ...jwsKey, k: "!!!" }) }),
          },
        ]
      : [
          {
            label: "an EC key for an A128KW token",
            setup: async () => {
              const { publicKey } = await generateJWK("ES256");
              return { onKeyLookup: () => publicKey };
            },
          },
          {
            label: "a key with an undecodable k",
            setup: async () => ({ onKeyLookup: () => ({ ...jweKey, k: "!!!" }) }),
          },
        ];

  it.each(
    FAMILIES.flatMap((family) =>
      unusableLookups(family.family).map((lookup) => ({ ...family, ...lookup })),
    ),
  )(
    "$family: a lookup that returns $label is a read failure that keeps the cookie",
    async ({ define, setup }) => {
      const onError = vi.fn();
      const { onKeyLookup, ...config } = await setup();
      const session = define({ ...config, hooks: { onKeyLookup, onError } });
      const token = await session.issue({ user: "ada" });
      const headers = new Headers();

      const manager = await session.use({ req: get({ cookie: `web=${token}` }), res: { headers } });
      expect(manager.id).toBeUndefined();
      expect(onError).toHaveBeenCalledOnce();
      const [{ error }] = onError.mock.calls[0] as [{ error: Error }];
      expect(error).toMatchObject({
        code: "ERR_SESSION_READ_FAILED",
        cause: { code: "ERR_JWK_INVALID" },
      });
      expect(headers.getSetCookie()).toEqual([]);
      await expect(session.open(token)).rejects.toMatchObject({
        code: "ERR_SESSION_READ_FAILED",
        cause: { code: "ERR_JWK_INVALID" },
      });
    },
  );

  it.each(FAMILIES)(
    "$family: a token whose alg is outside the allowlist fails with a lookup set and expires the cookie",
    async ({ family, define }) => {
      const onError = vi.fn();
      const claims = { jti: "forged", iat: nowSeconds() - 60 };
      const options = { protectedHeader: { typ: "session+jwt" } };
      const [ecdsa, wrap] = await Promise.all([generateJWK("ES256"), generateJWK("A256KW")]);
      const forged =
        family === "jws"
          ? await sign(claims, ecdsa.privateKey, options)
          : await encrypt(claims, wrap, options);
      const returned = family === "jws" ? ecdsa.publicKey : wrap;
      const session = define({ hooks: { onKeyLookup: () => returned, onError } });
      const headers = new Headers();

      const manager = await session.use({
        req: get({ cookie: `web=${forged}` }),
        res: { headers },
      });
      expect(manager.id).toBeUndefined();
      const [{ error }] = onError.mock.calls[0] as [{ error: Error }];
      expect(error).toMatchObject({
        code: "ERR_SESSION_TOKEN_INVALID",
        cause: { code: family === "jws" ? "ERR_JWS_ALG_NOT_ALLOWED" : "ERR_JWE_ALG_NOT_ALLOWED" },
      });
      expect(expiredCookie(headers)).toHaveLength(1);
    },
  );

  it.each(FAMILIES)(
    "$family: without a lookup a configured key that cannot be used throws from use()",
    async ({ family, define }) => {
      const onError = vi.fn();
      const key =
        family === "jws"
          ? { kty: "oct", k: "!!!not-base64url!!!", alg: "HS256" }
          : { kty: "oct", k: "A".repeat(27), alg: "A128KW" };
      const session = define({ key, hooks: { onError } });
      const token = await define().issue({ user: "ada" });
      const headers = new Headers();

      const error = await caught(
        session.use({ req: get({ cookie: `web=${token}` }), res: { headers } }),
      );
      expect(isJWTError(error, "ERR_SESSION_KEY_INVALID")).toBe(true);
      expect(onError).not.toHaveBeenCalled();
      expect(headers.getSetCookie()).toEqual([]);
    },
  );

  it.each(FAMILIES)(
    "$family: clear() on the session use() returns in onError on a read failure expires the cookie",
    async ({ define }) => {
      const session: Definition = define({
        hooks: {
          onKeyLookup: throwing(new Error("boom")),
          onError: async ({ event }: { event: WebSessionEvent }) => {
            await (await session.use(event)).clear();
          },
        },
      });
      const token = await define().issue({ user: "ada" });
      const headers = new Headers();

      await session.use({ req: get({ cookie: `web=${token}` }), res: { headers } });
      expect(expiredCookie(headers)).toHaveLength(1);
    },
  );

  it.each(FAMILIES)(
    "$family: a read failure on a request without a response throws nothing",
    async ({ define }) => {
      const onError = vi.fn();
      const session = define({ hooks: { onKeyLookup: throwing(new Error("boom")), onError } });
      const token = await define().issue({ user: "ada" });

      const manager = await session.use({ req: get({ cookie: `web=${token}` }) });
      expect(manager.id).toBeUndefined();
      expect(onError).toHaveBeenCalledOnce();
      const [{ error }] = onError.mock.calls[0] as [{ error: unknown }];
      expect(isJWTError(error, "ERR_SESSION_READ_FAILED")).toBe(true);
    },
  );
});

describe("the definition's token and the manager's token", () => {
  const SOURCES = [
    {
      source: "cookie",
      config: {},
      event: (token?: string) => ({
        req: get(token ? { cookie: `web=${token}` } : {}),
        res: { headers: new Headers() },
      }),
    },
    {
      source: "header",
      config: { sessionHeader: true },
      event: (token?: string) => ({
        req: get(token ? { "x-web-session": token } : {}),
        res: { headers: new Headers() },
      }),
    },
  ] as const;
  const cases = FAMILIES.flatMap((family) => SOURCES.map((source) => ({ ...family, ...source })));
  const failing = () => {
    throw new Error("vault unreachable");
  };

  it.each(cases)(
    "$family, $source: a token that fails its checks is the definition's, not the manager's",
    async ({ define, config, event: eventOf }) => {
      const session = define(config);
      const event = eventOf("garbage");

      const manager = await session.use(event);
      expect(manager.token).toBeUndefined();
      expect(session.token(event)).toBe("garbage");
    },
  );

  it.each(cases)(
    "$family, $source: a read that fails leaves the definition's token as sent",
    async ({ define, config, event: eventOf }) => {
      const session = define({ ...config, hooks: { onKeyLookup: failing } });
      const token = await define().issue({ user: "ada" });
      const event = eventOf(token);

      const manager = await session.use(event);
      expect(manager.token).toBeUndefined();
      expect(session.token(event)).toBe(token);
    },
  );

  it.each(cases)(
    "$family, $source: no token is undefined on both",
    async ({ define, config, event: eventOf }) => {
      const session = define(config);
      const event = eventOf();

      expect(session.token(event)).toBeUndefined();
      const manager = await session.use(event);
      expect(manager.token).toBeUndefined();
      expect(session.token(event)).toBeUndefined();
    },
  );

  it.each(cases)(
    "$family, $source: update() sets both to the new token and clear() empties both",
    async ({ define, config, event: eventOf }) => {
      const session = define(config);
      const sent = await session.issue({ user: "ada" });
      const event = eventOf(sent);

      const manager = await session.use(event);
      expect(manager.token).toBe(sent);
      expect(session.token(event)).toBe(sent);

      await manager.update({ user: "grace" });
      expect(manager.token).not.toBe(sent);
      expect(session.token(event)).toBe(manager.token);

      await manager.clear();
      expect(manager.token).toBeUndefined();
      expect(session.token(event)).toBeUndefined();
    },
  );
});

describe("the manager remembers how the read ended", () => {
  const SOURCES = [
    {
      source: "cookie",
      config: {},
      event: (token?: string) => ({
        req: get(token ? { cookie: `web=${token}` } : {}),
        res: { headers: new Headers() },
      }),
    },
    {
      source: "header",
      config: { sessionHeader: true },
      event: (token?: string) => ({
        req: get(token ? { "x-web-session": token } : {}),
        res: { headers: new Headers() },
      }),
    },
  ] as const;
  const cases = FAMILIES.flatMap((family) => SOURCES.map((source) => ({ ...family, ...source })));

  const FAILURES = [
    {
      label: "an expired token",
      code: "ERR_JWT_EXPIRED",
      hook: "onExpire",
      hooks: {},
      token: (family: Family) =>
        foreignToken(family, { jti: "gone", iat: nowSeconds() - 120, exp: nowSeconds() - 60 }),
    },
    {
      label: "a token that fails its signature or decryption",
      code: "ERR_SESSION_TOKEN_INVALID",
      hook: "onError",
      hooks: {},
      token: async (family: Family) => {
        const [token, other] = await Promise.all([
          foreignToken(family, { jti: "a", iat: nowSeconds() }),
          foreignToken(family, { jti: "b", iat: nowSeconds() }),
        ]);
        return [...token.split(".").slice(0, -1), other.split(".").at(-1)].join(".");
      },
    },
    {
      label: "a key lookup that throws",
      code: "ERR_SESSION_READ_FAILED",
      hook: "onError",
      hooks: {
        onKeyLookup: () => {
          throw new Error("vault unreachable");
        },
      },
      token: (family: Family) => foreignToken(family, { jti: "s", iat: nowSeconds() }),
    },
  ] as const;
  const failing = cases.flatMap((entry) => FAILURES.map((failure) => ({ ...entry, failure })));

  it.each(cases)(
    "$family, $source: no token leaves error and id undefined",
    async ({ define, config, event }) => {
      const manager = await define(config).use(event());
      expect(manager.error).toBeUndefined();
      expect(manager.id).toBeUndefined();
    },
  );

  it.each(cases)(
    "$family, $source: a token that opens leaves error undefined",
    async ({ define, config, event }) => {
      const session = define(config);
      const manager = await session.use(event(await session.issue({ user: "ada" })));
      expect(manager.id).toBeDefined();
      expect(manager.error).toBeUndefined();
    },
  );

  it.each(failing)(
    "$family, $source, $failure.label: error is $failure.code, the object $failure.hook received, on every use()",
    async ({ family, define, config, event: eventOf, failure }) => {
      const onExpire = vi.fn();
      const onError = vi.fn();
      const session = define({ ...config, hooks: { ...failure.hooks, onExpire, onError } });
      const event = eventOf(await failure.token(family));

      const manager = await session.use(event);
      const hook = failure.hook === "onExpire" ? onExpire : onError;
      expect(hook).toHaveBeenCalledOnce();
      expect(manager.id).toBeUndefined();
      expect(manager.error?.code).toBe(failure.code);
      expect(manager.error).toBe(hook.mock.calls[0]?.[0].error);

      const again = await session.use(event);
      expect(again.error).toBe(manager.error);
      expect(hook).toHaveBeenCalledOnce();
    },
  );

  it.each(failing)(
    "$family, $source, $failure.label: update() leaves error undefined and onUpdate's oldSession carries it",
    async ({ family, define, config, event: eventOf, failure }) => {
      const onUpdate = vi.fn();
      const session = define({ ...config, hooks: { ...failure.hooks, onUpdate } });

      const manager = await session.use(eventOf(await failure.token(family)));
      const { error } = manager;
      expect(error?.code).toBe(failure.code);

      await manager.update({ user: "grace" });
      expect(manager.error).toBeUndefined();
      expect(onUpdate.mock.calls[0]?.[0].oldSession.error).toBe(error);
    },
  );

  it.each(failing)(
    "$family, $source, $failure.label: clear() leaves error undefined and onClear's oldSession carries it",
    async ({ family, define, config, event: eventOf, failure }) => {
      const onClear = vi.fn();
      const session = define({ ...config, hooks: { ...failure.hooks, onClear } });

      const manager = await session.use(eventOf(await failure.token(family)));
      const { error } = manager;
      expect(error?.code).toBe(failure.code);

      await manager.clear();
      expect(manager.error).toBeUndefined();
      expect(onClear.mock.calls[0]?.[0].oldSession.error).toBe(error);
    },
  );

  it("types the error on the manager, the state and the snapshots", () => {
    expectTypeOf<SessionManager["error"]>().toEqualTypeOf<JWTError | undefined>();
    expectTypeOf<SessionJWS["error"]>().toEqualTypeOf<JWTError | undefined>();
    expectTypeOf<SessionJWE["error"]>().toEqualTypeOf<JWTError | undefined>();
    defineJWSSession({
      key: jwsKey,
      hooks: {
        onUpdate: ({ session, oldSession }) => {
          expectTypeOf(session.error).toEqualTypeOf<JWTError | undefined>();
          expectTypeOf(oldSession.error).toEqualTypeOf<JWTError | undefined>();
        },
        onClear: ({ oldSession }) => {
          expectTypeOf(oldSession?.error).toEqualTypeOf<JWTError | undefined>();
        },
      },
    });
  });
});

describe("a throwing onRead", () => {
  it("leaves the session empty for the rest of the request", async () => {
    let reads = 0;
    const define = defineJWSSession({
      name: "web",
      key: jwsKey,
      maxAge: "1h",
      hooks: {
        onRead: () => {
          reads += 1;
          throw new Error("revoked");
        },
      },
    });
    const headers = new Headers();
    const signedIn = await define.use({
      req: new Request("https://app.example/login"),
      res: { headers },
    });
    await signedIn.update({ user: "user_1a2b" });
    const cookie = headers
      .getSetCookie()
      .map((line) => line.split(";")[0])
      .join("; ");

    const event = { req: new Request("https://app.example/me", { headers: { cookie } }) };
    await expect(define.use(event)).rejects.toThrow("revoked");
    const again = await define.use(event);
    expect(again.id).toBeUndefined();
    expect(again.error).toBeUndefined();
    expect(again.data).toEqual({});
    expect(reads).toBe(1);
  });
});

/** The code and message a definition throws with. */
function refusedWith(run: () => unknown): {
  code: string | undefined;
  message: string | undefined;
} {
  const error = thrown(run);
  return {
    code: isJWTError(error) ? error.code : undefined,
    message: (error as Error | undefined)?.message,
  };
}

function thrown(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }
  return undefined;
}

describe("SessionDefinition defaults its event to WebSessionEvent", () => {
  it("accepts a definition made without a driver", async () => {
    const typed: SessionDefinition<{ user: string }, "1h"> = defineJWSSession<
      { user: string },
      "1h"
    >({ key: jwsKey, maxAge: "1h" });
    expectTypeOf(typed.use).parameter(0).toEqualTypeOf<WebSessionEvent>();
    const headers = new Headers();
    const session = await typed.use({ req: new Request("https://app.example/"), res: { headers } });
    expect(session.id).toBeUndefined();
  });
});

describe("a pinned algorithm the key cannot serve", () => {
  it("JWE: a CEK JWK serves dir alone", async () => {
    const gcm = await generateJWK("A256GCM");
    expect(() =>
      defineJWESession({ key: gcm, jwe: { encryptOptions: { alg: "A256KW", enc: "A256GCM" } } }),
    ).toThrow(expect.objectContaining({ code: "ERR_SESSION_KEY_INVALID" }));
    expect(() =>
      defineJWESession({ key: gcm, jwe: { encryptOptions: { alg: "dir", enc: "A256GCM" } } }),
    ).not.toThrow();
  });
});

describe("a session key that names no algorithm", () => {
  const silent = async (alg: "A256KW" | "HS512") => {
    const { alg: _alg, kid: _kid, ...key } = await generateJWK(alg);
    return key;
  };
  const roundTrip = async (session: Definition) =>
    (await session.open(await session.issue({ user: "ada" }))).data;

  it("JWE: is refused at definition without a pinned alg and enc", async () => {
    const [oct, wrap] = await Promise.all([silent("A256KW"), generateKey("A256KW")]);
    const cases = [
      { key: oct, jwe: undefined, jwk: true },
      { key: oct, jwe: { encryptOptions: { alg: "A256KW" } }, jwk: true },
      { key: wrap, jwe: { encryptOptions: { alg: "A256KW" } }, jwk: false },
    ] as const;
    for (const { key, jwe, jwk } of cases) {
      expect(refusedWith(() => defineJWESession({ key, jwe }))).toEqual({
        code: "ERR_SESSION_CONFIG_INVALID",
        message: `[unjwt/session] The session key names no algorithm, set "jwe.encryptOptions.alg" and "enc"${jwk ? ', or its "alg"' : ""}.`,
      });
    }
  });

  it("JWE: is refused at definition when its material cannot carry the pinned alg", async () => {
    const [gcm, kw128, oct] = await Promise.all([
      generateKey("A256GCM"),
      generateKey("A128KW"),
      silent("A256KW"),
    ]);
    const pin = { encryptOptions: { alg: "A256KW", enc: "A256GCM" } } as const;
    expect(refusedWith(() => defineJWESession({ key: gcm, jwe: pin }))).toEqual({
      code: "ERR_SESSION_KEY_INVALID",
      message:
        '[unjwt/session] The session key serves A256GCMKW, dir, not the "A256KW" that "jwe.encryptOptions.alg" pins.',
    });
    expect(refusedWith(() => defineJWESession({ key: kw128, jwe: pin })).message).toContain(
      'The session key serves A128KW, not the "A256KW"',
    );
    expect(
      refusedWith(() =>
        defineJWESession({ key: oct, jwe: { encryptOptions: { alg: "A128KW", enc: "A128GCM" } } }),
      ).message,
    ).toContain('The session key serves A256KW, A256GCMKW, dir, not the "A128KW"');
  });

  it("JWE: is refused at definition when a dir key cannot carry the pinned enc", async () => {
    const [gcm, oct, cek] = await Promise.all([
      generateKey("A256GCM"),
      silent("A256KW"),
      generateJWK("A256GCM"),
    ]);
    const dir = { encryptOptions: { alg: "dir", enc: "A128GCM" } } as const;
    expect(refusedWith(() => defineJWESession({ key: gcm, jwe: dir }))).toEqual({
      code: "ERR_SESSION_KEY_INVALID",
      message:
        '[unjwt/session] The session key serves "dir" with A256GCM, not the "A128GCM" that "jwe.encryptOptions.enc" pins.',
    });
    expect(refusedWith(() => defineJWESession({ key: oct, jwe: dir })).message).toContain(
      'serves "dir" with A256GCM, A128CBC-HS256, not the "A128GCM"',
    );
    expect(
      refusedWith(() => defineJWESession({ key: cek, jwe: { encryptOptions: { enc: "A128GCM" } } }))
        .code,
    ).toBe("ERR_SESSION_KEY_INVALID");
  });

  it("JWE: issues and opens with every pin its material carries", async () => {
    const [oct, gcm] = await Promise.all([silent("A256KW"), generateKey("A256GCM")]);
    const pins = [
      { key: oct, alg: "A256KW", enc: "A128GCM" },
      { key: oct, alg: "A256GCMKW", enc: "A256CBC-HS512" },
      { key: oct, alg: "dir", enc: "A128CBC-HS256" },
      { key: gcm, alg: "A256GCMKW", enc: "A256GCM" },
      { key: gcm, alg: "dir", enc: "A256GCM" },
    ] as const;
    for (const { key, alg, enc } of pins) {
      const session = defineJWESession({ name: "web", key, jwe: { encryptOptions: { alg, enc } } });
      expect(await roundTrip(session)).toEqual({ user: "ada" });
    }
  });

  it("JWS: is refused at definition without a pinned alg, or with one it cannot carry", async () => {
    const [oct, hmac, ecdsa] = await Promise.all([
      silent("A256KW"),
      generateKey("HS256"),
      generateKey("ES256"),
    ]);
    expect(refusedWith(() => defineJWSSession({ key: oct }))).toEqual({
      code: "ERR_SESSION_CONFIG_INVALID",
      message:
        '[unjwt/session] The session key names no algorithm, set "jws.signOptions.alg", or its "alg".',
    });
    expect(
      refusedWith(() => defineJWSSession({ key: oct, jws: { signOptions: { alg: "HS384" } } })),
    ).toEqual({
      code: "ERR_SESSION_KEY_INVALID",
      message:
        '[unjwt/session] The session key serves HS256, not the "HS384" that "jws.signOptions.alg" pins.',
    });
    expect(
      refusedWith(() => defineJWSSession({ key: hmac, jws: { signOptions: { alg: "HS512" } } }))
        .message,
    ).toContain('The session key serves HS256, not the "HS512"');
    expect(
      refusedWith(() => defineJWSSession({ key: ecdsa, jws: { signOptions: { alg: "RS256" } } }))
        .message,
    ).toContain('The session key "privateKey" serves ES256, not the "RS256"');
    const { publicKey } = await generateKey("ES384");
    expect(
      refusedWith(() =>
        defineJWSSession({
          key: { privateKey: ecdsa.privateKey, publicKey },
          jws: { signOptions: { alg: "ES256" } },
        }),
      ).message,
    ).toContain('The session key "publicKey" serves ES384, not the "ES256"');

    const hs512 = await silent("HS512");
    for (const alg of ["HS256", "HS384", "HS512"] as const) {
      const session = defineJWSSession({ name: "web", key: hs512, jws: { signOptions: { alg } } });
      expect(await roundTrip(session)).toEqual({ user: "ada" });
    }
  });

  it.each([
    ["ES256", "ES256"],
    ["Ed25519", "EdDSA"],
  ] as const)(
    "JWS: a %s pair without alg defines without a pin and issues with the alg its curve names",
    async (generated, alg) => {
      const { privateKey, publicKey } = await generateJWK(generated);
      const { alg: _private, ...signing } = privateKey;
      const { alg: _public, ...verifying } = publicKey;
      const session = defineJWSSession({
        name: "web",
        key: { privateKey: signing, publicKey: verifying },
      });
      const token = await session.issue({ user: "ada" });
      expect(JSON.parse(base64UrlParse(token.split(".")[0])).alg).toBe(alg);
      expect((await session.open(token)).data).toEqual({ user: "ada" });
    },
  );
});

describe("a pair with one half that names its algorithm", () => {
  const header = (token: string) => JSON.parse(base64UrlParse(token.split(".")[0]));
  const roundTrip = async (session: Definition) => {
    const token = await session.issue({ user: "ada" });
    return { alg: header(token).alg, data: (await session.open(token)).data };
  };

  it("takes the algorithm the private JWK names for a public CryptoKey", async () => {
    const { privateKey, publicKey } = await generateJWK("ES256");
    const session = defineJWSSession({
      name: "web",
      key: { privateKey, publicKey: await importKey(publicKey, { expect: "public" }) },
    });
    expect(await roundTrip(session)).toEqual({ alg: "ES256", data: { user: "ada" } });
  });

  it("takes the algorithm the public JWK names for a private CryptoKey or a private JWK without alg", async () => {
    const [ecdsa, pss] = await Promise.all([
      generateJWK("ES384"),
      generateJWK("PS256", { modulusLength: 2048 }),
    ]);
    const { alg: _alg, ...silent } = pss.privateKey;
    const pairs = [
      {
        privateKey: await importKey(ecdsa.privateKey, { expect: "private" }),
        publicKey: ecdsa.publicKey,
      },
      { privateKey: silent, publicKey: pss.publicKey },
    ];
    for (const [index, key] of pairs.entries()) {
      const session = defineJWSSession({ name: "web", key });
      expect(await roundTrip(session)).toEqual({
        alg: ["ES384", "PS256"][index],
        data: { user: "ada" },
      });
    }
  });

  it("is refused when the other half cannot carry that algorithm", async () => {
    const [{ privateKey }, rsassa] = await Promise.all([
      generateJWK("ES256"),
      generateKey("RS256"),
    ]);
    expect(
      refusedWith(() => defineJWSSession({ key: { privateKey, publicKey: rsassa.publicKey } })),
    ).toEqual({
      code: "ERR_SESSION_KEY_INVALID",
      message:
        '[unjwt/session] The session key "publicKey" serves RS256, not the "ES256" that the session key "privateKey" names.',
    });
  });

  it("needs the pin when neither half names one", async () => {
    const { privateKey, publicKey } = await generateKey("ES256");
    expect(refusedWith(() => defineJWSSession({ key: { privateKey, publicKey } }))).toEqual({
      code: "ERR_SESSION_CONFIG_INVALID",
      message:
        '[unjwt/session] The session key "privateKey" names no algorithm, set "jws.signOptions.alg".',
    });
    const pinned = defineJWSSession({
      name: "web",
      key: { privateKey, publicKey },
      jws: { signOptions: { alg: "ES256" } },
    });
    expect(await roundTrip(pinned)).toEqual({ alg: "ES256", data: { user: "ada" } });
  });

  it("is refused when a single public JWK names another algorithm", async () => {
    const [{ privateKey }, ecdsa, rsassa] = await Promise.all([
      generateJWK("ES256"),
      generateJWK("ES384"),
      generateJWK("RS256", { modulusLength: 2048 }),
    ]);
    for (const [publicKey, alg] of [
      [ecdsa.publicKey, "ES384"],
      [rsassa.publicKey, "RS256"],
    ] as const) {
      expect(refusedWith(() => defineJWSSession({ key: { privateKey, publicKey } }))).toEqual({
        code: "ERR_SESSION_KEY_INVALID",
        message: `[unjwt/session] The session key "publicKey" names "${alg}", not the "ES256" that the session key "privateKey" names.`,
      });
    }
  });

  it("is refused when no key of a public list or JWK Set serves the issuing algorithm", async () => {
    const [current, rsassa, pss] = await Promise.all([
      generateJWK("ES256"),
      generateJWK("RS256", { modulusLength: 2048 }),
      generateJWK("PS256", { modulusLength: 2048 }),
    ]);
    const others = [rsassa.publicKey, pss.publicKey];
    for (const publicKey of [others, { keys: others }]) {
      expect(
        refusedWith(() => defineJWSSession({ key: { privateKey: current.privateKey, publicKey } })),
      ).toEqual({
        code: "ERR_SESSION_KEY_INVALID",
        message:
          '[unjwt/session] The session key "publicKey" serves RS256, PS256, not the "ES256" that the session key "privateKey" names.',
      });
    }
    const privateKey = await importKey(current.privateKey, { expect: "private" });
    expect(
      refusedWith(() =>
        defineJWSSession({
          key: { privateKey, publicKey: others },
          jws: { signOptions: { alg: "ES256" } },
        }),
      ),
    ).toEqual({
      code: "ERR_SESSION_KEY_INVALID",
      message:
        '[unjwt/session] The session key "publicKey" serves RS256, PS256, not the "ES256" that "jws.signOptions.alg" pins.',
    });
  });

  it("keeps keys of other algorithms in a public list that serves the issuing one", async () => {
    const [current, former] = await Promise.all([
      generateJWK("ES256"),
      generateJWK("RS256", { modulusLength: 2048 }),
    ]);
    const session = defineJWSSession({
      name: "web",
      key: { privateKey: current.privateKey, publicKey: [current.publicKey, former.publicKey] },
    });
    expect(await roundTrip(session)).toEqual({ alg: "ES256", data: { user: "ada" } });
    const formerToken = await sign(
      { jti: "s", iat: nowSeconds(), user: "ada" },
      former.privateKey,
      {
        protectedHeader: { typ: "session+jwt" },
      },
    );
    expect((await session.open(formerToken)).data).toEqual({ user: "ada" });
  });
});

describe("the algorithms a session accepts", () => {
  const issued = (key: JWESessionKey, encryptOptions?: Record<string, unknown>) =>
    defineJWESession({ name: "web", key, jwe: { encryptOptions } }).issue({ user: "ada" });
  it("JWE: a wrapping key opens every enc, a pinned one included", async () => {
    const session = defineJWESession({
      name: "web",
      key: jweKey,
      jwe: { encryptOptions: { alg: "A128KW", enc: "A128GCM" } },
    });
    for (const enc of ["A128GCM", "A256GCM", "A128CBC-HS256", "A256CBC-HS512"]) {
      const token = await issued(jweKey, { enc });
      expect((await session.open(token)).data).toEqual({ user: "ada" });
    }
  });

  it("JWS: verifies a former public key of another alg, and tries a key without alg for its own algorithms alone", async () => {
    const [current, former, other] = await Promise.all([
      generateJWK("ES256"),
      generateJWK("PS256"),
      generateJWK("RS256"),
    ]);
    const { alg: _alg, ...silent } = former.publicKey;
    const session = defineJWSSession({
      name: "web",
      key: {
        privateKey: current.privateKey,
        publicKey: [current.publicKey, other.publicKey, silent],
      },
      jws: { signOptions: { alg: "ES256" }, verifyOptions: { algorithms: ["PS256"] } },
    });
    const signed = (privateKey: unknown, alg: string) =>
      sign({ jti: "s", iat: nowSeconds(), user: "ada" }, privateKey as never, {
        alg: alg as never,
        protectedHeader: { typ: "session+jwt" },
      });

    expect((await session.open(await signed(other.privateKey, "RS256"))).data).toEqual({
      user: "ada",
    });
    expect((await session.open(await signed(former.privateKey, "PS256"))).data).toEqual({
      user: "ada",
    });
    const offAlgorithm = await signed({ ...former.privateKey, alg: "RS256" }, "RS256");
    await expect(session.open(offAlgorithm)).rejects.toSatisfy((error) =>
      isJWTError(error, "ERR_SESSION_TOKEN_INVALID"),
    );
  });
});

describe("the key rules both families share", () => {
  interface KeyRuleCase extends FamilyCase {
    label: "JWS" | "JWE";
    /** The configured key and the `alg` it names. */
    key: JWK_oct;
    alg: string;
    /** A `CryptoKey` and an `oct` JWK of `alg`, neither naming it, and the options that pin it. */
    silent: () => Promise<{ crypto: CryptoKey; jwk: JWK_oct; pin: Record<string, unknown> }>;
    /** A `CryptoKey` of `alg`, and an algorithm of the family neither it nor `key` serves. */
    mismatch: () => Promise<{ crypto: CryptoKey; pin: string }>;
    pinning: (alg: string) => Record<string, unknown>;
    listing: (algorithms: string[]) => Record<string, unknown>;
    hint: string;
    pinPath: string;
    listPath: string;
    /** An algorithm of the family no configured key serves. */
    dead: string;
    /** A pair of asymmetric keys of the family, as JWKs and as `CryptoKey`s. */
    asymmetric: () => Promise<{ privateKey: unknown; publicKey: unknown }[]>;
    /** What the refusal of a lone asymmetric key tells the caller to do instead. */
    instead: string;
    notAKey: string;
  }

  const withoutAlg = async (alg: "HS256" | "A128KW"): Promise<JWK_oct> => {
    const { alg: _alg, kid: _kid, ...key } = await generateJWK(alg);
    return key;
  };

  const RULES: KeyRuleCase[] = [
    {
      ...FAMILIES[0],
      label: "JWS",
      key: jwsKey,
      alg: "HS256",
      silent: async () => ({
        crypto: await generateKey("HS256"),
        jwk: await withoutAlg("HS256"),
        pin: { jws: { signOptions: { alg: "HS256" } } },
      }),
      mismatch: async () => ({ crypto: await generateKey("HS256"), pin: "HS512" }),
      pinning: (alg) => ({ jws: { signOptions: { alg } } }),
      listing: (algorithms) => ({ jws: { verifyOptions: { algorithms } } }),
      hint: '"jws.signOptions.alg"',
      pinPath: "jws.signOptions.alg",
      listPath: "jws.verifyOptions.algorithms",
      dead: "ES256",
      asymmetric: () => Promise.all([generateJWK("ES256"), generateKey("ES256")]),
      instead: "pass both as { privateKey, publicKey }",
      notAKey:
        '[unjwt/session] Invalid JWS session key: expected an HMAC "oct" JWK, a JWK Set of them, a secret CryptoKey or a key pair.',
    },
    {
      ...FAMILIES[1],
      label: "JWE",
      key: jweKey,
      alg: "A128KW",
      silent: async () => ({
        crypto: await generateKey("A128KW"),
        jwk: await withoutAlg("A128KW"),
        pin: { jwe: { encryptOptions: { alg: "A128KW", enc: "A128GCM" } } },
      }),
      mismatch: async () => ({ crypto: await generateKey("A128KW"), pin: "A256KW" }),
      pinning: (alg) => ({ jwe: { encryptOptions: { alg, enc: "A128GCM" } } }),
      listing: (algorithms) => ({ jwe: { decryptOptions: { algorithms } } }),
      hint: '"jwe.encryptOptions.alg" and "enc"',
      pinPath: "jwe.encryptOptions.alg",
      listPath: "jwe.decryptOptions.algorithms",
      dead: "A256KW",
      asymmetric: () => Promise.all([generateJWK("RSA-OAEP-256"), generateKey("RSA-OAEP-256")]),
      instead: "or defineJWSSession for a key pair",
      notAKey:
        '[unjwt/session] Invalid JWE session key: expected an "oct" JWK, a JWK Set of them or a secret CryptoKey.',
    },
  ];

  const roundTrip = async (session: Definition) =>
    (await session.open(await session.issue({ user: "ada" }))).data;

  it.each(RULES)(
    "$family: refuses a lone asymmetric key, and what is not a key",
    async ({ define, label, asymmetric, instead, notAKey }) => {
      const pairs = await asymmetric();
      for (const key of pairs.flatMap(({ privateKey, publicKey }) => [privateKey, publicKey])) {
        const { code, message } = refusedWith(() => define({ key }));
        expect(code).toBe("ERR_SESSION_KEY_INVALID");
        expect(message).toContain(`Invalid ${label} session key: an asymmetric key`);
        expect(message).toContain(instead);
      }
      for (const key of [42, true, {}, { kty: "oct" }]) {
        expect(refusedWith(() => define({ key }))).toEqual({
          code: "ERR_SESSION_KEY_INVALID",
          message: notAKey,
        });
      }
    },
  );

  it.each(RULES)(
    "$family: refuses a key that names no algorithm without its pin, and issues with the pin",
    async ({ define, silent, hint }) => {
      const { crypto, jwk, pin } = await silent();
      const unnamed = `[unjwt/session] The session key names no algorithm, set ${hint}`;
      expect(refusedWith(() => define({ key: crypto }))).toEqual({
        code: "ERR_SESSION_CONFIG_INVALID",
        message: `${unnamed}.`,
      });
      expect(refusedWith(() => define({ key: jwk }))).toEqual({
        code: "ERR_SESSION_CONFIG_INVALID",
        message: `${unnamed}, or its "alg".`,
      });
      for (const key of [crypto, jwk]) {
        expect(await roundTrip(define({ key, ...pin }))).toEqual({ user: "ada" });
      }
    },
  );

  it.each(RULES)(
    "$family: refuses a pin that the JWK's alg or the CryptoKey's algorithm cannot serve",
    async ({ define, key, alg, mismatch, pinning, pinPath }) => {
      const { crypto, pin } = await mismatch();
      for (const refused of [key, crypto]) {
        expect(refusedWith(() => define({ key: refused, ...pinning(pin) }))).toEqual({
          code: "ERR_SESSION_KEY_INVALID",
          message: `[unjwt/session] The session key serves ${alg}, not the "${pin}" that "${pinPath}" pins.`,
        });
      }
    },
  );

  it.each(RULES)(
    "$family: refuses an empty algorithms list, and one naming an algorithm no key serves unless onKeyLookup is set",
    ({ define, key, listing, listPath, dead }) => {
      const hooks = { onKeyLookup: () => key };
      for (const withLookup of [undefined, hooks]) {
        expect(refusedWith(() => define({ ...listing([]), hooks: withLookup }))).toEqual({
          code: "ERR_SESSION_CONFIG_INVALID",
          message: `[unjwt/session] "${listPath}" is empty, list the algorithms the session keys serve or leave it unset.`,
        });
      }
      expect(refusedWith(() => define(listing([dead])))).toEqual({
        code: "ERR_SESSION_CONFIG_INVALID",
        message: `[unjwt/session] "${listPath}" lists "${dead}", which no session key serves. Remove it, or add a key for it.`,
      });
      expect(() => define({ ...listing([dead]), hooks })).not.toThrow();
    },
  );

  it.each(RULES)(
    "$family: passes onKeyLookup the header, the config and the event, and opens with the JWK it returns",
    async ({ define, key, alg }) => {
      const onKeyLookup = vi.fn((_args: Record<string, unknown>) => key);
      const session = define({ hooks: { onKeyLookup } });
      const token = await session.issue({ user: "ada" });
      const event = { req: get({ cookie: `web=${token}` }) };

      expect((await session.use(event)).data).toEqual({ user: "ada" });
      expect((await session.open(token)).data).toEqual({ user: "ada" });
      const [[read], [opened]] = onKeyLookup.mock.calls;
      expect(Object.keys(read).toSorted()).toEqual(["config", "event", "header"]);
      expect(read.event).toBe(event);
      expect(read.header).toMatchObject({ alg, typ: "session+jwt" });
      expect(read.config).toMatchObject({ name: "web", key });
      expect(Object.keys(opened).toSorted()).toEqual(["config", "header"]);
    },
  );

  it.each(RULES)(
    "$family: fails the read when onKeyLookup throws or returns a key that does not import, and the token when it returns undefined or null",
    async ({ define, key }) => {
      const token = await define().issue({ user: "ada" });
      const boom = new Error("boom");
      const lookups = [
        {
          onKeyLookup: () => {
            throw boom;
          },
          code: "ERR_SESSION_READ_FAILED",
          cause: boom,
          keeps: true,
        },
        {
          onKeyLookup: () => undefined,
          code: "ERR_SESSION_TOKEN_INVALID",
          cause: expect.objectContaining({ code: "ERR_JWK_KEY_NOT_FOUND", cause: undefined }),
          keeps: false,
        },
        {
          onKeyLookup: (() => null) as never,
          code: "ERR_SESSION_TOKEN_INVALID",
          cause: expect.objectContaining({ code: "ERR_JWK_KEY_NOT_FOUND", cause: undefined }),
          keeps: false,
        },
        {
          onKeyLookup: () => ({ ...key, k: "!!!" }),
          code: "ERR_SESSION_READ_FAILED",
          cause: expect.objectContaining({ code: "ERR_JWK_INVALID" }),
          keeps: true,
        },
      ] as const;
      for (const { onKeyLookup, code, cause, keeps } of lookups) {
        const onError = vi.fn();
        const session = define({ hooks: { onKeyLookup, onError } });
        const error = await caught(session.open(token));
        expect(error).toMatchObject({ code, cause });

        const headers = new Headers();
        const manager = await session.use({
          req: get({ cookie: `web=${token}` }),
          res: { headers },
        });
        expect(manager.id).toBeUndefined();
        expect(onError).toHaveBeenCalledOnce();
        expect(linesOf(headers, "web")).toHaveLength(keeps ? 0 : 1);
      }
    },
  );
});

interface RingCase {
  family: Family;
  define: (config: Record<string, unknown>) => Definition;
  /** An `oct` JWK of the family's ring algorithm, with `kid` when given. */
  key: (kid?: string) => Promise<JWK_oct>;
  /** An `oct` JWK of another algorithm than the ring's, and that algorithm. */
  other: () => Promise<{ key: JWK_oct; alg: string }>;
  /** An `oct` JWK without `alg`, the pin that mints with it, and the algorithm it pins. */
  silent: () => Promise<{ key: JWK_oct; pin: Record<string, unknown>; alg: string }>;
  /** The algorithms the material of `silent` carries, as a message lists them. */
  carries: string;
  /** A secret `CryptoKey` of another algorithm than the ring's, and that algorithm. */
  crypto: () => Promise<{ key: CryptoKey; alg: string }>;
  /** An `oct` JWK of the other family. */
  foreign: () => Promise<JWK_oct>;
  /** The algorithm of `key`, the options that pin an algorithm, and an algorithm no ring key serves. */
  alg: string;
  pinning: (alg: string) => Record<string, unknown>;
  dead: string;
  /** The options an incoming token is opened with, and the option paths messages name. */
  opening: (options: Record<string, unknown>) => Record<string, unknown>;
  listPath: string;
  limitPath: string;
  notAllowed: KnownJWTErrorCode;
  failed: KnownJWTErrorCode;
}

const withKid = (key: JWK_oct, kid?: string): JWK_oct => {
  const { kid: _kid, ...rest } = key;
  return kid === undefined ? rest : { ...rest, kid };
};
const oldWithoutAlg = ({ alg: _alg, ...key }: JWK_oct): JWK_oct => withKid(key, "old");

const RINGS: RingCase[] = [
  {
    family: "jws",
    define: (config) => defineJWSSession({ name: "web", key: jwsKey, ...config }),
    key: async (kid) => withKid(await generateJWK("HS256"), kid),
    other: async () => ({ key: withKid(await generateJWK("HS512"), "old"), alg: "HS512" }),
    silent: async () => ({
      key: oldWithoutAlg(await generateJWK("HS512")),
      pin: { jws: { signOptions: { alg: "HS384" } } },
      alg: "HS384",
    }),
    carries: "HS256, HS384, HS512",
    crypto: async () => ({ key: await generateKey("HS512"), alg: "HS512" }),
    foreign: () => generateJWK("A128KW"),
    alg: "HS256",
    pinning: (alg) => ({ jws: { signOptions: { alg } } }),
    dead: "ES256",
    opening: (options) => ({ jws: { verifyOptions: options } }),
    listPath: "jws.verifyOptions.algorithms",
    limitPath: "jws.verifyOptions.limits.keyCandidates",
    notAllowed: "ERR_JWS_ALG_NOT_ALLOWED",
    failed: "ERR_JWS_SIGNATURE_INVALID",
  },
  {
    family: "jwe",
    define: (config) => defineJWESession({ name: "web", key: jweKey, ...config }),
    key: async (kid) => withKid(await generateJWK("A256KW"), kid),
    other: async () => ({ key: withKid(await generateJWK("A128KW"), "old"), alg: "A128KW" }),
    silent: async () => ({
      key: oldWithoutAlg(await generateJWK("A256KW")),
      pin: { jwe: { encryptOptions: { alg: "A256GCMKW", enc: "A256GCM" } } },
      alg: "A256GCMKW",
    }),
    carries: "A256KW, A256GCMKW, dir",
    crypto: async () => ({ key: await generateKey("A128KW"), alg: "A128KW" }),
    foreign: () => generateJWK("HS256"),
    alg: "A256KW",
    pinning: (alg) => ({ jwe: { encryptOptions: { alg, enc: "A256GCM" } } }),
    dead: "A192KW",
    opening: (options) => ({ jwe: { decryptOptions: options } }),
    listPath: "jwe.decryptOptions.algorithms",
    limitPath: "jwe.decryptOptions.limits.keyCandidates",
    notAllowed: "ERR_JWE_ALG_NOT_ALLOWED",
    failed: "ERR_JWE_DECRYPTION_FAILED",
  },
];

const mint = (ring: RingCase, key: JWK_oct, config?: Record<string, unknown>) =>
  ring.define({ key, ...config }).issue({ user: "ada" });
const refusal = async (session: Definition, token: string) => {
  const error = await caught(session.open(token));
  expect(isJWTError(error, "ERR_SESSION_TOKEN_INVALID")).toBe(true);
  return error as Error;
};

describe("key rotation through onKeyLookup", () => {
  it.each(RINGS)("$family: opens a token of the old key and issues under current", async (ring) => {
    const [current, old] = await Promise.all([ring.key("current"), ring.key("old")]);
    const onKeyLookup = vi.fn(() => ({ keys: [current, old] }));
    const session = ring.define({ key: current, hooks: { onKeyLookup } });
    const issued = await session.issue({ user: "ada" });
    const former = await mint(ring, old);

    expect(JSON.parse(atob(issued.split(".")[0])).kid).toBe("current");
    expect((await session.open(issued)).data).toEqual({ user: "ada" });
    expect((await session.open(former)).data).toEqual({ user: "ada" });
    const read = await session.use({ req: get({ cookie: `web=${former}` }) });
    expect(read.data).toEqual({ user: "ada" });
    expect(onKeyLookup).toHaveBeenLastCalledWith(
      expect.objectContaining({ header: expect.objectContaining({ kid: "old" }) }),
    );
  });

  it.each(RINGS)("$family: refuses a token whose kid names no key", async (ring) => {
    const [current, old, stranger] = await Promise.all([
      ring.key("current"),
      ring.key("old"),
      ring.key("stranger"),
    ]);
    const onError = vi.fn();
    const session = ring.define({
      key: current,
      hooks: { onError, onKeyLookup: () => ({ keys: [current, old] }) },
    });
    const token = await mint(ring, stranger);

    expect((await session.use({ req: get({ cookie: `web=${token}` }) })).id).toBeUndefined();
    expect(onError).toHaveBeenCalledOnce();
    const error = await refusal(session, token);
    expect(error.message).toBe(
      '[unjwt/session] Invalid session token: No key found in JWK Set with kid "stranger".',
    );
    expect(isJWTError(error.cause, "ERR_JWK_KEY_NOT_FOUND")).toBe(true);
  });

  it.each(RINGS)("$family: a ring without current fails a fresh token", async (ring) => {
    const [current, old] = await Promise.all([ring.key("current"), ring.key("old")]);
    const session = ring.define({ key: current, hooks: { onKeyLookup: () => ({ keys: [old] }) } });

    const error = await refusal(session, await session.issue({ user: "ada" }));
    expect(error.message).toBe(
      '[unjwt/session] Invalid session token: No key found in JWK Set with kid "current".',
    );
  });

  it.each(RINGS)(
    "$family: opens an old key of another alg once algorithms lists it",
    async (ring) => {
      const [current, { key: old, alg }] = await Promise.all([ring.key("current"), ring.other()]);
      const token = await mint(ring, old);
      const hooks = { onKeyLookup: () => ({ keys: [current, old] }) };

      const error = await refusal(ring.define({ key: current, hooks }), token);
      expect(isJWTError(error.cause, ring.notAllowed)).toBe(true);
      const listed = ring.define({ key: current, hooks, ...ring.opening({ algorithms: [alg] }) });
      expect((await listed.open(token)).data).toEqual({ user: "ada" });
    },
  );

  it.each(RINGS)(
    "$family: refuses an old key without alg unless algorithms lists what it serves",
    async (ring) => {
      const [current, { key: old, pin, alg }] = await Promise.all([
        ring.key("current"),
        ring.silent(),
      ]);
      const token = await mint(ring, old, pin);
      const hooks = { onKeyLookup: () => ({ keys: [current, old] }) };

      const error = await refusal(ring.define({ key: current, hooks }), token);
      expect(isJWTError(error.cause, ring.notAllowed)).toBe(true);
      const listed = ring.define({ key: current, hooks, ...ring.opening({ algorithms: [alg] }) });
      expect((await listed.open(token)).data).toEqual({ user: "ada" });
    },
  );

  it.each(RINGS)(
    "$family: opens a token of a CryptoKey it returns once algorithms names what the key serves",
    async (ring) => {
      const [current, { key: old, alg }] = await Promise.all([ring.key("current"), ring.crypto()]);
      const token = await ring.define({ key: old, ...ring.pinning(alg) }).issue({ user: "ada" });
      const hooks = { onKeyLookup: () => old };

      const error = await refusal(ring.define({ key: current, hooks }), token);
      expect(isJWTError(error.cause, ring.notAllowed)).toBe(true);
      const listed = ring.define({ key: current, hooks, ...ring.opening({ algorithms: [alg] }) });
      expect((await listed.open(token)).data).toEqual({ user: "ada" });
    },
  );

  it("types its return as the key shapes key takes for opening, a CryptoKey included", () => {
    type JWSLookup = NonNullable<SessionHooksJWS["onKeyLookup"]>;
    type JWELookup = NonNullable<SessionHooksJWE["onKeyLookup"]>;
    expectTypeOf<JWSLookup>().toEqualTypeOf<JWSSessionKeyLookup>();
    expectTypeOf<JWELookup>().toEqualTypeOf<JWESessionKeyLookup>();
    expectTypeOf<Omit<Parameters<JWSLookup>[0], "config">>().toEqualTypeOf<{
      header: JWSHeaderParameters;
      event?: WebSessionEvent;
    }>();
    expectTypeOf<Parameters<JWSLookup>[0]["config"]>().toExtend<SessionConfigJWS>();
    expectTypeOf<JWK_oct<JWK_HMAC> | CryptoKey | JWKSet>().toExtend<ReturnType<JWSLookup>>();
    expectTypeOf<Promise<CryptoKey>>().toExtend<ReturnType<JWSLookup>>();
    expectTypeOf<JWESessionOctJWK | CryptoKey | JWKSet>().toExtend<ReturnType<JWELookup>>();
    expectTypeOf<Promise<CryptoKey>>().toExtend<ReturnType<JWELookup>>();
  });

  it("types a lookup that may return undefined, never null", () => {
    expectTypeOf<() => undefined>().toExtend<JWSSessionKeyLookup>();
    expectTypeOf<() => Promise<undefined>>().toExtend<JWESessionKeyLookup>();
    expectTypeOf<() => null>().not.toExtend<JWSSessionKeyLookup>();
    expectTypeOf<() => Promise<null>>().not.toExtend<JWESessionKeyLookup>();
  });

  it.each(RINGS)(
    "$family: tries a ring without kid in order and reports each key's failure",
    async (ring) => {
      const keys = await Promise.all([ring.key(), ring.key(), ring.key()]);
      const session = ring.define({ key: keys[0], hooks: { onKeyLookup: () => ({ keys }) } });
      const stranger = await mint(ring, await ring.key());
      const imported = vi.spyOn(crypto.subtle, "importKey");
      try {
        const error = await refusal(session, stranger);
        expect(rawImports(imported.mock.calls)).toEqual(keys.map((key) => key.k));
        expect(isJWTError(error.cause, ring.failed)).toBe(true);
        expect((error.cause as Error).cause).toHaveLength(3);
      } finally {
        imported.mockRestore();
      }
    },
  );
});

describe("key rotation with a JWK Set", () => {
  const header = (token: string) => JSON.parse(atob(token.split(".")[0]));

  it.each(RINGS)(
    "$family: issues with the first key and opens a token of an older key of another alg",
    async (ring) => {
      const [current, { key: old }] = await Promise.all([ring.key("current"), ring.other()]);
      const session = ring.define({ key: { keys: [current, old] } });
      const issued = await session.issue({ user: "ada" });
      const former = await mint(ring, old);

      expect(header(issued)).toMatchObject({ kid: "current", alg: ring.alg });
      expect((await session.open(issued)).data).toEqual({ user: "ada" });
      expect((await session.open(former)).data).toEqual({ user: "ada" });
      const read = await session.use({ req: get({ cookie: `web=${former}` }) });
      expect(read.data).toEqual({ user: "ada" });
    },
  );

  it.each(RINGS)(
    "$family: opens an older key without alg only when algorithms lists what it serves",
    async (ring) => {
      const [current, { key: old, pin, alg }] = await Promise.all([
        ring.key("current"),
        ring.silent(),
      ]);
      const key = { keys: [current, old] };
      expect(refusedWith(() => ring.define({ key }))).toEqual({
        code: "ERR_SESSION_CONFIG_INVALID",
        message: `[unjwt/session] The session key "keys[1]" (kid "old") names no algorithm, list one it serves (${ring.carries}) in "${ring.listPath}", or set its "alg".`,
      });
      const session = ring.define({ key, ...ring.opening({ algorithms: [alg] }) });
      expect((await session.open(await mint(ring, old, pin))).data).toEqual({ user: "ada" });
    },
  );

  it.each(RINGS)(
    "$family: refuses a Set that is empty or holds what is not its family's key",
    async (ring) => {
      const [current, foreign] = await Promise.all([ring.key("current"), ring.foreign()]);
      const crypto = await generateKey("HS256");
      expect(refusedWith(() => ring.define({ key: { keys: [] } }))).toEqual({
        code: "ERR_SESSION_KEY_INVALID",
        message: "[unjwt/session] The session key is an empty JWK Set.",
      });
      expect(refusedWith(() => ring.define({ key: { keys: [current, crypto] } }))).toEqual({
        code: "ERR_SESSION_KEY_INVALID",
        message: '[unjwt/session] The session key "keys[1]" must be an "oct" JWK.',
      });
      expect(
        refusedWith(() =>
          ring.define({ key: { keys: [current, { ...foreign, kid: "foreign" }] } }),
        ),
      ).toEqual({
        code: "ERR_SESSION_KEY_INVALID",
        message: '[unjwt/session] The session key "keys[1]" (kid "foreign") serves no algorithm.',
      });
    },
  );

  it.each(RINGS)(
    "$family: refuses more keys without kid than limits.keyCandidates",
    async (ring) => {
      const keys = await Promise.all(Array.from({ length: 9 }, () => ring.key()));
      expect(refusedWith(() => ring.define({ key: { keys } }))).toEqual({
        code: "ERR_SESSION_CONFIG_INVALID",
        message: `[unjwt/session] The session key "keys[0]" carries no "kid", so a token of "${ring.alg}" meets 9 keys, over the limit of 8 ("${ring.limitPath}").`,
      });
      const raised = ring.define({
        key: { keys },
        ...ring.opening({ limits: { keyCandidates: 9 } }),
      });
      expect((await raised.open(await raised.issue({ user: "ada" }))).data).toEqual({
        user: "ada",
      });
    },
  );

  it.each(RINGS)(
    "$family: counts every key of its alg that a token without kid meets",
    async (ring) => {
      const named = (alg: () => Promise<JWK_oct>) =>
        Promise.all(
          Array.from({ length: 9 }, async (_, index) => withKid(await alg(), `k${index}`)),
        );
      const kidless = await Promise.all([ring.key(), ring.key()]);
      const same = await named(() => ring.key());
      expect(refusedWith(() => ring.define({ key: { keys: [...kidless, ...same] } }))).toEqual({
        code: "ERR_SESSION_CONFIG_INVALID",
        message: `[unjwt/session] The session key "keys[0]" carries no "kid", so a token of "${ring.alg}" meets 11 keys, over the limit of 8 ("${ring.limitPath}").`,
      });
      const other = await named(async () => (await ring.other()).key);
      const session = ring.define({ key: { keys: [...kidless, ...other] } });
      expect((await session.open(await session.issue({ user: "ada" }))).data).toEqual({
        user: "ada",
      });
    },
  );

  it.each(RINGS)(
    "$family: counts a key without kid or alg under each alg it serves",
    async (ring) => {
      const [{ key: old, alg }, ...named] = await Promise.all([
        ring.silent(),
        ...Array.from({ length: 8 }, (_, index) => ring.key(`k${index}`)),
      ]);
      const key = { keys: [...named, withKid(old)] };
      for (const algorithms of [[ring.alg], [alg, ring.alg]]) {
        expect(refusedWith(() => ring.define({ key, ...ring.opening({ algorithms }) }))).toEqual({
          code: "ERR_SESSION_CONFIG_INVALID",
          message: `[unjwt/session] The session key "keys[8]" carries no "kid", so a token of "${ring.alg}" meets 9 keys, over the limit of 8 ("${ring.limitPath}").`,
        });
      }
      expect(() => ring.define({ key, ...ring.opening({ algorithms: [alg] }) })).not.toThrow();
    },
  );

  it.each(RINGS)("$family: refuses an algorithms entry no key of the Set serves", async (ring) => {
    const [current, { key: old }] = await Promise.all([ring.key("current"), ring.other()]);
    const key = { keys: [current, old] };
    expect(
      refusedWith(() => ring.define({ key, ...ring.opening({ algorithms: [ring.dead] }) })),
    ).toEqual({
      code: "ERR_SESSION_CONFIG_INVALID",
      message: `[unjwt/session] "${ring.listPath}" lists "${ring.dead}", which no session key serves. Remove it, or add a key for it.`,
    });
  });

  it.each(RINGS)("$family: refuses a token whose kid names no key of the Set", async (ring) => {
    const [current, old, stranger] = await Promise.all([
      ring.key("current"),
      ring.key("old"),
      ring.key("stranger"),
    ]);
    const session = ring.define({ key: { keys: [current, old] } });
    const error = await refusal(session, await mint(ring, stranger));
    expect(error.message).toBe(
      '[unjwt/session] Invalid session token: No key found in JWK Set with kid "stranger".',
    );
    expect(isJWTError(error.cause, "ERR_JWK_KEY_NOT_FOUND")).toBe(true);
  });

  it.each(RINGS)("$family: holds the pin to the first key alone", async (ring) => {
    const [current, { key: old, alg }] = await Promise.all([ring.key("current"), ring.other()]);
    const key = { keys: [current, old] };
    expect(refusedWith(() => ring.define({ key, ...ring.pinning(alg) }))).toEqual({
      code: "ERR_SESSION_KEY_INVALID",
      message: `[unjwt/session] The session key "keys[0]" (kid "current") serves ${ring.alg}, not the "${alg}" that "${ring.family}.${ring.family === "jws" ? "signOptions" : "encryptOptions"}.alg" pins.`,
    });
    const pinned = ring.define({ key, ...ring.pinning(ring.alg) });
    expect((await pinned.open(await pinned.issue({ user: "ada" }))).data).toEqual({ user: "ada" });
    expect((await pinned.open(await mint(ring, old))).data).toEqual({ user: "ada" });
  });

  it("types: a JWK Set of the family's oct JWKs, never the other family's", () => {
    expectTypeOf<JWKSet<JWK_oct<JWK_HMAC>[]>>().toExtend<JWSSessionKey>();
    expectTypeOf<{ keys: (typeof jwsKey)[] }>().toExtend<JWSSessionKey>();
    expectTypeOf<JWKSet<JWESessionOctJWK[]>>().toExtend<JWESessionKey>();
    expectTypeOf<{ keys: (typeof jweKey)[] }>().toExtend<JWESessionKey>();
    expectTypeOf<{ keys: (typeof jweKey)[] }>().not.toExtend<JWSSessionKey>();
    expectTypeOf<{ keys: (typeof jwsKey)[] }>().not.toExtend<JWESessionKey>();
    expectTypeOf<{ keys: CryptoKey[] }>().not.toExtend<JWSSessionKey>();
    expectTypeOf<{ keys: CryptoKey[] }>().not.toExtend<JWESessionKey>();
  });
});

describe("webSessionDriver", () => {
  it('starts its errors with "[unjwt/session]" unless given a prefix', () => {
    const driver = webSessionDriver();
    expectTypeOf(driver).toEqualTypeOf<SessionDriver<WebSessionEvent>>();
    expect(driver.prefix).toBe("[unjwt/session]");
    expect(webSessionDriver({ prefix: "[app]" }).prefix).toBe("[app]");
  });

  it("starts its own refusals with its prefix", () => {
    const driver = webSessionDriver({ prefix: "[app]" });
    const nodeLike = { req: { headers: { cookie: "web=x" } } } as never;
    const refusals = [
      () => driver.state({} as never),
      () => driver.header({} as never, "cookie"),
      () => driver.state(nodeLike),
      () => driver.header(nodeLike, "cookie"),
    ];
    for (const run of refusals) {
      const { code, message } = refusedWith(run);
      expect(code).toBe("ERR_SESSION_INVALID");
      expect(message?.startsWith("[app] use() got ")).toBe(true);
    }
  });

  it("shares the state of one request across drivers", () => {
    const one = webSessionDriver();
    const other = webSessionDriver({ prefix: "[app]" });

    const req = get();
    expect(one.state({ req })).toBe(other.state({ req }));

    const context: Record<string, unknown> = {};
    const state = one.state({ req: get(), context });
    expect(other.state({ req: get(), context })).toBe(state);
    expect(context.unjwt).toBe(state);
  });

  it("starts a session's errors with its prefix", async () => {
    const driver = webSessionDriver({ prefix: "[app]" });
    const config = refusedWith(() => defineJWSSession({ key: jwsKey, rolling: true }, { driver }));
    expect(config.message?.startsWith("[app] ")).toBe(true);

    const session = defineJWSSession({ name: "web", key: jwsKey }, { driver });
    const refused = await caught(session.use({} as never));
    expect((refused as Error).message).toBe(
      '[app] use() got a request event with neither "req" nor "headers".',
    );

    const readonly = await session.use({ req: get() });
    const error = await caught(readonly.update({ user: "ada" }));
    expect((error as Error).message).toBe("[app] Cannot update session on read-only event.");
  });
});

describe("parseCookie", () => {
  it("returns the cookies of a Cookie header, values decoded", () => {
    const cookies = parseCookie("a=1; b=x%20y; a=2");
    expectTypeOf(cookies).toEqualTypeOf<Record<string, string | undefined>>();
    expect({ ...cookies }).toEqual({ a: "1", b: "x y" });
    expect(cookies.c).toBeUndefined();
  });

  it("returns an empty record without a prototype's keys", () => {
    const cookies = parseCookie("");
    expect(Object.keys(cookies)).toEqual([]);
    expect("toString" in cookies).toBe(false);
    expect("constructor" in cookies).toBe(false);
    expect(parseCookie("constructor=1").constructor).toBe("1");
  });
});

describe("serializeCookie", () => {
  it("sets Path=/ unless a path is given, and encodes the value", () => {
    expect(serializeCookie("a", "x y")).toBe("a=x%20y; Path=/");
    expect(serializeCookie("a", "1", { path: "/app" })).toBe("a=1; Path=/app");
  });

  it("renders every attribute", () => {
    const line = serializeCookie("a", "1", {
      domain: "example.com",
      expires: new Date(0),
      httpOnly: true,
      maxAge: 60,
      partitioned: true,
      priority: "high",
      sameSite: "none",
      secure: true,
    });
    for (const attribute of [
      "Domain=example.com",
      "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
      "HttpOnly",
      "Max-Age=60",
      "Partitioned",
      "Priority=High",
      "SameSite=None",
      "Secure",
      "Path=/",
    ]) {
      expect(line).toContain(`; ${attribute}`);
    }
  });

  it.each([
    [true, "Strict"],
    ["strict", "Strict"],
    ["lax", "Lax"],
  ] as const)("renders sameSite %s as SameSite=%s", (sameSite, rendered) => {
    expect(serializeCookie("a", "1", { sameSite })).toContain(`; SameSite=${rendered}`);
  });
});

describe("replaceSetCookie", () => {
  it("replaces the line of the same cookie and keeps every other line", () => {
    const lines = ["a=1; Path=/", "b=1; Path=/", "a=1; Path=/app"];

    expect(replaceSetCookie(lines, "a", "2", { path: "/" })).toEqual([
      "b=1; Path=/",
      "a=1; Path=/app",
      "a=2; Path=/",
    ]);
    expect(lines).toEqual(["a=1; Path=/", "b=1; Path=/", "a=1; Path=/app"]);
  });

  it.each([
    { label: "another domain", attrs: { domain: "example.com" } },
    { label: "a partitioned cookie", attrs: { partitioned: true, secure: true } },
  ])("keeps the line of the same name on $label", ({ attrs }) => {
    expect(replaceSetCookie(["a=1; Path=/"], "a", "2", attrs)).toHaveLength(2);
  });

  it("reads attribute names in any case, the last of each winning", () => {
    const lines = ["a=1; path=/; PATH=/app", "a=1; domain=x.com; Path=/"];

    expect(replaceSetCookie(lines, "a", "2", { path: "/app" })).toEqual([
      "a=1; domain=x.com; Path=/",
      "a=2; Path=/app",
    ]);
  });

  it("matches a domain without its leading dot and in any case", () => {
    const lines = ["a=1; Domain=.Example.com; Path=/"];

    expect(replaceSetCookie(lines, "a", "2", { domain: "example.com" })).toEqual([
      "a=2; Domain=example.com; Path=/",
    ]);
  });
});

describe("webCookieJar", () => {
  it("has no write without a response", () => {
    expect(webCookieJar()).toEqual({});
  });

  it("replaces the Set-Cookie line of the same cookie", () => {
    const headers = new Headers({ "set-cookie": "other=1; Path=/" });
    const jar = webCookieJar({ headers });

    jar.write?.("a", "1", {});
    jar.write?.("a", "2", { path: "/" });

    expect(headers.getSetCookie()).toEqual(["other=1; Path=/", "a=2; Path=/"]);
  });

  it("keeps a line per path", () => {
    const headers = new Headers();
    const jar = webCookieJar({ headers });
    jar.write?.("a", "1", {});
    jar.write?.("a", "2", { path: "/app" });
    expect(headers.getSetCookie()).toEqual(["a=1; Path=/", "a=2; Path=/app"]);
  });

  it("copies each write to errHeaders", () => {
    const headers = new Headers();
    const errHeaders = new Headers({ "set-cookie": "other=1; Path=/" });
    const jar = webCookieJar({ headers, errHeaders });
    jar.write?.("a", "1", {});
    jar.write?.("a", "2", { httpOnly: true });
    expect(errHeaders.getSetCookie()).toEqual(["other=1; Path=/", "a=2; Path=/; HttpOnly"]);
  });
});

describe("the session token transport", () => {
  const cookie = { attrs: { path: "/", httpOnly: true, maxAge: 3600 } };
  const sendsHeader = { name: "web", sessionHeader: true, cookie } as const;

  it("reads the cookie this response set ahead of the request's, on every transport of the request", () => {
    const event = { req: get({ cookie: "web=old" }), res: { headers: new Headers() } };
    const transport = resolveSessionTransport(defaultWebSessionDriver, event, {
      name: "web",
      cookie,
    });
    expect(transport.read?.()).toBe("old");

    transport.write?.("new");
    const later = resolveSessionTransport(defaultWebSessionDriver, event, { name: "web", cookie });
    expect(transport.read?.()).toBe("new");
    expect(later.read?.()).toBe("new");

    later.drop?.();
    expect(transport.read?.()).toBeUndefined();
  });

  it.each(["abc", "Bearer abc", "bearer   abc"])(
    "reads the session header %j of a request without a cookie",
    (value) => {
      const transport = resolveSessionTransport(
        defaultWebSessionDriver,
        { req: get({ "x-web-session": value }), res: { headers: new Headers() } },
        sendsHeader,
      );
      expect(transport.source).toBe("header");
      expect(transport.read?.()).toBe("abc");
      expect(transport.malformed).toBeUndefined();
      expect(transport.write).toBeUndefined();
      expect(transport.drop).toBeUndefined();
    },
  );

  it("reads the header that sessionHeader names", () => {
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { req: get({ "x-token": "abc" }) },
      { name: "web", sessionHeader: "X-Token", cookie },
    );
    expect(transport.source).toBe("header");
    expect(transport.read?.()).toBe("abc");
  });

  it("reports a session header that holds no token as malformed", () => {
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { req: get({ "x-web-session": "Basic abc" }) },
      sendsHeader,
    );
    expect(transport.source).toBe("header");
    expect(transport.read?.()).toBeUndefined();
    expect(transport.malformed).toEqual({ header: "x-web-session" });
  });

  it("names the header that sessionHeader names when it holds no token", () => {
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { req: get({ "x-token": "Basic abc" }) },
      { name: "web", sessionHeader: "X-Token", cookie },
    );
    expect(transport.source).toBe("header");
    expect(transport.read?.()).toBeUndefined();
    expect(transport.malformed).toEqual({ header: "x-token" });
  });

  it("is the cookie when the session header holds the cookie's token", () => {
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      {
        req: get({ "cookie": "web=abc", "x-web-session": "abc" }),
        res: { headers: new Headers() },
      },
      sendsHeader,
    );
    expect(transport.source).toBe("cookie");
    expect(transport.read?.()).toBe("abc");
    expect(transport.write).toBeTypeOf("function");
  });

  it("reads the cookie of a request without a response and cannot write it", () => {
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { headers: new Headers({ cookie: "web=abc" }) },
      { name: "web", cookie },
    );
    expect(transport.source).toBe("cookie");
    expect(transport.read?.()).toBe("abc");
    expect(transport.readonly).toBe(true);
    expect(transport.write).toBeUndefined();
    expect(transport.drop).toBeUndefined();
  });

  it("writes an expiring token with Expires in place of Max-Age", () => {
    const headers = new Headers();
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { req: get(), res: { headers } },
      { name: "web", cookie },
    );
    transport.write?.("abc", { expiresAt: Date.UTC(2030, 0, 1) });
    const [line = ""] = linesOf(headers, "web");
    expect(line.startsWith("web=abc;")).toBe(true);
    expect(line).toContain("Expires=Tue, 01 Jan 2030 00:00:00 GMT");
    expect(line).not.toMatch(/max-age/i);
    expect(transport.read?.()).toBe("abc");
  });

  it("writes a token without expiresAt under the attributes as given", () => {
    const headers = new Headers();
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { req: get(), res: { headers } },
      { name: "web", cookie },
    );
    transport.write?.("abc");
    const [line = ""] = linesOf(headers, "web");
    expect(line).toContain("Max-Age=3600");
    expect(line).not.toMatch(/expires/i);
    expect(cookie.attrs).toEqual({ path: "/", httpOnly: true, maxAge: 3600 });
  });

  it("splits a long token into chunks of chunkMaxLength", () => {
    const headers = new Headers();
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { req: get(), res: { headers } },
      { name: "web", cookie: { ...cookie, chunkMaxLength: 4 } },
    );
    transport.write?.("abcdefghij");
    expect(headers.getSetCookie().map((line) => line.split(";", 1)[0])).toEqual([
      "web=__chunked__3",
      "web.1=abcd",
      "web.2=efgh",
      "web.3=ij",
    ]);
    expect(transport.read?.()).toBe("abcdefghij");
  });

  it.each([
    {
      label: "a session header",
      event: { req: get({ "x-web-session": "abc" }), res: { headers: new Headers() } },
      options: sendsHeader,
      writes: false,
    },
    {
      label: "a cookie without a response",
      event: { headers: new Headers({ cookie: "web=abc" }) },
      options: { name: "web", cookie },
      writes: false,
    },
    {
      label: "a cookie with a response",
      event: { req: get(), res: { headers: new Headers() } },
      options: { name: "web", cookie },
      writes: true,
    },
  ])("$label: offers assertFits exactly when it offers write", ({ event, options, writes }) => {
    const transport = resolveSessionTransport(defaultWebSessionDriver, event, options);
    expect(transport.write !== undefined).toBe(writes);
    expect(transport.assertFits !== undefined).toBe(writes);
  });

  it("assertFits refuses a token past the chunk limit with the error write throws, and writes nothing", async () => {
    const headers = new Headers();
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { req: get(), res: { headers } },
      { name: "web", cookie: { ...cookie, chunkMaxLength: 4 } },
    );
    const oversized = "x".repeat(4 * MAX_CHUNK_COUNT + 1);

    expect(() => transport.assertFits?.("x".repeat(4 * MAX_CHUNK_COUNT))).not.toThrow();
    const refused = await caught(Promise.resolve().then(() => transport.assertFits?.(oversized)));
    expect(headers.getSetCookie()).toEqual([]);
    const written = await caught(Promise.resolve().then(() => transport.write?.(oversized)));
    expect(isJWTError(refused, "ERR_SESSION_INVALID")).toBe(true);
    expect((refused as Error).message).toBe((written as Error).message);
    expect(headers.getSetCookie()).toEqual([]);
  });

  it("drops the base cookie and every chunk", () => {
    const headers = new Headers();
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      {
        req: get({ cookie: "web=__chunked__3; web.1=abcd; web.2=efgh; web.3=ij" }),
        res: { headers },
      },
      { name: "web", cookie },
    );
    expect(transport.read?.()).toBe("abcdefghij");
    transport.drop?.();
    const lines = headers.getSetCookie();
    expect(lines.map((line) => line.split(";", 1)[0])).toEqual([
      "web=",
      "web.1=",
      "web.2=",
      "web.3=",
    ]);
    for (const line of lines) expect(line).toContain("Max-Age=0");
    expect(transport.read?.()).toBeUndefined();
  });

  it.each([true, false])(
    "write and drop return %j and write only when the response can change",
    (writable) => {
      const driver = defineSessionDriver({ ...webSessionDriver(), writable: () => writable });
      const headers = new Headers();
      const transport = resolveSessionTransport(
        driver,
        { req: get({ cookie: "web=abc" }), res: { headers } },
        { name: "web", cookie },
      );
      expect(transport.write?.("def")).toBe(writable);
      expect(transport.drop?.()).toBe(writable);
      expect(headers.getSetCookie().length > 0).toBe(writable);
    },
  );

  it("has no token source without a cookie or a session header", () => {
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { req: get({ "cookie": "web=abc", "x-web-session": "abc" }) },
      { name: "web", cookie: false },
    );
    expect(transport.read).toBeUndefined();
    const error = thrown(() => assertSessionTokenSource(transport, { prefix: "[mine]" }));
    expect(isJWTError(error, "ERR_SESSION_CONFIG_INVALID")).toBe(true);
    expect((error as Error).message.startsWith("[mine] ")).toBe(true);
  });

  it("narrows a transport with a token source to one that reads", () => {
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { req: get({ "x-web-session": "abc" }) },
      { name: "web", sessionHeader: true, cookie: false },
    );
    assertSessionTokenSource(transport, { prefix: "[mine]" });
    expectTypeOf(transport.read).toEqualTypeOf<() => string | undefined>();
    expect(transport.read()).toBe("abc");
  });

  it("types: write takes the token and an optional expiresAt, drop takes nothing, both return whether they wrote", () => {
    expectTypeOf<NonNullable<SessionTransport["write"]>>().toEqualTypeOf<
      (token: string, options?: { expiresAt?: number }) => boolean
    >();
    expectTypeOf<NonNullable<SessionTransport["drop"]>>().toEqualTypeOf<() => boolean>();
    expectTypeOf<SessionTransportOptions["cookie"]>().toEqualTypeOf<
      false | { attrs: CookieAttributes; chunkMaxLength?: number }
    >();
  });
});

describe("assertSessionWritable", () => {
  const options = { name: "web", cookie: { attrs: {} } };

  it("refuses an update on a cookie the event cannot write, and lets a clear through", () => {
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { headers: new Headers({ cookie: "web=abc" }) },
      options,
    );
    expect(
      refusedWith(() =>
        assertSessionWritable(transport, { operation: "update", prefix: "[mine]" }),
      ),
    ).toEqual({
      code: "ERR_SESSION_READONLY_EVENT",
      message: "[mine] Cannot update session on read-only event.",
    });
    expect(() =>
      assertSessionWritable(transport, { operation: "clear", prefix: "[mine]" }),
    ).not.toThrow();
  });

  it.each(["update", "clear"] as const)("refuses %s once the response was sent", (operation) => {
    const transport = resolveSessionTransport(
      { ...defaultWebSessionDriver, writable: () => false },
      { req: get({ cookie: "web=abc" }), res: { headers: new Headers() } },
      options,
    );
    expect(
      refusedWith(() => assertSessionWritable(transport, { operation, prefix: "[mine]" })),
    ).toEqual({
      code: "ERR_SESSION_READONLY_EVENT",
      message: "[mine] Cannot update/clear session: the response was already sent.",
    });
  });

  it("lets an update through on a cookie the event can write", () => {
    const transport = resolveSessionTransport(
      defaultWebSessionDriver,
      { req: get(), res: { headers: new Headers() } },
      options,
    );
    expect(() =>
      assertSessionWritable(transport, { operation: "update", prefix: "[mine]" }),
    ).not.toThrow();
  });
});

describe("assertSessionConfig", () => {
  const defaults = { defaultCookie: { path: "/", secure: true }, prefix: "[mine]" };

  it("passes a sound config", () => {
    expect(() =>
      assertSessionConfig(
        { sessionHeader: "x-token", cookie: { httpOnly: true }, maxAge: "1h", rolling: "15m" },
        { ...defaults, name: "__Host-web" },
      ),
    ).not.toThrow();
  });

  it("checks a cookie prefix over the defaults the config overrides", () => {
    const insecure = {
      ...defaults,
      name: "__Host-web",
      defaultCookie: { path: "/", secure: false },
    };
    expect(() => assertSessionConfig({ cookie: { secure: true } }, insecure)).not.toThrow();
    expect(() => assertSessionConfig({ cookie: false }, insecure)).not.toThrow();
  });

  const refusals: {
    label: string;
    config: SessionConfigChecks;
    name?: string;
    defaultCookie?: CookieAttributes;
    message: string;
  }[] = [
    {
      label: "a name that is not a cookie name",
      config: {},
      name: "bad name",
      message: 'Session "name" must be a valid cookie name',
    },
    {
      label: "a __Host- name the merged cookie leaves insecure",
      config: { cookie: { httpOnly: true } },
      name: "__Host-web",
      defaultCookie: { path: "/", secure: false },
      message: '"__Host-" cookie must be Secure',
    },
    {
      label: "a __Host- name the merged cookie leaves without Secure",
      config: { cookie: { httpOnly: true } },
      name: "__Host-web",
      defaultCookie: { path: "/" },
      message: '"__Host-" cookie must be Secure',
    },
    {
      label: "a __Secure- name the merged cookie leaves without Secure",
      config: {},
      name: "__Secure-web",
      defaultCookie: { path: "/" },
      message: '"__Secure-" cookie must be Secure',
    },
    {
      label: "a sessionHeader that is not a header name",
      config: { sessionHeader: "x session" },
      message: 'Session "sessionHeader" must be true, false or a header name',
    },
    {
      label: "rolling without a maxAge",
      config: { rolling: true },
      message: '"rolling" needs a "maxAge" to extend.',
    },
    {
      label: "rolling not shorter than maxAge",
      config: { maxAge: 60, rolling: "1m" },
      message: '"rolling" must be shorter than "maxAge".',
    },
  ];

  it.each(refusals)("refuses $label", ({ config, name = "web", defaultCookie, message }) => {
    const { code, message: thrownMessage = "" } = refusedWith(() =>
      assertSessionConfig(config, {
        ...defaults,
        name,
        defaultCookie: defaultCookie ?? defaults.defaultCookie,
      }),
    );
    expect(code).toBe("ERR_SESSION_CONFIG_INVALID");
    expect(thrownMessage.startsWith("[mine] ")).toBe(true);
    expect(thrownMessage).toContain(message);
  });

  it("checks a cookie prefix over DEFAULT_SESSION_COOKIE without a defaultCookie", () => {
    const options = { name: "__Host-web", prefix: "[mine]" };
    expect(() => assertSessionConfig({}, options)).not.toThrow();
    const { code, message = "" } = refusedWith(() =>
      assertSessionConfig({ cookie: { secure: false } }, options),
    );
    expect(code).toBe("ERR_SESSION_CONFIG_INVALID");
    expect(message.startsWith("[mine] ")).toBe(true);
    expect(message).toContain('"__Host-" cookie must be Secure');
  });

  it("types: a family config is a config it checks", () => {
    expectTypeOf<SessionConfigJWS>().toExtend<SessionConfigChecks>();
    expectTypeOf<SessionConfigJWE>().toExtend<SessionConfigChecks>();
  });
});

describe("sessionTransportOptions", () => {
  it("merges the config's cookie over DEFAULT_SESSION_COOKIE and sets chunkMaxLength apart", () => {
    expect(
      sessionTransportOptions(
        { sessionHeader: true, cookie: { sameSite: "strict", chunkMaxLength: 1000 } },
        { name: "web" },
      ),
    ).toEqual({
      name: "web",
      sessionHeader: true,
      cookie: {
        attrs: { ...DEFAULT_SESSION_COOKIE, sameSite: "strict" },
        chunkMaxLength: 1000,
      },
    });
  });

  it("uses DEFAULT_SESSION_COOKIE as it is without a cookie config", () => {
    expect(sessionTransportOptions({}, { name: "web" })).toEqual({
      name: "web",
      sessionHeader: undefined,
      cookie: { attrs: { ...DEFAULT_SESSION_COOKIE }, chunkMaxLength: undefined },
    });
  });

  it("merges the config's cookie over a given defaultCookie", () => {
    const options = sessionTransportOptions(
      { cookie: { httpOnly: true } },
      { name: "web", defaultCookie: { path: "/app", secure: false } },
    );
    expect(options.cookie).toEqual({
      attrs: { path: "/app", secure: false, httpOnly: true },
      chunkMaxLength: undefined,
    });
  });

  it("passes cookie false and the session header through", () => {
    expect(
      sessionTransportOptions({ sessionHeader: "x-token", cookie: false }, { name: "web" }),
    ).toEqual({ name: "web", sessionHeader: "x-token", cookie: false });
  });
});

describe("DEFAULT_SESSION_COOKIE", () => {
  it("is path /, secure, httpOnly and sameSite lax", () => {
    expect(DEFAULT_SESSION_COOKIE).toEqual({
      path: "/",
      secure: true,
      httpOnly: true,
      sameSite: "lax",
    });
  });

  it("is what a session cookie carries by default", async () => {
    const session = defineJWSSession({ name: "web", key: jwsKey });
    const headers = new Headers();
    const manager = await session.use({ req: get(), res: { headers } });
    await manager.update({ user: "ada" });
    expect(headers.getSetCookie()).toEqual([
      serializeCookie("web", String(manager.token), DEFAULT_SESSION_COOKIE),
    ]);
  });
});

describe("frozenCopy", () => {
  it("copies and freezes plain objects and arrays at every level, leaving the original as it is", () => {
    const original = { cookie: { attrs: { path: "/" } }, list: [{ alg: "HS256" }, ["nested"]] };
    const copy = frozenCopy(original);

    expect(copy).toEqual(original);
    expect(copy).not.toBe(original);
    for (const value of [
      copy,
      copy.cookie,
      copy.cookie.attrs,
      copy.list,
      copy.list[0],
      copy.list[1],
    ]) {
      expect(Object.isFrozen(value)).toBe(true);
    }
    expect(copy.cookie).not.toBe(original.cookie);
    expect(copy.list[0]).not.toBe(original.list[0]);
    for (const value of [original, original.cookie, original.cookie.attrs, original.list]) {
      expect(Object.isFrozen(value)).toBe(false);
    }
  });

  it("keeps a function and a CryptoKey by reference", async () => {
    const onRead = () => {};
    const key = await generateKey("HS256");
    const copy = frozenCopy({ hooks: { onRead }, key });

    expect(copy.hooks.onRead).toBe(onRead);
    expect(copy.key).toBe(key);
    expect(Object.isFrozen(key)).toBe(false);
  });

  it("types the config a hook receives as read-only at every object level", () => {
    type Config = ReadonlyConfig<{ cookie: { attrs: { path: string } }; key: CryptoKey }>;
    expectTypeOf<Config["cookie"]["attrs"]>().toEqualTypeOf<{ readonly path: string }>();
    expectTypeOf<Config["key"]>().toEqualTypeOf<CryptoKey>();
    const config: ReadonlyConfig<{ cookie: { attrs: { path: string } } }> = frozenCopy({
      cookie: { attrs: { path: "/" } },
    });
    expect(() => {
      // @ts-expect-error a nested property of the config is read-only
      config.cookie.attrs.path = "/admin";
    }).toThrow(TypeError);
  });
});

describe("claimSessionName", () => {
  const claim = { name: "web", prefix: "[mine]" };

  it("refuses a name another family claimed on the same request", () => {
    const state: Record<string, unknown> = {};
    claimSessionName(state, { ...claim, family: "stored" });
    const { code, message = "" } = refusedWith(() =>
      claimSessionName(state, { ...claim, family: "jwe" }),
    );
    expect(code).toBe("ERR_SESSION_CONFIG_INVALID");
    expect(message).toBe(
      '[mine] Session name "web" is already used by a STORED session on this request.',
    );
  });

  it("lets the same family claim a name again", () => {
    const state: Record<string, unknown> = {};
    claimSessionName(state, { ...claim, family: "stored" });
    expect(() => claimSessionName(state, { ...claim, family: "stored" })).not.toThrow();
  });

  it("keeps each request's names apart", () => {
    claimSessionName({}, { ...claim, family: "stored" });
    expect(() => claimSessionName({}, { ...claim, family: "jwe" })).not.toThrow();
  });
});

/** The base64url secrets `crypto.subtle.importKey` was handed as raw bytes, in call order. */
function rawImports(calls: readonly unknown[][]): string[] {
  return calls
    .filter(([format, data]) => format === "raw" && data instanceof Uint8Array)
    .map(([, data]) => base64UrlStringify(data as Uint8Array));
}
