import { describe, expect, it } from "vitest";
import {
  type PageEvent,
  applySessionHeaders,
  pageSession,
} from "../../../examples/sessions/deferred-driver.ts";

/** A stand-in framework: a request sending `cookie`, and the cookies its response sets. */
function eventFor(cookie = ""): PageEvent & { written: Map<string, string> } {
  const written = new Map<string, string>();
  return {
    request: new Request("https://app.example.com/", { headers: { cookie } }),
    locals: {},
    written,
    cookies: { set: (name, value) => void written.set(name, value) },
  };
}

describe("examples/sessions/deferred-driver", () => {
  it("sets the session's headers on the response the handler returned", async () => {
    const event = eventFor();
    await (await pageSession.use(event)).update({ userId: "user_1a2b" });
    const response = new Response("ok", { headers: { "cache-control": "public, max-age=60" } });

    applySessionHeaders(event, response);

    expect(response.headers.get("vary")).toBe("cookie");
    expect(response.headers.get("cache-control")).toBe("max-age=60, private");
    expect(event.written.get("__Host-unjwt-jwe")).toBeTruthy();
  });

  it("merges each header once, however many times the session was read", async () => {
    const event = eventFor();
    await pageSession.use(event);
    await pageSession.use(event);
    const response = new Response("ok", { headers: { vary: "accept" } });

    applySessionHeaders(event, response);

    expect(response.headers.get("vary")).toBe("accept, cookie");
    expect(response.headers.has("cache-control")).toBe(false);
  });

  it("reads the session from the request's cookie", async () => {
    const first = eventFor();
    const session = await pageSession.use(first);
    await session.update({ userId: "user_1a2b" });

    const next = eventFor(`__Host-unjwt-jwe=${first.written.get("__Host-unjwt-jwe")}`);

    expect((await pageSession.use(next)).data).toEqual({ userId: "user_1a2b" });
  });
});
