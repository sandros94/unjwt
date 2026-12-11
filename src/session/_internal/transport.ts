import { quoteTokenValue } from "../../utils/_internal/text.ts";
import {
  type ChunkedCookieStore,
  type ExpirableCookieAttributes,
  countChunks,
  readChunked,
  removeChunked,
  writeChunked,
} from "./chunked-cookie.ts";
import type { CookieAttributes } from "./cookie-attributes.ts";
import { parseCookie } from "./cookie.ts";
import type { SessionDriver } from "./driver.ts";
import { restrictResponse, varyResponse } from "./cache-headers.ts";
import type { SessionSource } from "../types.ts";
import { invalidConfigError, isToken, readOnlyEventError } from "./contract.ts";

/** The cookies of one request, in a slot of its state record: those it sent, and those its response set, `""` once deleted. */
const kRequestCookies: unique symbol = Symbol("unjwt_session_cookies");

/**
 * The token sources of one session, and the attributes its cookie is written with.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export interface SessionTransportOptions {
  /** Session name: the cookie name, and the base of the default session header. */
  name: string;
  /** Request header to read the token from, before the cookie: a name, or `true` for `x-<name>-session`. Unset or `false` reads no header. */
  sessionHeader?: boolean | string;
  /** The cookie's attributes and the chunk size its token is split at (`4000` when unset), or `false` for no cookie. */
  cookie: false | { attrs: CookieAttributes; chunkMaxLength?: number };
}

/**
 * How one session reads its token from the request and writes it to the response.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export interface SessionTransport {
  /** Where the token is read from: a token in hand, the session header, or the cookie. Only a cookie is written back. */
  source: SessionSource;
  /** The session header's token, else the cookie this response set, else the request's. Absent without a token source. */
  read?: () => string | undefined;
  /** The session header the request sent, by its lowercase name, when it holds neither a bare token nor `Bearer <token>`. The session decides how to report it. */
  malformed?: { header: string };
  /**
   * Writes the token to the cookie, split into chunks past `chunkMaxLength`, and returns `true`. With `expiresAt` (ms), the cookie gets that `expires` and no
   * `maxAge`, which would take precedence (RFC 6265 §5.3). Once the response was sent, writes nothing and returns `false`.
   * Present when the session reads its token from a cookie the event can write.
   * @throws `ERR_SESSION_INVALID` if the token needs more than 16 cookie chunks.
   */
  write?: (token: string, options?: { expiresAt?: number }) => boolean;
  /**
   * Checks that `write` can take the token, and writes nothing. Present when `write` is.
   * @throws `ERR_SESSION_INVALID` if the token needs more than 16 cookie chunks.
   */
  assertFits?: (token: string) => void;
  /**
   * Expires the cookie and every chunk, and returns `true`. Once the response was sent, writes nothing and returns `false`.
   * Present when the session reads its token from a cookie the event can write.
   */
  drop?: () => boolean;
  /**
   * Marks the response as carrying a token issued on this request that the caller sends itself: `Cache-Control: no-store` (RFC 6749 §5.1).
   * Present on a header transport. A cookie transport marks the responses `write` and `drop` change.
   */
  issued?: () => void;
  /** The session reads its token from a cookie, but the event cannot write one (a request without a response). */
  readonly: boolean;
  /** Whether the response can still change. `false` once it was sent. */
  writable: () => boolean;
}

/**
 * Resolves the transport of one request, before any token is opened: the session header the request sends, else the cookie.
 * A header that holds the very token of the request's cookie is the cookie. Any other header is read alone, the cookie left as it is.
 * A header token is reissued onto the session only. Only a cookie session writes back. Cookies are read from the request's `cookie` header,
 * and those the response already set win, so every session on the request reads the same cookie.
 * The response gets `Vary` with the fields the session reads, `cookie` and the session header, whether the request sends them or not.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function resolveSessionTransport<TEvent>(
  driver: SessionDriver<TEvent>,
  event: TEvent,
  options: SessionTransportOptions,
): SessionTransport {
  varyResponse(driver, event, requestFields(options));
  const issued = () => restrictResponse(driver, event, "no-store");

  const { name, cookie } = options;
  const header = presentedHeader(driver, event, options);
  if (cookie === false) return headerTransport(options, { header, issued });
  const cookies = requestCookies(driver, event);
  const sent = (key: string) => cookies.sent[key];
  if (
    header &&
    (header.token === undefined || header.token !== readChunked({ read: sent }, name))
  ) {
    return headerTransport(options, { header, issued });
  }

  const read = (key: string) => (cookies.set.has(key) ? cookies.set.get(key) : sent(key));
  const jar = driver.cookies(event);
  const write = jar.write?.bind(jar);
  const transport: SessionTransport = {
    source: "cookie",
    read: () => readChunked({ read }, name) || undefined,
    readonly: !write,
    writable: () => driver.writable?.(event) ?? true,
  };
  if (!write) return transport;

  const store: ChunkedCookieStore<ExpirableCookieAttributes> = {
    read,
    write: (key, value, attrs) => {
      write(key, value, attrs);
      cookies.set.set(key, value);
    },
  };

  const { attrs, chunkMaxLength } = cookie;
  transport.write = (token, { expiresAt } = {}) => {
    if (!transport.writable()) return false;
    const written =
      expiresAt === undefined
        ? { ...attrs }
        : { ...attrs, expires: new Date(expiresAt), maxAge: undefined };
    restrictResponse(driver, event, "private");
    writeChunked(store, name, token, { attrs: written, chunkMaxLength, prefix: driver.prefix });
    return true;
  };
  transport.assertFits = (token) => {
    countChunks(token, { chunkMaxLength, prefix: driver.prefix });
  };
  transport.drop = () => {
    if (!transport.writable()) return false;
    restrictResponse(driver, event, "private");
    removeChunked(store, name, { attrs });
    return true;
  };
  return transport;
}

/**
 * Throws `ERR_SESSION_CONFIG_INVALID` for a transport without a reader: the session has no token source to read or clear.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function assertSessionTokenSource(
  transport: SessionTransport,
  options: { prefix: string },
): asserts transport is SessionTransport & { read: () => string | undefined } {
  if (!transport.read) {
    throw invalidConfigError(
      `${options.prefix} Session has no token source, enable "cookie" or "sessionHeader".`,
    );
  }
}

/**
 * Throws `ERR_SESSION_READONLY_EVENT` on an update when a cookie session cannot write its cookie, and on an update or clear once the response was sent.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function assertSessionWritable(
  transport: SessionTransport,
  options: { operation: "update" | "clear"; prefix: string },
): void {
  const { operation, prefix } = options;
  if (operation === "update" && transport.readonly) {
    throw readOnlyEventError(`${prefix} Cannot update session on read-only event.`);
  }
  if (!transport.writable()) {
    throw readOnlyEventError(
      `${prefix} Cannot update/clear session: the response was already sent.`,
    );
  }
}

/**
 * Refuses a `sessionHeader` that is neither a boolean nor a header name (RFC 7230 §3.2).
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function assertSessionHeader(header: unknown, options: { prefix: string }): void {
  if (header === undefined || typeof header === "boolean") return;
  if (isToken(header)) return;
  throw invalidConfigError(
    `${options.prefix} Session "sessionHeader" must be true, false or a header name (got ${quoteTokenValue(header)}).`,
  );
}

/** The configured header, else `x-<name>-session` without a `__Host-`/`__Secure-` prefix. */
export function sessionHeaderName(
  sessionName: string,
  configured: boolean | string | undefined,
): string {
  if (typeof configured === "string") return configured.toLowerCase();
  // RFC 6265bis §4.1.3: cookie prefixes are matched case-insensitively.
  const bare = sessionName.replace(/^__(?:host|secure)-/i, "");
  return `x-${bare.toLowerCase()}-session`;
}

/** A bare token or `Bearer <token>` (RFC 7235 §2.1, case-insensitive). Any other value is `undefined`. */
export function headerToken(value: string | null | undefined): string | undefined {
  if (typeof value !== "string") return undefined;
  const words = value.trim().split(/\s+/);
  const [first = "", second] = words;
  if (/^bearer$/i.test(first)) return words.length === 2 ? second : undefined;
  return words.length === 1 && first ? first : undefined;
}

/** The session header that `sessionHeader` enables, when the request sends it. A value without a token names the header as malformed. */
function presentedHeader<TEvent>(
  driver: SessionDriver<TEvent>,
  event: TEvent,
  options: SessionTransportOptions,
): { token: string | undefined; malformed?: { header: string } } | undefined {
  const { name, sessionHeader } = options;
  if (!readsHeader(options)) return undefined;
  const header = sessionHeaderName(name, sessionHeader);
  const value = driver.header(event, header);
  if (typeof value !== "string") return undefined;
  const token = headerToken(value);
  if (token) return { token };
  return { token: undefined, malformed: { header } };
}

/** Reads the session header when `sessionHeader` enables it, and writes nothing back. */
function headerTransport(
  options: SessionTransportOptions,
  presented: { header: ReturnType<typeof presentedHeader>; issued: () => void },
): SessionTransport {
  const { header, issued } = presented;
  return {
    source: "header",
    read: readsHeader(options) ? () => header?.token : undefined,
    malformed: header?.malformed,
    issued,
    readonly: false,
    writable: () => true,
  };
}

/** The request fields the session reads: `cookie` unless `cookie` is `false`, and the session header when `sessionHeader` enables it. */
function requestFields(options: SessionTransportOptions): string[] {
  const fields = options.cookie === false ? [] : ["cookie"];
  if (readsHeader(options)) fields.push(sessionHeaderName(options.name, options.sessionHeader));
  return fields;
}

/** `sessionHeader: true` or a name enables the header, read before the cookie. Unset or `false`, no header is read. */
function readsHeader(options: SessionTransportOptions): boolean {
  return options.sessionHeader !== undefined && options.sessionHeader !== false;
}

/** The cookies of the request, parsed from its `cookie` header on first use, and those its response set. Shared by every session on the request. */
function requestCookies<TEvent>(
  driver: SessionDriver<TEvent>,
  event: TEvent,
): { sent: Record<string, string | undefined>; set: Map<string, string> } {
  const holder: {
    [kRequestCookies]?: { sent: Record<string, string | undefined>; set: Map<string, string> };
  } = driver.state(event);
  return (holder[kRequestCookies] ||= {
    sent: parseCookie(driver.header(event, "cookie") ?? ""),
    set: new Map(),
  });
}
