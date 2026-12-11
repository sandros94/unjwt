import type { ExpirableCookieAttributes } from "./chunked-cookie.ts";

/**
 * Where a session sets the cookies of one response, as a framework exposes them.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export interface CookieJar<A extends ExpirableCookieAttributes = ExpirableCookieAttributes> {
  /**
   * Sets a response cookie, replacing the one this response already set with the same name, domain, path and partition.
   * Omit it when the event cannot send a `Set-Cookie` (a request without a response): a cookie session is then read-only.
   */
  write?(name: string, value: string, attrs: A): void;
}

/**
 * What a framework driver implements. The session reads its token and writes its cookie through these members.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export interface SessionDriver<TEvent> {
  /** Starts the message of every error the session throws. */
  prefix: string;
  /** Returns a record unique to the request, where session state and the name registry are stored. */
  state(event: TEvent): Record<string, unknown>;
  /** Returns a request header by lowercase name. The session reads its cookies from `cookie`, and its token from the session header. */
  header(event: TEvent, name: string): string | null | undefined;
  /** Returns the cookie jar of the event's response. */
  cookies(event: TEvent): CookieJar;
  /**
   * Rewrites the response header `name`, given lowercase: `rewrite` receives the value the response holds, `undefined` when unset, and returns the value to send, or `undefined` to leave the header as it is.
   * The session declares through it the request fields its response depends on (`vary`), and keeps shared caches from storing a response that carries a token (`cache-control`, and `cdn-cache-control` when the response has one).
   * `rewrite` depends on its argument alone, and a second call on its own result changes nothing: call it at once, or queue it and call it on the final headers in the framework's response hook, where a framework sets a header only once.
   * Does nothing when the event has no response.
   */
  rewriteHeader(
    event: TEvent,
    name: string,
    rewrite: (current: string | undefined) => string | undefined,
  ): void;
  /**
   * Returns `false` once the response was sent (Node `headersSent`): a cookie session's `update()` and `clear()` then throw `ERR_SESSION_READONLY_EVENT`, and no session rewrites a response header.
   * Called on every `use()` and `token()`, and before each header rewrite. Omitted, the response stays writable.
   */
  writable?(event: TEvent): boolean;
}
