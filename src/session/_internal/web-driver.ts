import type { SessionDriver } from "./driver.ts";
import { invalidSessionError } from "./contract.ts";
import { webCookieJar } from "./cookie.ts";
import type { WebSessionEvent } from "../types.ts";

/** The state of each request without a `context`, keyed by its `Request` or by the object passed in. */
const requestStates = /* @__PURE__ */ new WeakMap<object, Record<string, unknown>>();

/**
 * The Web session driver: a request event by its `Request` or its `Headers`.
 * `prefix` (default `"[unjwt/session]"`) starts the message of every error a session over it throws, the driver's own included.
 * Every driver it returns shares the state of a request with the others.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function webSessionDriver(options?: { prefix?: string }): SessionDriver<WebSessionEvent> {
  const prefix = options?.prefix ?? "[unjwt/session]";
  return {
    prefix,

    /** `event.context.unjwt` when the event has a `context`, so middleware and handler share one state. Refuses an event that is not a request. */
    state: (event) => {
      requestHeaders(event, prefix);
      if (event.context) return contextState(event.context);
      return sessionsOf(event.req ?? event);
    },

    header: (event, name) => requestHeaders(event, prefix).get(name),

    /** A Web response has no sent signal: the jar writes whenever there is a `res`. */
    cookies: (event) => webCookieJar(event.res),

    /** Rewrites `headers` and `errHeaders` each from its own value. */
    rewriteHeader: (event, name, rewrite) => {
      if (!event.res) return;
      const { headers, errHeaders } = event.res;
      rewriteValue(headers, name, rewrite);
      if (errHeaders) rewriteValue(errHeaders, name, rewrite);
    },
  };
}

/** The Web session driver `defineJWSSession` and `defineJWESession` run on when given none. */
export const defaultWebSessionDriver: SessionDriver<WebSessionEvent> =
  /* @__PURE__ */ webSessionDriver();

/** `req` first, so an event's own `Request` keys the state. An event with `headers` alone is a request by its headers. */
function requestHeaders(event: WebSessionEvent, prefix: string): Headers {
  if (event.req) return webRequest(event.req, prefix).headers;
  if (event.headers) return event.headers;
  throw invalidSessionError(
    `${prefix} use() got a request event with neither "req" nor "headers".`,
  );
}

/** The event's `Request`. A `req` without Web `Headers` (a Node request) is refused. */
function webRequest(req: Request, prefix: string): Request {
  const headers: unknown = req.headers;
  if (typeof headers === "object" && headers !== null && "get" in headers) return req;
  throw invalidSessionError(`${prefix} use() got an event whose "req" is not a web Request.`);
}

/** The `unjwt` slot of a context, created on first use: an existing object is reused, never replaced. */
function contextState(context: Record<string, unknown>): Record<string, unknown> {
  const existing = context.unjwt;
  if (typeof existing === "object" && existing !== null) {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the slot holds the record this driver created
    return existing as Record<string, unknown>;
  }
  const created: Record<string, unknown> = Object.create(null);
  context.unjwt = created;
  return created;
}

/** The state of a request object, created on first use and released with the object. */
function sessionsOf(request: object): Record<string, unknown> {
  const existing = requestStates.get(request);
  if (existing) return existing;
  const created: Record<string, unknown> = Object.create(null);
  requestStates.set(request, created);
  return created;
}

/** Sets `name` to what `rewrite` makes of its current value, unless it returns `undefined`. */
function rewriteValue(
  headers: Headers,
  name: string,
  rewrite: (current: string | undefined) => string | undefined,
): void {
  const value = rewrite(headers.get(name) ?? undefined);
  if (value !== undefined) headers.set(name, value);
}
