import type { ExpiresIn, JWTClaims } from "../core/types/index.ts";
import type { StrictOmit } from "../utils/types.ts";
import type { JWTError } from "../error.ts";

/** The shape session data must match. Its `any` values let an `interface` without an index signature match it. */
// oxlint-disable-next-line typescript/no-explicit-any -- an interface has no implicit index signature
export type SessionRecord = Record<string, any>;

/** The default session data: JWT claims, with `jti` and `iat` always set. */
export interface SessionClaims
  extends Required<Pick<JWTClaims, "jti" | "iat">>, StrictOmit<JWTClaims, "jti" | "iat"> {}

/** Session data without `jti`, `iat`, `exp` and `nbf`, which the session sets on every issue. */
export type SessionData<T extends SessionRecord = SessionClaims> = StrictOmit<
  T,
  "jti" | "iat" | "exp" | "nbf"
>;

/**
 * Where the session's token comes from on this request, decided before it is opened:
 * - `"cookie"`: the session cookie, also when the session header holds the very token of that cookie.
 * - `"header"`: the session header, when it holds any other token or the session has no cookie.
 * - `"token"`: a token in hand (`{ token }`), or a token passed to `open()`.
 */
export type SessionSource = "cookie" | "header" | "token";

/** Why `onUpdate` ran: an `update()` call, or `rolling` reissuing a session that was read. */
export type SessionUpdateTrigger = "update" | "rolling";

/** Why `onError` ran: `"read"` when the request's token could not be opened, else the {@link SessionUpdateTrigger} of the update that failed. */
export type SessionErrorTrigger = "read" | SessionUpdateTrigger;

/** The roll `onRead` receives: whether `rolling` reissues the session after the hook, and a way to keep its token on this request. */
export interface SessionRoll {
  /** `true` when `rolling` reissues this session after the hook. An `update()` in the hook is that reissue, and a `clear()` cancels it. */
  readonly due: boolean;
  /** Keeps `rolling` from reissuing the session after the hook on this request. The next request finds the roll due again. Does nothing when no roll is due, or once the hook has returned. */
  readonly skip: () => void;
}

/** What `update()` merges: a partial data object, or a function of the current data that returns one, or changes that data in place and returns `undefined`. */
export type SessionUpdate<T extends SessionRecord = SessionClaims> =
  | Partial<SessionData<T>>
  | ((oldData: SessionData<T>) => Partial<SessionData<T>> | undefined);

/** The session of one request. Its getters read the current state of that request. */
export interface SessionManager<
  T extends SessionRecord = SessionClaims,
  ConfigMaxAge extends ExpiresIn | undefined = ExpiresIn | undefined,
> {
  /** Session ID (`jti`), `undefined` until a token is read or issued. */
  readonly id: string | undefined;
  /** Issue time in ms, from `iat`. A session without a token holds the time it was created. */
  readonly createdAt: number;
  /** Expiry in ms: `exp`, or `iat + maxAge` when sooner. Always a number when the session has a `maxAge`. */
  readonly expiresAt: ConfigMaxAge extends ExpiresIn ? number : number | undefined;
  /** Session data, without `jti`, `iat`, `exp` and `nbf`. */
  readonly data: SessionData<T>;
  /**
   * The session's token: the one behind its current state, read and opened on this request or issued by `update()`. `undefined` when there is none,
   * when the read failed, and after `clear()`. The token the request carries, whatever its read made of it, is the definition's `token(event)`.
   * On a `"cookie"` session, a token `update()` issues is also written to the cookie. On a `"header"` or `"token"` session it is here alone, and reaches the client only if you send it.
   */
  readonly token: string | undefined;
  /**
   * Where the token of this request comes from, which decides what `update()` and `clear()` reach. It holds for the whole request.
   * - `"cookie"`: `update()` writes the new token to the cookie, and `clear()` expires it.
   * - `"header"` or `"token"`: `update()` re-mints onto `token` and writes nothing, and `clear()` empties the session for this request alone. The client keeps the token it sent, valid until it expires.
   */
  readonly source: SessionSource;
  /**
   * The error the read of this request ended with, the same object its hook received. `undefined` when the request carries no token, when the read
   * succeeded, and after `update()` or `clear()`. Later `use()` calls on the same request return it too.
   * - `ERR_JWT_EXPIRED`: the token is expired, the error `onExpire` received.
   * - `ERR_SESSION_TOKEN_INVALID`: the token failed its checks, the error `onError` received.
   * - `ERR_SESSION_READ_FAILED`: the key lookup threw or returned a key that cannot be used, the error `onError` received.
   *
   * A request without a token is the definition's `token(event)` returning `undefined`. A read that succeeded sets `id`.
   */
  readonly error: JWTError | undefined;
  /**
   * Merges `update` into the data and issues a token with a fresh `jti` and `iat`. `options.maxAge` overrides the config's `maxAge` for this token.
   * A `"cookie"` session writes the token to the response's cookie. A `"header"` or `"token"` session writes nothing: the token is on `token` alone, for you to send. Later requests read the data back through JSON.
   * A failed update rejects and leaves the session as it was. When issuing or the cookie write fails, `onError` runs before it rejects. A throwing `onUpdate` cancels the update the same way, without `onError`.
   * @throws `ERR_SESSION_READONLY_EVENT` if a `"cookie"` session has no response, or the response was already sent.
   * @throws `ERR_INVALID_OPTION` if the update is not a plain object or holds `__proto__`, `constructor` or `prototype`, or `options.maxAge` is not a valid duration.
   * @throws `ERR_SESSION_INVALID` if a `"cookie"` session's token needs more than 16 cookie chunks.
   */
  update: (
    update?: SessionUpdate<T>,
    options?: SessionIssueOptions,
  ) => Promise<SessionManager<T, ConfigMaxAge>>;
  /**
   * Empties the session for the rest of the request and runs `onClear`.
   * A `"cookie"` session with a response expires its cookie. A `"header"` or `"token"` session writes nothing: the client keeps the token it sent, valid until it expires.
   * @throws `ERR_SESSION_READONLY_EVENT` if a `"cookie"` session's response was already sent.
   */
  clear: () => Promise<SessionManager<T, ConfigMaxAge>>;
}

/** The config members every session shares, whether it signs or encrypts its token. */
export interface SessionBaseConfig<MaxAge extends ExpiresIn | undefined = ExpiresIn | undefined> {
  /** Session lifetime: each token gets `exp = iat + maxAge` and its cookie expires then. An incoming token must have `exp` and ends at `exp` or `iat + maxAge`, whichever is sooner. @default undefined (never expires) */
  maxAge?: MaxAge;
  /**
   * Reissues a session read from its cookie. Requires `maxAge`.
   * - `true`: every read reissues.
   * - a duration, shorter than `maxAge`: a read reissues once the token is at least that old. With `maxAge: "1h"` and
   *   `rolling: "15m"`, reads in the first 15 minutes change nothing, and the first read after that issues a fresh hour.
   *
   * A read that cannot write the cookie (no response, or a response already sent) does not reissue. The next request, which sends the same token, does.
   * A session read from the session header or from a token in hand never reissues: its token stays the one the client sent.
   * @default undefined (the session expires at `iat + maxAge` however often it is read)
   */
  rolling?: true | ExpiresIn;
  /** Cookie name, also the base of the default session header. A valid cookie name without a trailing `.<digits>`. `__Host-` and `__Secure-` names get their prefix rules checked. */
  name?: string;
  /**
   * Request header to read a bare or `Bearer` token from: a header name, `true` for `x-<name>-session` (without a `__Host-` or `__Secure-` prefix), or `false` for none.
   * A request that sends it is read from it alone and its cookie is left as it is, unless the header holds the very token of the request's session cookie: that request is a cookie session.
   * A value that is not a token runs `onError`.
   * With no header read and `cookie: false`, the session has no token source and reading it throws `ERR_SESSION_CONFIG_INVALID`. @default undefined (no header is read)
   */
  sessionHeader?: boolean | string;
  /** Session ID (`jti`) generator. @default crypto.randomUUID */
  generateId?: () => string;
}

/** The config a session holds once defined, as its hooks receive it: each property is read-only at every object level. Arrays, functions and `CryptoKey`, `Date` and typed array values keep their types. */
export type ReadonlyConfig<T> = { readonly [K in keyof T]: ReadonlyConfigValue<T[K]> };

/** Lifecycle hooks. A read ends in exactly one of `onRead`, `onExpire` and `onError`. In `onRead`, `session` is the live manager, open to `update()` and `clear()`. `onUpdate` and `onError` get copies, and every `oldSession` is a copy. */
export interface SessionHooks<TSession, TManager, TArgs extends Record<string, unknown>, TConfig> {
  /** Runs once per request, after a token is read and verified. A throw empties the session and rejects the read. */
  onRead?: (
    args: TArgs & {
      session: TManager & { id: string; token: string };
      /** Whether `rolling` reissues this session after the hook, and `skip()` to hold that reissue back on this request. */
      roll: SessionRoll;
      config: TConfig;
    },
  ) => void | Promise<void>;
  /** Runs after `update()` or `rolling` issues a token, before it is written. A throw cancels the update: nothing is written, the session stays as it was, and the call rejects. */
  onUpdate?: (
    args: TArgs & {
      /** The session just issued, its data deep-copied. */
      session: TSession & { id: string; token: string };
      /** The session before the update, its data deep-copied. */
      oldSession: TSession;
      trigger: SessionUpdateTrigger;
      config: TConfig;
    },
  ) => void | Promise<void>;
  /** Runs when `clear()` empties the session. `oldSession` is `undefined` when the session had no `id`, no token and no `error`. */
  onClear?: (
    args: TArgs & {
      oldSession: TSession | undefined;
      config: TConfig;
    },
  ) => void | Promise<void>;
  /** Runs when the incoming token is expired, with its decoded claims and the `ERR_JWT_EXPIRED` error. The session is empty after it. */
  onExpire?: (
    args: TArgs & {
      session: {
        id: string | undefined;
        createdAt: number | undefined;
        expiresAt: number | undefined;
        token: string;
        /** Where the expired token came from. */
        source: SessionSource;
      };
      error: JWTError;
      config: TConfig;
    },
  ) => void | Promise<void>;
  /**
   * Runs when the request's token fails to open for a reason other than expiry, and when an `update()` or a roll fails to issue or write its token. `trigger` names which.
   * `session` and `oldSession` are copies, and `use(event)` returns the live session. The session is empty after a read.
   * - `ERR_SESSION_TOKEN_INVALID`: the token failed its checks, or `onKeyLookup` found no key for it. Its cookie is expired.
   * - `ERR_SESSION_READ_FAILED`: `onKeyLookup` threw, its error as `cause`, or returned a key that cannot be used, an `ERR_JWK_INVALID` as `cause`. The cookie is kept, and `clear()` on the session `use(event)` returns expires it.
   */
  onError?: (
    args: TArgs &
      (
        | {
            /** The session the failed update produced, its data deep-copied. `token` is set when `onUpdate` ran for it. */
            session: TSession & { id: string };
            /** The session before the update, its data deep-copied. */
            oldSession: TSession;
            /** The operation that failed: an `update()` call, or the reissue by `rolling`. */
            trigger: SessionUpdateTrigger;
          }
        | {
            /** An empty copy of the session, with the read's `error`. */
            session: TSession;
            /** `undefined`: a read has no session before it. */
            oldSession: undefined;
            /** The operation that failed: the read of the request's token. */
            trigger: "read";
          }
      ) & {
        // oxlint-disable-next-line typescript/no-explicit-any -- a write-path failure is whatever the cookie write or token issue threw
        error: any;
        config: TConfig;
      },
  ) => void | Promise<void>;
}

/** Overrides for one `update()` or `issue()` call. */
export interface SessionIssueOptions {
  /** Lifetime of this token, in place of the config's `maxAge`. A read under the config's `maxAge` still ends the session at `iat + maxAge`. */
  maxAge?: ExpiresIn;
}

/** Session state for the current request, from the claims of its token. */
export interface SessionState<T extends SessionRecord, MaxAge extends ExpiresIn | undefined> {
  /** Session ID (`jti`), `undefined` until a token is read or issued. */
  id: string | undefined;
  /** Issue time in ms, from the `iat` claim in seconds. */
  createdAt: number;
  /** Expiry in ms, from the `exp` claim in seconds, or `iat + maxAge` when sooner. */
  expiresAt: MaxAge extends ExpiresIn ? number : number | undefined;
  data: SessionData<T>;
  token: string | undefined;
  /** Where the token of this request comes from. */
  source: SessionSource;
  /** The error the read of this request ended with, `ERR_JWT_EXPIRED`, `ERR_SESSION_TOKEN_INVALID` or `ERR_SESSION_READ_FAILED`, the object its hook received. `undefined` when the request carries no token, when the read succeeded, and after `update()` or `clear()`. */
  error: JWTError | undefined;
}

/** Session state that `open()` reads from a token: `id` and `createdAt` are always set, and `source` is `"token"`. */
export type OpenedSessionState<
  T extends SessionRecord,
  MaxAge extends ExpiresIn | undefined,
> = Pick<SessionState<T, MaxAge>, "id" | "createdAt" | "expiresAt" | "data" | "source"> & {
  id: string;
  createdAt: number;
};

/** One session, defined once from its config and used on any request. */
export interface SessionDefinition<
  T extends SessionRecord = SessionClaims,
  MaxAge extends ExpiresIn | undefined = ExpiresIn | undefined,
  TEvent = WebSessionEvent,
> {
  /**
   * Reads the request's session and returns its manager. Later calls on the same request share that state.
   * @throws `ERR_SESSION_CONFIG_INVALID` if the session has no token source, or a session of the other family uses its name on this request.
   * @throws `ERR_SESSION_KEY_INVALID` if a configured key fails to import.
   * @throws `ERR_SESSION_INVALID` if the event is not one the driver can use, or a roll issues a token that needs more than 16 cookie chunks.
   */
  use: (event: TEvent) => Promise<SessionManager<T, MaxAge>>;
  /**
   * Returns the transport's token, unopened: the one the request carries (the session header when it is present and differs from
   * the cookie, otherwise the cookie) whatever `use()` made of it, or the one `update()` issued on this request. `undefined` when the request
   * carries none, and after `clear()`. A failed read leaves it as sent, so a caller can forward or log it and tell no token from one that could
   * not be checked. The token behind the session's state, `undefined` once a read fails, is the manager's `token`.
   */
  token: (event: TEvent) => string | undefined;
  /**
   * Reads a token you hold, from a link, a message body or a queue, and returns its manager. The token goes through the checks and hooks of a request's token,
   * and the hooks get `options.event` as their `event`. No request field is read and no response is written: `update()` puts the new token on the manager's
   * `token` alone, `clear()` empties the session, and `rolling` never reissues it. Each call has a state of its own. `undefined` is an empty session.
   * @throws `ERR_SESSION_KEY_INVALID` if a configured key fails to import.
   */
  useToken: (
    token: string | undefined,
    options?: { event?: TEvent },
  ) => Promise<SessionManager<T, MaxAge>>;
  /** Returns a token for `data` with a fresh `jti` and `iat`, and `exp` from `maxAge` (`options.maxAge` overrides it). Reads and writes no request. @throws `ERR_INVALID_OPTION` if `data` is not a plain object or holds `__proto__`, `constructor` or `prototype`. */
  issue: (data?: Partial<SessionData<T>>, options?: SessionIssueOptions) => Promise<string>;
  /**
   * Opens a token into session state. Checks `typ`, the algorithms the keys serve, `jti`, `iat`, and `exp` when `maxAge` is set. The key lookup hook receives no event.
   * @throws `ERR_JWT_EXPIRED` if the token is expired.
   * @throws `ERR_SESSION_TOKEN_INVALID` if the token fails any other check.
   * @throws `ERR_SESSION_READ_FAILED` if the key lookup hook throws or returns a key that cannot be used.
   */
  open: (token: string) => Promise<OpenedSessionState<T, MaxAge>>;
}

interface WebSessionEventBase {
  /**
   * The response being prepared. Without it a cookie session is read-only, and no response gets the session's `Vary` or `Cache-Control`.
   * Each cookie write and each of those headers lands in `errHeaders` too: h3 and Nitro send only these for a thrown handler.
   */
  readonly res?: { readonly headers: Headers; readonly errHeaders?: Headers };
  /** Per-request state shared with the framework. Sessions are stored in its `unjwt` member. Without it, state is keyed on `req`, else on the event. */
  readonly context?: Record<string, unknown>;
}

/**
 * What the Web session driver accepts: a request event, by its `Request` or by its `Headers` (a `Request` itself, a WebSocket upgrade request).
 * `req` is read first. Any other shape throws `ERR_SESSION_INVALID`.
 */
export type WebSessionEvent = WebSessionEventBase &
  (
    | { readonly req: Request; readonly headers?: Headers }
    | { readonly headers: Headers; readonly req?: Request }
  );

type ReadonlyConfigValue<V> = V extends
  | ((...args: never) => unknown)
  | CryptoKey
  | Date
  | ArrayBufferView
  ? V
  : V extends readonly unknown[]
    ? { [K in keyof V]: ReadonlyConfigValue<V[K]> }
    : V extends object
      ? ReadonlyConfig<V>
      : V;
