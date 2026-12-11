import type { ExpiresIn } from "../../core/types/index.ts";
import { type CookieAttributes, DEFAULT_SESSION_COOKIE } from "./cookie-attributes.ts";
import { storedSession } from "./core.ts";
import {
  assertCookiePrefix,
  assertRolling,
  assertSessionName,
  invalidConfigError,
} from "./contract.ts";
import type { HeldToken, SessionBinding, SessionCoreConfig, SessionStore } from "./types.ts";
import {
  type SessionTransport,
  type SessionTransportOptions,
  assertSessionHeader,
  assertSessionTokenSource,
  resolveSessionTransport,
} from "./transport.ts";

/** The session names bound on one request, in a slot of its state record. */
const kSessionNames: unique symbol = Symbol("unjwt_session_names");

/** The tokens the transports of one request hold, one per session slot. */
const kHeldTokens: unique symbol = Symbol("unjwt_session_held_tokens");

/**
 * The members of a session config that {@link assertSessionConfig} checks.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export interface SessionConfigChecks {
  /** Request header to read the token from: a name, or `true` for `x-<name>-session`. */
  sessionHeader?: boolean | string;
  /** Cookie attributes over the defaults, or `false` for no cookie. */
  cookie?: false | (CookieAttributes & { chunkMaxLength?: number });
  /** Session lifetime. */
  maxAge?: ExpiresIn;
  /** Reissues a session read from its cookie: on every read with `true`, else once the token is that old. Requires `maxAge`, and is shorter than it. */
  rolling?: true | ExpiresIn;
}

/**
 * Checks what the config alone decides: its name, session header, cookie prefix over `defaultCookie`, and `rolling`.
 * `defaultCookie` is {@link DEFAULT_SESSION_COOKIE} when unset.
 * @throws `ERR_SESSION_CONFIG_INVALID` if `name` is not a cookie name or ends in a dot and digits, `sessionHeader` is not a header name,
 * a `__Host-` or `__Secure-` cookie's attributes break its prefix rules, or `rolling` has no `maxAge` or is not shorter than it. The message starts with `prefix`.
 * @throws `ERR_INVALID_OPTION` if `rolling` is neither `true` nor a duration.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function assertSessionConfig(
  config: SessionConfigChecks,
  options: { name: string; prefix: string; defaultCookie?: CookieAttributes },
): void {
  const { name, prefix, defaultCookie = DEFAULT_SESSION_COOKIE } = options;
  assertSessionName(name, { prefix });
  assertSessionHeader(config.sessionHeader, { prefix });
  if (config.cookie !== false) {
    assertCookiePrefix(name, { ...defaultCookie, ...config.cookie }, { prefix });
  }
  assertRolling(config, { prefix });
}

/**
 * The transport options of a session config: its session header, and its cookie attributes over `defaultCookie` with `chunkMaxLength` set apart.
 * `defaultCookie` is {@link DEFAULT_SESSION_COOKIE} when unset. `cookie: false` is no cookie.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function sessionTransportOptions(
  config: Pick<SessionConfigChecks, "sessionHeader" | "cookie">,
  options: { name: string; defaultCookie?: CookieAttributes },
): SessionTransportOptions {
  const { name, defaultCookie = DEFAULT_SESSION_COOKIE } = options;
  const { sessionHeader } = config;
  if (config.cookie === false) return { name, sessionHeader, cookie: false };
  const { chunkMaxLength, ...configured } = config.cookie || {};
  return {
    name,
    sessionHeader,
    cookie: { attrs: { ...defaultCookie, ...configured }, chunkMaxLength },
  };
}

/**
 * Claims a session name on one request: one name is one cookie, so the first family to claim a name on a request keeps it.
 * `state` is `driver.state(event)`. The same family may claim a name again on the same request.
 * @throws `ERR_SESSION_CONFIG_INVALID` if another family already claimed `name` on this request. The message starts with `prefix`.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function claimSessionName(
  state: Record<string, unknown>,
  options: { name: string; family: string; prefix: string },
): void {
  const { name, family, prefix } = options;
  const holder: { [kSessionNames]?: Map<string, string> } = state;
  const registry = (holder[kSessionNames] ||= new Map());
  const held = registry.get(name);
  if (held === undefined) {
    registry.set(name, family);
    return;
  }
  if (held === family) return;
  throw invalidConfigError(
    `${prefix} Session name "${name}" is already used by a ${held.toUpperCase()} session on this request.`,
  );
}

/** Registers the session's name on the request and resolves its token transport. The config is checked when the session is defined. */
export function bindSession<TEvent, Config extends SessionCoreConfig>(
  event: TEvent,
  options: SessionBindOptions<TEvent, Config>,
): SessionBinding<TEvent, Config> {
  const { config, name, driver, codec } = options;
  const record = driver.state(event);
  claimSessionName(record, { name, family: codec.family, prefix: driver.prefix });

  const transport = resolveSessionTransport(
    driver,
    event,
    sessionTransportOptions(config, { name }),
  );

  return sessionBinding(record, { ...options, args: { event }, transport });
}

/** Binds a token in hand: a state of its own, no request field read, and `event` passed to the hooks alone. */
export function bindToken<TEvent, Config extends SessionCoreConfig>(
  token: string | undefined,
  options: SessionBindOptions<TEvent, Config> & { event?: TEvent },
): SessionBinding<TEvent, Config> {
  const { event, ...bindOptions } = options;
  const transport: SessionTransport = {
    source: "token",
    read: () => token,
    readonly: false,
    writable: () => true,
  };

  return sessionBinding(Object.create(null), { ...bindOptions, args: { event }, transport });
}

/** The token behind the session's current state: `undefined` after a failed read or `clear()`. Before any read, the one its transport reads. */
export function sessionToken<TEvent, Config extends SessionCoreConfig>(
  binding: SessionBinding<TEvent, Config>,
): string | undefined {
  const { transport } = binding;
  assertSessionTokenSource(transport, { prefix: binding.driver.prefix });
  const session = storedSession(binding.store);
  return session ? session.token : transport.read();
}

/** The token the transport holds, unopened: the one it read whatever the read's outcome, the one `update()` issued, none after `clear()`. Before any read, the one it reads. */
export function transportToken<TEvent, Config extends SessionCoreConfig>(
  binding: SessionBinding<TEvent, Config>,
): string | undefined {
  const { transport } = binding;
  assertSessionTokenSource(transport, { prefix: binding.driver.prefix });
  const held = binding.held.get();
  return held ? held.token : transport.read();
}

/** What binds a session, besides the event or token it is bound to. */
type SessionBindOptions<TEvent, Config extends SessionCoreConfig> = Pick<
  SessionBinding<TEvent, Config>,
  "config" | "name" | "driver" | "codec" | "keys" | "actions"
>;

/** Session store over a per-request record, one slot per session. */
export function recordSlotStore(record: Record<string, unknown>, slot: string): SessionStore {
  return {
    get: () => record[slot],
    set: (state) => {
      record[slot] = state;
    },
  };
}

function heldTokenSlot(record: Record<string, unknown>, slot: string): HeldToken {
  const holder: { [kHeldTokens]?: Map<string, string | undefined> } = record;
  const held = (holder[kHeldTokens] ||= new Map());
  return {
    get: () => (held.has(slot) ? { token: held.get(slot) } : undefined),
    set: (token) => {
      held.set(slot, token);
    },
  };
}

/** A binding over `record`, its store and held token in the session's slot. */
function sessionBinding<TEvent, Config extends SessionCoreConfig>(
  record: Record<string, unknown>,
  options: SessionBindOptions<TEvent, Config> &
    Pick<SessionBinding<TEvent, Config>, "args" | "transport">,
): SessionBinding<TEvent, Config> {
  const slot = `${options.codec.family}:${options.name}`;

  return {
    ...options,
    store: recordSlotStore(record, slot),
    held: heldTokenSlot(record, slot),
  };
}
