/**
 * This is a fork of h3 library's session utility functions.
 * @source https://github.com/h3js/h3/blob/b4dce71c256911335f3402d09f30ffad120ad61a/src/utils/session.ts
 * @license MIT https://github.com/h3js/h3/blob/b4dce71c256911335f3402d09f30ffad120ad61a/LICENSE
 */

import { safeJsonParse } from "unsecure/sanitize";
import type { ExpiresIn } from "../../core/types/index.ts";
import { isPlainObject } from "../../utils/guards.ts";
import { resolveExpiresAt } from "./contract.ts";
import type {
  OpenedSession,
  PendingSession,
  SessionBinding,
  SessionCodec,
  SessionCoreConfig,
  SessionKeys,
  SessionStore,
} from "./types.ts";
import type { OpenedSessionState, SessionRecord, SessionState } from "../types.ts";

/** In-flight read of a session, awaited by a second reader on the same request. */
export const kSessionPending: unique symbol = Symbol("unjwt_session_pending");

/** The codec's current time, truncated to whole seconds as in `iat`. */
export function sessionInstant<Config extends SessionCoreConfig>(source: {
  codec: SessionCodec<Config>;
  config: Config;
}): number {
  const now = source.codec.now(source.config);
  return now - (now % 1000);
}

export function mintSessionId(config: SessionCoreConfig): string {
  return config.generateId?.() || crypto.randomUUID();
}

export function emptySession<
  T extends SessionRecord,
  MaxAge extends ExpiresIn | undefined,
  TEvent,
  Config extends SessionCoreConfig,
>(binding: SessionBinding<TEvent, Config>): PendingSession<T, MaxAge> {
  const createdAt = sessionInstant(binding);
  return typedSession<T, MaxAge>({
    id: undefined,
    createdAt,
    expiresAt: resolveExpiresAt(createdAt, { maxAge: binding.config.maxAge }),
    data: Object.create(null),
    token: undefined,
    source: binding.transport.source,
    error: undefined,
  });
}

export function storedSession<T extends SessionRecord, MaxAge extends ExpiresIn | undefined>(
  store: SessionStore,
): PendingSession<T, MaxAge> | undefined {
  const state = store.get();
  return state === undefined ? undefined : typedSession<T, MaxAge>(state);
}

export function blankSession<T extends SessionRecord, MaxAge extends ExpiresIn | undefined>(): Pick<
  SessionState<T, MaxAge>,
  "expiresAt" | "data"
> {
  return typedSession<T, MaxAge>({ expiresAt: undefined, data: {} });
}

export async function openSessionToken<
  T extends SessionRecord,
  MaxAge extends ExpiresIn | undefined,
>(
  keys: SessionKeys,
  options: { token: string; args: Record<string, unknown> },
): Promise<OpenedSessionState<T, MaxAge>> {
  return keys
    .open(options.token, options.args)
    .then((opened) => typedOpened<T, MaxAge>({ ...opened, source: "token" }));
}

/** A copy of the session with its data deep-copied through JSON, unaffected by later changes to the live one. */
export function snapshotSession<S extends { data: Record<string, unknown> }>(session: S): S {
  return { ...session, data: safeJsonParse(JSON.stringify(session.data)) };
}

/**
 * A copy of `value` whose plain objects and arrays are copied and frozen at every level. Functions and other objects stay as they are.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function frozenCopy<T>(value: T): T {
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the copy holds the same members as `value`
  return frozenValue(value, new Map()) as T;
}

function typedSession<T extends SessionRecord, MaxAge extends ExpiresIn | undefined>(
  state: unknown,
): PendingSession<T, MaxAge> {
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- storage and codecs hold session state untyped
  return state as PendingSession<T, MaxAge>;
}

function typedOpened<T extends SessionRecord, MaxAge extends ExpiresIn | undefined>(
  opened: OpenedSession & { source: "token" },
): OpenedSessionState<T, MaxAge> {
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- codecs return session data untyped
  return opened as OpenedSessionState<T, MaxAge>;
}

function frozenValue(value: unknown, seen: Map<object, object>): unknown {
  if (typeof value !== "object" || value === null) return value;
  const known = seen.get(value);
  if (known) return known;
  if (Array.isArray(value)) {
    const copy: unknown[] = [];
    seen.set(value, copy);
    for (const item of value) copy.push(frozenValue(item, seen));
    return Object.freeze(copy);
  }
  if (!isPlainObject(value)) return value;
  const copy: object = Object.create(Object.getPrototypeOf(value));
  seen.set(value, copy);
  for (const key of Object.keys(value)) {
    Object.defineProperty(copy, key, { value: frozenValue(value[key], seen), enumerable: true });
  }
  return Object.freeze(copy);
}
