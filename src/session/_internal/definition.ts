import type { ExpiresIn } from "../../core/types/index.ts";
import type { SessionDriver } from "./driver.ts";
import { resolveExpiresAt, sanitizeSessionUpdate } from "./contract.ts";
import { assertSessionConfig, bindSession, bindToken, transportToken } from "./bind.ts";
import type { SessionActions, SessionBinding, SessionCodec, SessionCoreConfig } from "./types.ts";
import { frozenCopy, mintSessionId, openSessionToken, sessionInstant } from "./core.ts";
import { loadSession } from "./read.ts";
import { sessionActions, sessionManager } from "./write.ts";
import type { SessionDefinition, SessionManager, SessionRecord } from "../types.ts";

/** Binds a frozen copy of a config to a driver and a codec. Checks the copy and resolves its keys at once. Key imports wait for the first `use()`, `issue()` or `open()`. */
export function defineSession<
  T extends SessionRecord,
  MaxAge extends ExpiresIn | undefined,
  TEvent,
  Config extends SessionCoreConfig,
>(
  configured: Config,
  options: {
    driver: SessionDriver<TEvent>;
    codec: SessionCodec<Config>;
  },
): SessionDefinition<T, MaxAge, TEvent> {
  const { driver, codec } = options;
  const config = frozenCopy(configured);
  const name = config.name || codec.defaultName;
  assertSessionConfig(config, { name, prefix: driver.prefix });
  const keys = codec.keys(config);
  const actions: SessionActions<TEvent, Config> = sessionActions();
  const bindOptions = { config, name, driver, codec, keys, actions };

  return {
    use: async (event) => loadedManager<T, MaxAge, TEvent, Config>(bindSession(event, bindOptions)),

    token: (event) => transportToken(bindSession(event, bindOptions)),

    useToken: async (token, tokenOptions) =>
      loadedManager<T, MaxAge, TEvent, Config>(
        bindToken(token, { ...bindOptions, event: tokenOptions?.event }),
      ),

    issue: async (data, issueOptions) => {
      await keys.assertKeys();
      const createdAt = sessionInstant({ codec, config });
      return keys.issue({
        id: mintSessionId(config),
        createdAt,
        expiresAt: resolveExpiresAt(createdAt, { maxAge: issueOptions?.maxAge ?? config.maxAge }),
        data: sanitizeSessionUpdate(data ?? {}, { prefix: driver.prefix }),
        token: undefined,
        source: "token",
        error: undefined,
      });
    },

    open: (token) => openSessionToken<T, MaxAge>(keys, { token, args: {} }),
  };
}

/** Reads the bound session's token, then returns its manager. */
async function loadedManager<
  T extends SessionRecord,
  MaxAge extends ExpiresIn | undefined,
  TEvent,
  Config extends SessionCoreConfig,
>(binding: SessionBinding<TEvent, Config>): Promise<SessionManager<T, MaxAge>> {
  await loadSession<T, MaxAge, TEvent, Config>(binding);

  return sessionManager<T, MaxAge, TEvent, Config>(binding);
}
