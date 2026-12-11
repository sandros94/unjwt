import { generateJWK } from "unjwt/jwk";

// #region docs
import {
  type CookieAttributes,
  type CookieJar,
  defineJWESession,
  defineSessionDriver,
} from "unjwt/session";

/** The event your framework hands each handler. */
export interface AppEvent {
  request: Request;
  /** Created for this request alone. */
  locals: { sessions?: Record<string, unknown> };
  /** `set` replaces a cookie this response already set. */
  cookies: {
    set(name: string, value: string, options: CookieAttributes): void;
  };
  /** The headers of the response being prepared. */
  responseHeaders: Headers;
  /** `true` once the response has gone out. */
  sent: boolean;
}

const appDriver = defineSessionDriver<AppEvent>({
  prefix: "[app-session]",
  state: (event) => (event.locals.sessions ??= {}),
  header: (event, name) => event.request.headers.get(name),
  cookies: (event): CookieJar<CookieAttributes> => ({
    write: (name, value, attrs) => event.cookies.set(name, value, attrs),
  }),
  rewriteHeader: (event, name, rewrite) => {
    const value = rewrite(event.responseHeaders.get(name) ?? undefined);
    if (value !== undefined) event.responseHeaders.set(name, value);
  },
  writable: (event) => !event.sent,
});

// #hide const key = the "oct" JWK from SESSION_KEY (see Configure a session)
const key = await generateJWK("A256GCM");
// #endhide

export const appSession = defineJWESession<{ userId: string }, "7D", AppEvent>(
  { key, maxAge: "7D" },
  { driver: appDriver },
);
// #endregion
