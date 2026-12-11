import { generateJWK } from "unjwt/jwk";

// #region docs
import {
  type CookieAttributes,
  type CookieJar,
  defineJWESession,
  defineSessionDriver,
} from "unjwt/session";

type HeaderRewrite = [name: string, rewrite: (current: string | undefined) => string | undefined];

/** The event of a framework that sets each response header once, and runs a hook on the response before sending it. */
export interface PageEvent {
  request: Request;
  /** Created for this request alone. */
  locals: { sessions?: Record<string, unknown>; headerRewrites?: HeaderRewrite[] };
  /** `set` replaces a cookie this response already set. */
  cookies: { set(name: string, value: string, options: CookieAttributes): void };
}

const pageDriver = defineSessionDriver<PageEvent>({
  prefix: "[page-session]",
  state: (event) => (event.locals.sessions ??= {}),
  header: (event, name) => event.request.headers.get(name),
  cookies: (event): CookieJar<CookieAttributes> => ({
    write: (name, value, attrs) => event.cookies.set(name, value, attrs),
  }),
  rewriteHeader: (event, name, rewrite) => {
    (event.locals.headerRewrites ??= []).push([name, rewrite]);
  },
});

/** Call it from the framework's response hook, on the response the handler returned. */
export function applySessionHeaders(event: PageEvent, response: Response): Response {
  for (const [name, rewrite] of event.locals.headerRewrites ?? []) {
    const value = rewrite(response.headers.get(name) ?? undefined);
    if (value !== undefined) response.headers.set(name, value);
  }
  return response;
}

// #hide const key = the "oct" JWK from SESSION_KEY (see Configure a session)
const key = await generateJWK("A256GCM");
// #endhide

export const pageSession = defineJWESession<{ userId: string }, "7D", PageEvent>(
  { key, maxAge: "7D" },
  { driver: pageDriver },
);
// #endregion
