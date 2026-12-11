// #region event
import {
  type CookieAttributes,
  type CookieJar,
  type SessionConfigJWS,
  defineJWSSession,
  defineSessionDriver,
  replaceSetCookie,
} from "unjwt/session";

/** The request and response pair an Express handler receives, as far as sessions need it. */
export interface ExpressEvent {
  req: { headers: Record<string, string | string[] | undefined>; body?: unknown };
  res: {
    locals: Record<string, unknown>;
    headersSent: boolean;
    statusCode: number;
    getHeader(name: string): number | string | string[] | undefined;
    setHeader(name: string, value: string | string[]): unknown;
    end(body?: string): unknown;
  };
}
// #endregion

// #region driver
export const express = defineSessionDriver<ExpressEvent>({
  prefix: "[express-session]",
  state: ({ res }) => (res.locals.sessions ??= {}) as Record<string, unknown>,
  header: ({ req }, name) => {
    const value = req.headers[name];
    return Array.isArray(value) ? value.join(", ") : value;
  },
  cookies: ({ res }): CookieJar<CookieAttributes> => ({
    write: (name, value, attrs) => {
      const current = res.getHeader("set-cookie") ?? [];
      const lines = Array.isArray(current) ? current : [String(current)];
      res.setHeader("set-cookie", replaceSetCookie(lines, name, value, attrs));
    },
  }),
  rewriteHeader: ({ res }, name, rewrite) => {
    const current = res.getHeader(name);
    const value = rewrite(Array.isArray(current) ? current.join(", ") : current?.toString());
    if (value !== undefined) res.setHeader(name, value);
  },
  writable: ({ res }) => !res.headersSent,
});
// #endregion

// #region session
const SESSION_KEY = process.env.SESSION_KEY;
if (!SESSION_KEY) throw new Error("SESSION_KEY is not set");

interface SessionData {
  user: string;
}

const config: SessionConfigJWS<SessionData, "1h", ExpressEvent> = {
  key: JSON.parse(SESSION_KEY),
  maxAge: "1h",
  rolling: "15m",
};

export const appSession = defineJWSSession(config, { driver: express });

export async function login({ req, res }: ExpressEvent) {
  const body = req.body as { user?: unknown } | undefined;
  if (typeof body?.user !== "string") return send(res, 400, { message: "user required" });
  const session = await appSession.use({ req, res });
  await session.update({ user: body.user });
  send(res, 200, { user: session.data.user });
}

export async function me({ req, res }: ExpressEvent) {
  const session = await appSession.use({ req, res });
  if (!session.id) return send(res, 401, { message: "Sign in first" });
  send(res, 200, session.data);
}

export async function logout({ req, res }: ExpressEvent) {
  const session = await appSession.use({ req, res });
  await session.clear();
  send(res, 200, { ok: true });
}
// #endregion

// #region helpers
function send(res: ExpressEvent["res"], status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify(body));
}
// #endregion
