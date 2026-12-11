import { parse, serialize } from "cookie-es";
import { mirrorSetCookie } from "./chunked-cookie.ts";
import type { CookieAttributes } from "./cookie-attributes.ts";
import type { CookieJar } from "./driver.ts";

export type { CookieAttributes };

/**
 * A cookie jar over a response's `Headers`: `write` sets its `Set-Cookie` lines through {@link replaceSetCookie}, one line per cookie.
 * Each write is copied to `errHeaders` too: h3 and Nitro send only these for a thrown handler.
 * Without `response`, the jar cannot write and a cookie session is read-only.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function webCookieJar(response?: {
  headers: Headers;
  errHeaders?: Headers;
}): CookieJar<CookieAttributes> {
  if (!response) return {};
  const { headers, errHeaders } = response;

  return {
    write: (name, value, attrs) => {
      const lines = replaceSetCookie(headers.getSetCookie(), name, value, attrs);
      headers.delete("set-cookie");
      for (const line of lines) headers.append("set-cookie", line);
      if (errHeaders) mirrorSetCookie(name, { from: headers, to: errHeaders });
    },
  };
}

/**
 * The cookies of a `Cookie` header value, by name, values percent-decoded. The first of two cookies with one name wins. The record has no prototype.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function parseCookie(header: string): Record<string, string | undefined> {
  return parse(header);
}

/**
 * One `Set-Cookie` line, the value percent-encoded and `path` `"/"` unless `attrs` sets one. Throws a `TypeError` for a name or attribute RFC 6265bis refuses.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function serializeCookie(name: string, value: string, attrs?: CookieAttributes): string {
  return serialize({ path: "/", ...attrs, name, value });
}

/**
 * The `Set-Cookie` lines of a response once it sets cookie `name`: `lines` without the line of the same cookie (name, domain, path, partition),
 * then the line {@link serializeCookie} makes. A `CookieJar` over a response that keeps its `Set-Cookie` lines as a list writes through it.
 * Throws a `TypeError` for a name or attribute RFC 6265bis refuses.
 * @experimental Part of the driver and custom-session API, which may change in any release without a deprecation.
 */
export function replaceSetCookie(
  lines: readonly string[],
  name: string,
  value: string,
  attrs?: CookieAttributes,
): string[] {
  const line = serializeCookie(name, value, attrs);
  const key = cookieKey({ ...attrs, name });

  const kept = lines.filter((existing) => setCookieKey(existing) !== key);

  return [...kept, line];
}

/** The key of the cookie a `Set-Cookie` line sets (RFC 6265 §5.2): its name, then its last `Domain`, `Path` and `Partitioned` attributes. */
function setCookieKey(line: string): string {
  const [pair = "", ...attributes] = line.split(";");
  const cookie: { name: string; domain?: string; path?: string; partitioned?: boolean } = {
    name: pair.slice(0, Math.max(pair.indexOf("="), 0)).trim(),
  };
  for (const attribute of attributes) {
    const separator = attribute.indexOf("=");
    const key = (separator === -1 ? attribute : attribute.slice(0, separator)).trim().toLowerCase();
    const value = separator === -1 ? "" : attribute.slice(separator + 1).trim();
    if (key === "domain") cookie.domain = value;
    else if (key === "path") cookie.path = value;
    else if (key === "partitioned") cookie.partitioned = true;
  }

  return cookieKey(cookie);
}

/** RFC 6265 §5.3 step 11: a cookie is replaced by one of the same name, domain and path. */
function cookieKey(cookie: {
  name: string;
  domain?: string | undefined;
  path?: string | undefined;
  partitioned?: boolean | undefined;
}): string {
  const domain = (cookie.domain || "").replace(/^\./, "").toLowerCase();
  return [cookie.name, domain, cookie.path || "/", cookie.partitioned ? "1" : "0"].join(";");
}
