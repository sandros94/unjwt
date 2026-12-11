import type { SessionDriver } from "./driver.ts";

/** Directives that let a shared cache store what a session writes. */
const SHAREABLE_DIRECTIVES: ReadonlySet<string> = /* @__PURE__ */ new Set(["public", "s-maxage"]);

/** The `Cache-Control` directive a response gets once a session writes to it: `private` for a cookie, `no-store` for a token the caller sends itself. */
export type SessionCacheDirective = "private" | "no-store";

/** Adds `fields` to the response's `Vary` (RFC 9110 §12.5.5), keeping the fields it already lists. A `Vary` holding `*` becomes a bare `*`. */
export function varyResponse<TEvent>(
  driver: SessionDriver<TEvent>,
  event: TEvent,
  fields: readonly string[],
): void {
  if (fields.length === 0 || !isResponseWritable(driver, event)) return;
  driver.rewriteHeader(event, "vary", (current) => mergeVary(current, fields));
}

/**
 * Keeps shared caches from storing the response (RFC 9111 §5.2.2.7, §5.2.2.5): adds `directive` to `Cache-Control`, and to `CDN-Cache-Control` when the response has one (RFC 9213).
 * `public` and `s-maxage` are removed, and a `no-store` already there is kept as it is. A response without `Cache-Control`, or with one that lists no directive, gets `private, no-cache` for `private`.
 */
export function restrictResponse<TEvent>(
  driver: SessionDriver<TEvent>,
  event: TEvent,
  directive: SessionCacheDirective,
): void {
  if (!isResponseWritable(driver, event)) return;

  driver.rewriteHeader(event, "cache-control", (current = "") => {
    const members = splitDirectives(current);
    if (members.length > 0) return restrictDirectives(current, members, directive);
    return directive === "private" ? "private, no-cache" : "no-store";
  });
  driver.rewriteHeader(event, "cdn-cache-control", (current = "") => {
    const members = splitDirectives(current);
    return members.length > 0 ? restrictDirectives(current, members, directive) : undefined;
  });
}

/** Writing a header once the response was sent changes nothing, and some frameworks throw. */
function isResponseWritable<TEvent>(driver: SessionDriver<TEvent>, event: TEvent): boolean {
  return driver.writable?.(event) ?? true;
}

/** `current` with every field of `fields` it lacks, compared case-insensitively. A `*` member makes it a bare `*`. */
function mergeVary(current: string | undefined, fields: readonly string[]): string {
  const members = (current ?? "")
    .split(",")
    .map((member) => member.trim())
    .filter(Boolean);
  if (members.includes("*")) return "*";

  const listed = new Set(members.map((member) => member.toLowerCase()));
  const missing = fields.filter((field) => !listed.has(field));
  if (missing.length === 0 && current !== undefined) return current;

  return [...members, ...missing].join(", ");
}

/**
 * `current`, split into `members`, with `directive` added and `public` and `s-maxage` removed. A list holding `no-store` stays as it is. Every other directive is kept.
 * A member set to `?0`, false in a Structured Fields dictionary (RFC 8941 §3.3.6), counts as absent.
 */
function restrictDirectives(
  current: string,
  members: string[],
  directive: SessionCacheDirective,
): string {
  const names = members.map(directiveName);
  if (names.includes("no-store")) return current;

  const kept = members.filter((_, index) => !SHAREABLE_DIRECTIVES.has(names[index] ?? ""));
  const present = kept.some((member) => member.toLowerCase() === directive);
  if (present && kept.length === members.length) return current;

  return (present ? kept : [...kept, directive]).join(", ");
}

/** The members of a directive list, split at commas outside quoted strings (RFC 9110 §5.6.4). A value with an unterminated quoted string has none. */
function splitDirectives(value: string): string[] {
  const members: string[] = [];
  let start = 0;
  let quoted = false;

  for (let index = 0; index < value.length; index++) {
    const char = value[index];
    if (quoted && char === "\\") index++;
    else if (char === '"') quoted = !quoted;
    else if (char === "," && !quoted) {
      members.push(value.slice(start, index));
      start = index + 1;
    }
  }

  if (quoted) return [];

  members.push(value.slice(start));
  return members.map((member) => member.trim()).filter(Boolean);
}

/** A directive's name, lowercase: what precedes its `=` argument or its `;` parameters. `""` for a directive set to `?0`. */
function directiveName(member: string): string {
  if (/^[^=]*=\s*\?0\s*(?:;|$)/.test(member)) return "";
  return (/^[^=;\s]+/.exec(member)?.[0] ?? "").toLowerCase();
}
