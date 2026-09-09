/**
 * Scope patterns for `scoped_to` edges. Mirrors Python `control_kernel.scope`;
 * keep the two in step.
 *
 *  - exact identifier / path       → equality
 *  - directory prefix ending in `/` → target starts with it
 *  - glob (`src/**`, `*.py`)        → `**` crosses `/`, `*` and `?` do not
 *  - negation (`!.env*`)            → any matching negation rejects the target
 */

const GLOB_CHARS = ["*", "?", "["];

export function isGlob(pattern) {
  return GLOB_CHARS.some((ch) => pattern.includes(ch));
}

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\\/]/g, "\\$&");
}

function globToRegex(pattern) {
  let out = "";
  let i = 0;
  const n = pattern.length;
  while (i < n) {
    const ch = pattern[i];
    if (ch === "*") {
      if (pattern.startsWith("**", i)) {
        i += 2;
        if (i < n && pattern[i] === "/") {
          out += "(?:.*/)?";
          i += 1;
        } else {
          out += ".*";
        }
        continue;
      }
      out += "[^/]*";
    } else if (ch === "?") {
      out += "[^/]";
    } else if (ch === "[") {
      const close = pattern.indexOf("]", i + 1);
      if (close === -1) {
        out += escapeRegex(ch);
      } else {
        let body = pattern.slice(i + 1, close);
        if (body.startsWith("!")) body = "^" + body.slice(1);
        out += "[" + body.replace(/\\/g, "\\\\") + "]";
        i = close;
      }
    } else {
      out += escapeRegex(ch);
    }
    i += 1;
  }
  return new RegExp("^" + out + "$");
}

export function scopePatternMatches(pattern, target) {
  if (pattern === target) return true;
  if (!pattern) return false;
  if (pattern.endsWith("/") && !isGlob(pattern)) return target.startsWith(pattern);
  if (isGlob(pattern)) return globToRegex(pattern).test(target);
  return false;
}

export function scopeSetMatches(scopes, target) {
  const listed = (scopes || []).filter(Boolean);
  if (!listed.length) return true;
  const positives = listed.filter((s) => !s.startsWith("!"));
  const negatives = listed.filter((s) => s.startsWith("!")).map((s) => s.slice(1));
  if (target === null || target === undefined || target === "") return !positives.length;
  if (negatives.some((n) => scopePatternMatches(n, target))) return false;
  if (!positives.length) return true;
  return positives.some((p) => scopePatternMatches(p, target));
}
