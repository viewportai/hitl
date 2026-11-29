/** Which values of a request are hidden, and the line every card shows about them. No heavy imports: the terminal
 * channel also runs under Node's type stripping. */
import { formatPath } from "@viewportai/core";

/** Paths (`card.number`, `headers[0].value`) of values a redaction marker replaced or edited, in order. */
export function hiddenPaths(args: unknown): string[] {
  const out: string[] = [];
  const walk = (v: unknown, at: (string | number)[]) => {
    if (typeof v === "string") {
      if (v.includes(REDACTION_MARKER)) out.push(formatPath(at) || "args");
    } else if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) walk(v[i], [...at, i]);
    } else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) walk(x, [...at, k]);
  };
  walk(args, []);
  return out;
}

/** What marks a redacted value (`[redacted hmac:<12 hex>]`, and any other `[redacted` form a custom hook writes). */
export const REDACTION_MARKER = "[redacted";

/** The refusal for an edit that still carries a redaction marker: the marker would run in place of the secret. */
export const EDIT_TOUCHES_REDACTED = {
  code: "hitl.edit_touches_redacted",
  message: "This edit still contains a redacted value; approve without editing, or deny",
} as const;

/** Does any string value anywhere in `v` contain a redaction marker? */
export function hasRedactionMarker(v: unknown): boolean {
  if (typeof v === "string") return v.includes(REDACTION_MARKER);
  if (Array.isArray(v)) return v.some(hasRedactionMarker);
  if (v && typeof v === "object") return Object.values(v).some(hasRedactionMarker);
  return false;
}

/** The line a card shows when anything was hidden: "3 values hidden: a, b, c" (at most 5 paths, then "and N more"). */
export function hiddenLine(hidden: readonly string[] | undefined): string | null {
  if (!hidden || hidden.length === 0) return null;
  const shown = hidden.slice(0, 5).join(", ");
  const more = hidden.length > 5 ? ` and ${hidden.length - 5} more` : "";
  return `${hidden.length} ${hidden.length === 1 ? "value" : "values"} hidden: ${shown}${more}`;
}

/**
 * Bidi controls, invisible and default-ignorable characters a card shows escaped, so text cannot disguise what it
 * says: soft hyphen, combining grapheme joiner, Arabic letter mark, Mongolian vowel separator, zero-width and
 * directional marks, bidi embeddings, overrides and isolates, word joiner and invisible operators, BOM, and the
 * Unicode tag characters (U+E0000-U+E007F). BMP code points as `\\uXXXX`, others as `\\u{XXXXX}` (uppercase hex).
 */
const INVISIBLE =
  // biome-ignore lint/suspicious/noMisleadingCharacterClass: each listed code point is matched on its own, joiners included
  /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;
export const escapeInvisible = (s: string): string =>
  s.replace(INVISIBLE, (c) => {
    const cp = c.codePointAt(0) as number;
    const hex = cp.toString(16).toUpperCase();
    return cp > 0xffff ? `\\u{${hex}}` : `\\u${hex.padStart(4, "0")}`;
  });
