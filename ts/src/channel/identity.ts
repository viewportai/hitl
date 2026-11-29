/** Reviewer identities every inbound channel and the lifecycle check. No heavy imports (the terminal runs stripped). */

// biome-ignore lint/suspicious/noControlCharactersInRegex: rejecting control characters is the point
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

/** The refusal for a review that names no reviewer (empty, blank, or control characters in `by`). */
export const BAD_REVIEWER = { code: "hitl.bad_request", message: "by must name the reviewer" } as const;

/**
 * Does `by` name a reviewer? The part after its channel namespace (`webhook:<channel>:` for a webhook id) must be
 * non-empty, not only whitespace, and free of control characters.
 */
export function reviewerNamed(by: string): boolean {
  if (typeof by !== "string" || by.length === 0 || CONTROL.test(by)) return false;
  let user = by;
  const j = by.startsWith("webhook:") ? by.indexOf(":", 8) : -1;
  if (j > 8) user = by.slice(j + 1);
  else if (by.includes(":")) user = by.slice(by.indexOf(":") + 1);
  return user.trim().length > 0;
}

/** The 400 body a channel answers with for such a review. */
export const BAD_REVIEWER_BODY = `${BAD_REVIEWER.code}: ${BAD_REVIEWER.message}`;
