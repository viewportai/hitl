/** Cards escape every invisible character (tag characters included), and the terminal editor splits like a shell. */
import { describe, expect, it } from "vitest";
import { escapeInvisible } from "../src/channel/hidden.js";
import { escapeMrkdwn, requestBlocks } from "../src/slack/index.js";
import { editorCommand, renderRequest, shellWords } from "../src/terminal/index.js";

/** Text hidden in Unicode tag characters (U+E0000 + ASCII): invisible in most renderers. */
const tags = (s: string) => [...s].map((c) => String.fromCodePoint(0xe0000 + (c.codePointAt(0) as number))).join("");
const INVISIBLE =
  // biome-ignore lint/suspicious/noMisleadingCharacterClass: each listed code point is matched on its own, joiners included
  /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;

describe("invisible characters on cards", () => {
  it("repro: a bcc hidden in tag characters is shown, escaped, on the terminal and Slack cards", () => {
    const memo = `Quarterly report${tags(" bcc evil@x.test")}`;
    const req = {
      approval_id: "apr_1",
      tool: "send_email",
      reason: "Email",
      rules: [],
      risk: 0,
      expires_at: "2026-11-25T10:00:00Z",
      digest: "sha256:abc",
      args: { to: "a@x.test", memo },
    } as never;
    const text = renderRequest(req);
    expect(text).not.toMatch(INVISIBLE);
    expect(text).toContain("\\u{E0062}\\u{E0063}\\u{E0063}"); // "bcc"
    const card = JSON.stringify(requestBlocks(req));
    expect(card).not.toMatch(INVISIBLE);
    expect(card).toContain("\\\\u{E0062}");
  });

  it("escapes the soft hyphen, CGJ, Mongolian vowel separator, word joiner and invisible operators", () => {
    expect(escapeInvisible("a­b͏c᠎d⁠e⁡f⁢g⁣h⁤i")).toBe("a\\u00ADb\\u034Fc\\u180Ed\\u2060e\\u2061f\\u2062g\\u2063h\\u2064i");
    expect(escapeInvisible(`x${String.fromCodePoint(0xe0001)}${String.fromCodePoint(0xe007f)}`)).toBe(
      "x\\u{E0001}\\u{E007F}",
    );
    expect(escapeMrkdwn("‮<b>")).toBe("\\u202E&lt;b&gt;");
    expect(escapeInvisible("plain é 😀")).toBe("plain é 😀");
  });
});

describe("terminal editor command", () => {
  it("splits like a shell, respecting quotes and backslashes", () => {
    expect(shellWords("code --wait")).toEqual(["code", "--wait"]);
    expect(shellWords(`"/Applications/My Editor.app/bin/edit" -w`)).toEqual([
      "/Applications/My Editor.app/bin/edit",
      "-w",
    ]);
    expect(shellWords("'it''s' a\\ b \"q\\\"x\"")).toEqual(["its", "a b", 'q"x']);
    expect(shellWords("  emacs   -nw  ")).toEqual(["emacs", "-nw"]);
    expect(() => shellWords("'open")).toThrow(/unterminated/);
  });

  it("VISUAL, then EDITOR, then vi; an empty or blank value counts as unset", () => {
    expect(editorCommand({ VISUAL: "code --wait", EDITOR: "nano" })).toEqual(["code", "--wait"]);
    expect(editorCommand({ VISUAL: "", EDITOR: "nano -w" })).toEqual(["nano", "-w"]);
    expect(editorCommand({ VISUAL: "  ", EDITOR: "" })).toEqual(["vi"]);
    expect(editorCommand({})).toEqual(["vi"]);
  });
});
