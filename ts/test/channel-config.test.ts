import { describe, expect, it } from "vitest";
import { defaultFetch, env, renderArgs, required } from "../src/channel/util.js";
import { fromBase64, hmacSha256, timingSafeEqual, toHex, verifyStandardWebhook } from "../src/crypto/index.js";
import type { PolicyError } from "../src/errors.js";
import { Policy } from "../src/policy/policy.js";
import { slack } from "../src/slack/index.js";
import { webhook } from "../src/webhook/index.js";

const _codes = (doc: Record<string, unknown>): string[] => {
  try {
    Policy.fromObject(doc);
  } catch (e) {
    return (e as PolicyError).issues.map((i) => `${i.path}:${i.code}`);
  }
  return [];
};

describe("channel utilities and config", () => {
  it("env, required, renderArgs, defaultFetch", () => {
    process.env.VIEWPORT_HITL_TEST_X = "1";
    expect(env("VIEWPORT_HITL_TEST_X")).toBe("1");
    expect(env("VIEWPORT_HITL_TEST_MISSING")).toBeUndefined();
    expect(() => required(undefined, "Thing", "ENV_X")).toThrow(/ENV_X/);
    expect(renderArgs({ a: "x".repeat(50) }, 10)).toMatchObject({ truncated: true });
    expect(renderArgs({ a: 1 }, 100)).toMatchObject({ truncated: false });
    expect(typeof defaultFetch()).toBe("function");
  });

  it("slack and webhook fail clearly without config or destination", async () => {
    const s = slack({
      token: "t",
      signingSecret: "s",
      fetch: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ ok: false, error: "channel_not_found" }),
        text: async () => "",
      }),
    });
    const r = {
      approval_id: "a",
      tool: "t",
      args: {},
      args_digest: "d",
      digest: "d",
      risk: 0,
      rules: [],
      reason: "",
      requester: null,
      tenant: null,
      expires_at: "",
      approver: "x",
      to: null,
      edits: false,
      answers: ["approve", "deny"] as const,
    };
    await expect(s.deliver?.(r, {})).rejects.toThrow(/No Slack destination/);
    await expect(s.deliver?.({ ...r, to: "#c" }, {})).rejects.toThrow(/channel_not_found/);
    const w = webhook({ secret: "s" });
    expect(w.deliver).toBeUndefined();
    const failing = webhook({
      url: "https://h",
      secret: "s",
      fetch: async () => ({ ok: false, status: 500, json: async () => ({}), text: async () => "" }),
    });
    await expect(failing.deliver?.(r, {})).rejects.toThrow(/answered 500/);
    delete process.env.VIEWPORT_HITL_SLACK_SIGNING_SECRET;
    const rec = slack({ token: "t" }).receiver?.();
    await expect(
      rec?.verify({ method: "POST", path: "", headers: new Headers(), body: "", query: new URLSearchParams() }, 0),
    ).rejects.toThrow(/signing secret/);
  });

  it("crypto helpers", async () => {
    expect(timingSafeEqual("abc", "abc")).toBe(true);
    expect(timingSafeEqual("abc", "abd")).toBe(false);
    expect(timingSafeEqual("abc", "abcd")).toBe(false);
    expect(toHex(await hmacSha256(new Uint8Array([1, 2]), "m"))).toHaveLength(64);
    expect(fromBase64("AQI")).toEqual(new Uint8Array([1, 2]));
    const bad = new Headers({ "webhook-id": "1", "webhook-timestamp": "nope", "webhook-signature": "v1,x" });
    expect(await verifyStandardWebhook("s", bad, "", 0)).toMatchObject({ code: "hitl.signature_invalid" });
    expect(await verifyStandardWebhook("s", new Headers(), "", 0)).toMatchObject({ code: "hitl.signature_missing" });
  });
});
