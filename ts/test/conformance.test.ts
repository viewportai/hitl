/**
 * TypeScript runner for spec/conformance (contract in scripts/conformance.mjs). Checks each vector's own `expect`
 * blocks and, when HITL_CONFORMANCE_OUT is set, writes the observable results for cross-language comparison.
 */

import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { parseDuration, SpecError } from "@viewportai/core";
import {
  type CrashAdapter,
  type CrashScenarios,
  FakeClock,
  runCrashScenarios,
  SequentialIds,
} from "@viewportai/core/testing";
import { loadYaml } from "@viewportai/core/yaml";
import { afterAll, describe, expect, it } from "vitest";
import { applyReview, cancel, expireIfDue, type ReviewContext } from "../src/approval/lifecycle.js";
import {
  ed25519PublicKey,
  type LinkClaims,
  signLinkToken,
  signSlack,
  signStandardWebhook,
  statusRequestPayload,
  verifyEd25519Webhook,
  verifyLinkToken,
  verifySlack,
  verifyStandardWebhook,
} from "../src/crypto/index.js";
import { actionDigest, freezeArgs } from "../src/digest.js";
import { PolicyError } from "../src/errors.js";
import { Gate } from "../src/gate.js";
import { recordApproval } from "../src/invariants/runtime.js";
import { parseInvariants } from "../src/invariants/schema.js";
import { normalizeDocument } from "../src/policy/normalize.js";
import { Policy } from "../src/policy/policy.js";
import { digestReceipt, type Receipt, seal, verifyReceipts } from "../src/receipts/chain.js";
import { redactionMarker, redactSecrets, SECRET_KEY_SUFFIXES, SECRET_KEYS } from "../src/redact.js";
import { maskDeclared } from "../src/redact-declared.js";
import { MemoryStore } from "../src/store/memory.js";
import type { Action, Approval, Grant, Review } from "../src/types.js";

type Doc = Record<string, unknown>;
type Vector = { file: string; doc: Doc };

const root = join(import.meta.dirname, "../../spec/conformance");
/** Shared invariant/v1 vectors are owned by core (the source of truth for Evals and HITL). */
const coreRoot = join(import.meta.dirname, "../../../core/spec/conformance");
const read = (dir: string, base = root): Vector[] =>
  readdirSync(join(base, dir))
    .filter((f) => f.endsWith(".yaml"))
    .sort()
    .map((f) => ({
      file: `${dir}/${f}`,
      doc: decodeConcat(loadYaml(readFileSync(join(base, dir, f), "utf8")).value) as Doc,
    }));

/**
 * Vector encoding (spec/conformance/README.md): any string may be written as `{ concat: [parts] }`, so no tracked file
 * holds a credential-shaped literal. Decoded before use.
 */
function decodeConcat(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(decodeConcat);
  if (typeof v !== "object" || v === null) return v;
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o);
  if (
    keys.length === 1 &&
    keys[0] === "concat" &&
    Array.isArray(o.concat) &&
    o.concat.every((x) => typeof x === "string")
  )
    return (o.concat as string[]).join("");
  return Object.fromEntries(keys.map((k) => [k, decodeConcat(o[k])]));
}

const results: Doc[] = [];
const record = (file: string, name: string, fields: Doc) => results.push({ file, case: name, ...fields });
const list = (v: unknown): Doc[] => (Array.isArray(v) ? (v as Doc[]) : []);
const json = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

/** `overlays: { <tenant>: document | [documents] }` load as tenant overlays (`policies/tenants/<tenant>/`). */
function policyOf(spec: unknown, overlays?: unknown): Policy {
  const docs = (Array.isArray(spec) ? spec : [spec]).map((d) => normalizeDocument(d));
  for (const [tenant, o] of Object.entries((overlays ?? {}) as Record<string, unknown>))
    for (const d of Array.isArray(o) ? o : [o]) docs.push(normalizeDocument(d, { tenant }));
  return Policy.fromDocuments(docs);
}

describe("policy-eval vectors", () => {
  for (const { file, doc } of read("policy-eval")) {
    describe(file, () => {
      const policy = policyOf(doc.policy, doc.overlays);
      for (const c of list(doc.cases)) {
        it(String(c.name), () => {
          const facts = (c.facts ?? {}) as Doc;
          const options = (c.options ?? {}) as Doc;
          const decision = policy.evaluate(
            c.action as Action,
            {
              ...(facts.usage !== undefined ? { usage: facts.usage as Record<string, number> } : {}),
              ...(facts.grants !== undefined ? { grants: facts.grants as Grant[] } : {}),
              ...(typeof facts.action_digest === "string" ? { actionDigest: facts.action_digest } : {}),
            },
            { defaultTimeoutMs: (options.default_timeout_ms as number | undefined) ?? 3_600_000 },
          );
          const out = json(decision) as unknown as Doc;
          record(file, String(c.name), { decision: out });
          const e = c.expect as Doc;
          for (const key of [
            "effect",
            "rules",
            "requirements",
            "reason",
            "edits",
            "on_timeout",
            "timeout_ms",
            "limited",
          ]) {
            if (e[key] !== undefined) expect(out[key], key).toEqual(e[key]);
          }
          for (const [rule, status] of Object.entries((e.trace ?? {}) as Record<string, string>)) {
            expect(list(out.trace).find((t) => t.rule === rule)?.status, `trace.${rule}`).toBe(status);
          }
        });
      }
    });
  }
});

describe("policy-invalid vectors", () => {
  for (const { file, doc } of read("policy-invalid")) {
    for (const c of list(doc.cases)) {
      it(String(c.name), () => {
        let err: unknown;
        try {
          policyOf(c.policy, c.overlays);
        } catch (e) {
          err = e;
        }
        expect(err).toBeInstanceOf(PolicyError);
        const issues = (err as PolicyError).issues.map((i) => ({ path: i.path, code: i.code }));
        record(file, String(c.name), { issues });
        for (const want of list(c.issues)) expect(issues).toContainEqual(want);
        if (c.issues_contain_code) expect(issues.map((i) => i.code)).toContain(c.issues_contain_code);
      });
    }
  }
});

describe("digest vectors", () => {
  for (const { file, doc } of read("digest")) {
    for (const c of list(doc.cases)) {
      it(String(c.name), () => {
        const out: Doc = {};
        if (typeof c.args_json === "string") c.args = JSON.parse(c.args_json);
        if (c.args !== undefined) {
          try {
            const f = freezeArgs(c.args);
            out.args_jcs = f.text;
            out.args_digest = f.digest;
          } catch (e) {
            out.error = (e as { code?: string }).code;
          }
          if (c.expect_error !== undefined) expect(out.error).toBe(c.expect_error);
          else expect(out.error).toBeUndefined();
        }
        if (c.action !== undefined) {
          const action = c.action as Action;
          const bound = (c.bound_paths ?? []) as string[];
          const f = freezeArgs(action.args);
          out.action_digest = actionDigest(action, f.digest, bound);
          const noise = actionDigest(
            { ...action, context: { ...action.context, trace_id: "changed" } },
            f.digest,
            bound,
          );
          expect(noise).toBe(out.action_digest);
          const staging = actionDigest({ ...action, context: { ...action.context, env: "staging" } }, f.digest, bound);
          expect(staging).not.toBe(out.action_digest);
        }
        for (const k of ["expect_args_jcs", "expect_args_digest", "expect_action_digest"]) {
          if (c[k] !== undefined) expect(out[k.slice(7)], k).toBe(c[k]);
        }
        record(file, String(c.name), out);
      });
    }
  }
});

describe("lifecycle vectors", () => {
  for (const { file, doc } of read("lifecycle")) {
    const base = doc.base as { approval: Approval; context: Doc };
    for (const c of list(doc.cases)) {
      it(String(c.name), () => {
        const approval = { ...base.approval, ...((c.approval ?? {}) as Partial<Approval>) } as Approval;
        const cx = { ...base.context, ...((c.context ?? {}) as Doc) };
        const now = Date.parse(cx.now as string);
        const useByMs = cx.use_by_ms as number;
        const approvers = Policy.fromDocuments([normalizeDocument({ approvers: cx.approvers ?? {} })]).approvers;
        let out: Doc;
        if (c.op === "review") {
          const edit = cx.edit as ReviewContext["edit"] | undefined;
          const r = applyReview(approval, c.review as Review, {
            now,
            approvers,
            useByMs,
            trusted: cx.trusted === true,
            reviewerIdentity: (cx.reviewer_identity as string | undefined) ?? null,
            actorIdentity: (cx.actor_identity as string | undefined) ?? null,
            ...(typeof cx.default_channel === "string" ? { defaultChannel: cx.default_channel } : {}),
            ...(edit ? { edit } : {}),
          });
          out = {
            kind: r.kind,
            ...(r.kind === "accepted" ? { decided: r.decided } : {}),
            ...("code" in r ? { code: r.code } : {}),
            approval: summary(r.approval),
          };
        } else {
          const next =
            c.op === "expire" ? expireIfDue(approval, now, useByMs) : cancel(approval, String(c.reason), now);
          out = { changed: next !== null, ...(next ? { approval: summary(next) } : {}) };
        }
        record(file, String(c.name), out);
        const e = c.expect as Doc;
        const a = (out.approval ?? {}) as Doc;
        for (const [k, v] of Object.entries(e)) {
          if (k in out) expect(out[k], k).toEqual(v);
          else expect(a[k], k).toEqual(v);
        }
      });
    }
  }
});

function summary(a: Approval): Doc {
  return json({
    status: a.status,
    version: a.version,
    decided_by: a.decided_by,
    decided_at: a.decided_at,
    use_by: a.use_by,
    message: a.message,
    granted_digest: a.granted_digest,
    granted_args: a.granted_args,
    requirements: a.requirements,
    reviews: a.reviews.map((r) => r.id),
  });
}

describe("receipts vectors", () => {
  for (const { file, doc } of read("receipts")) {
    for (const chain of list(doc.chains)) {
      const sealed: Receipt[] = [];
      for (const e of list(chain.entries)) {
        const prev = sealed[sealed.length - 1];
        sealed.push(
          seal(
            e.entry as Receipt,
            prev ? { seq: prev.seq, digest: prev.entry_digest } : null,
            String(e.id),
            String(e.at),
          ),
        );
      }
      it(`${chain.name}: digests`, () => {
        const digests = sealed.map((r) => r.entry_digest);
        record(file, `${chain.name}: digests`, { digests });
        expect(digests).toEqual(chain.expect_digests);
      });
      for (const v of list(chain.verify)) {
        it(`${chain.name}: ${v.name}`, async () => {
          let rs: Receipt[] = sealed.map((r) => structuredClone(r));
          const m = v.mutate as { seq: number; set: Doc; reseal?: boolean } | undefined;
          if (m) {
            rs = rs.map((r) => {
              if (r.seq !== m.seq) return r;
              const changed = { ...r, ...m.set } as Receipt;
              return m.reseal ? { ...changed, entry_digest: digestReceipt(changed) } : changed;
            });
          }
          if (typeof v.drop === "number") rs = rs.filter((r) => r.seq !== v.drop);
          const res = await verifyReceipts(rs, typeof v.anchor === "string" ? { anchor: v.anchor } : {});
          const out = {
            ok: res.ok,
            count: res.count,
            head_seq: res.head?.seq ?? null,
            ...(res.error ? { error_seq: res.error.seq } : {}),
          };
          record(file, `${chain.name}: ${v.name}`, out);
          for (const [k, want] of Object.entries(v.expect as Doc)) expect(out[k as keyof typeof out], k).toEqual(want);
        });
      }
    }
  }
});

describe("signatures vectors", () => {
  const code = (r: { ok: boolean; code?: string }) => (r.ok ? "ok" : (r.code ?? "error"));
  for (const { file, doc } of read("signatures")) {
    for (const s of list(doc.slack)) {
      it(`slack: ${s.name}`, async () => {
        const sig = await signSlack(String(s.secret), Number(s.timestamp), String(s.body));
        record(file, `slack: ${s.name}`, { signature: sig });
        expect(sig).toBe(s.expect_signature);
      });
      for (const v of list(s.verify)) {
        it(`slack: ${s.name} / ${v.name}`, async () => {
          const headers = new Headers({ "x-slack-request-timestamp": String(s.timestamp) });
          if (typeof v.signature === "string") headers.set("x-slack-signature", v.signature);
          const r = await verifySlack(String(s.secret), headers, String(s.body), Number(v.now));
          record(file, `slack: ${s.name} / ${v.name}`, { result: code(r) });
          expect(code(r)).toBe(v.expect);
        });
      }
    }
    for (const s of list(doc.standard_webhooks)) {
      it(`standard webhooks: ${s.name}`, async () => {
        const sig = await signStandardWebhook(String(s.secret), String(s.id), Number(s.timestamp), String(s.body));
        record(file, `standard webhooks: ${s.name}`, { signature: sig });
        expect(sig).toBe(s.expect_signature);
      });
      for (const v of list(s.verify)) {
        it(`standard webhooks: ${s.name} / ${v.name}`, async () => {
          const headers = new Headers({
            "webhook-id": String(s.id),
            "webhook-timestamp": String(s.timestamp),
            "webhook-signature": String(v.signature),
          });
          const r = await verifyStandardWebhook(String(s.secret), headers, String(s.body), Number(v.now));
          record(file, `standard webhooks: ${s.name} / ${v.name}`, { result: code(r) });
          expect(code(r)).toBe(v.expect);
        });
      }
    }
    for (const s of list(doc.status_requests)) {
      it(`status requests: ${s.name}`, async () => {
        const payload = statusRequestPayload(String(s.approval_id));
        const sig = await signStandardWebhook(String(s.secret), String(s.id), Number(s.timestamp), payload);
        record(file, `status requests: ${s.name}`, { payload, signature: sig });
        expect(payload).toBe(s.expect_payload);
        expect(sig).toBe(s.expect_signature);
      });
    }
    for (const s of list(doc.ed25519_webhooks)) {
      for (const v of list(s.verify)) {
        it(`ed25519 webhooks: ${s.name} / ${v.name}`, async () => {
          const headers = new Headers({
            "webhook-id": String(s.id),
            "webhook-timestamp": String(s.timestamp),
            "webhook-signature": String(v.signature),
          });
          const key = await ed25519PublicKey(String(s.public_key));
          const r = await verifyEd25519Webhook(key, headers, String(s.payload), Number(v.now));
          record(file, `ed25519 webhooks: ${s.name} / ${v.name}`, { result: code(r) });
          expect(code(r)).toBe(v.expect);
        });
      }
    }
    for (const s of list(doc.link_tokens)) {
      it(`link tokens: ${s.name}`, async () => {
        const token = await signLinkToken(String(s.secret), s.claims as unknown as LinkClaims);
        record(file, `link tokens: ${s.name}`, { token });
        expect(token).toBe(s.expect_token);
      });
      for (const v of list(s.verify)) {
        it(`link tokens: ${s.name} / ${v.name}`, async () => {
          const r = await verifyLinkToken(String(v.secret ?? s.secret), String(s.expect_token), Number(v.now));
          record(file, `link tokens: ${s.name} / ${v.name}`, { result: code(r) });
          expect(code(r)).toBe(v.expect);
        });
      }
    }
  }
});

describe("redact vectors", () => {
  for (const { file, doc } of read("redact")) {
    it(`${file}: key list`, () => {
      expect(doc.keys).toEqual([...SECRET_KEYS]);
      expect(doc.suffixes).toEqual([...SECRET_KEY_SUFFIXES]);
    });
    for (const c of list(doc.cases)) {
      it(String(c.name), () => {
        const key = String(doc.key);
        const declared = maskDeclared(c.args, (v) => redactionMarker(v, key), {
          ...(c.input_schema !== undefined ? { inputSchema: c.input_schema } : {}),
          paths: (c.secret_paths ?? []) as string[],
        });
        const redacted = redactSecrets(
          declared,
          key,
          c.input_schema !== undefined ? { inputSchema: c.input_schema } : {},
        );
        record(file, String(c.name), { redacted });
        expect(redacted).toEqual(c.expect);
      });
    }
  }
});

describe("invariants vectors", () => {
  const T0 = Date.UTC(2026, 10, 25, 9, 0, 0);
  for (const { file, doc } of read("invariants", coreRoot)) {
    for (const c of list(doc.cases)) {
      it(String(c.name), async () => {
        const clock = new FakeClock(T0);
        const store = new MemoryStore();
        const ids = new SequentialIds();
        const invariants = c.invariants as unknown[];
        const gate = new Gate(
          { rules: { everything: { allow: "*" } }, invariants },
          { store, clock, ids, invariants: { ownApprovals: false } },
        );
        const first = new Map<string, number>();
        let i = 0;
        for (const e of list(c.trajectory_events)) {
          clock.set(typeof e.started_at === "string" ? Date.parse(e.started_at) : T0 + i * 1000);
          const action: Action = {
            tool: String(e.tool_name),
            args: e.args ?? {},
            ...(typeof e.call_id === "string" ? { call_id: e.call_id } : {}),
            context: { thread_id: "t" },
          };
          if (e.type === "approval") {
            await recordApproval(
              store,
              gate.policy.invariants,
              action,
              e.status as "approved",
              clock.now(),
              ids,
              { maxEntries: 10_000, retentionMs: null },
              typeof e.tool_call_id === "string" ? e.tool_call_id : undefined,
            );
          } else if (e.type === "tool_call") {
            const auth = await gate.authorize(action, {
              wait: false,
              key: `event-${i}`,
              ...(typeof e.id === "string" ? { toolCallId: e.id } : {}),
            });
            for (const rule of auth.decision.rules) {
              const name = rule.startsWith("invariant:") ? rule.slice(10) : undefined;
              if (name !== undefined && !first.has(name)) first.set(name, i);
            }
            if (auth.granted) await (e.error ? auth.failed(e.error) : auth.succeeded());
          }
          i++;
        }
        const verdicts = gate.policy.invariants.map((inv) => ({
          name: inv.name,
          status: first.has(inv.name) ? "fail" : "pass",
          ...(first.has(inv.name) ? { first_violation: first.get(inv.name) } : {}),
        }));
        record(file, String(c.name), { verdicts });
        expect(verdicts).toEqual(c.expect);
      });
    }
  }
  for (const { file, doc } of read("invariants/invalid", coreRoot)) {
    for (const c of list(doc.cases)) {
      it(`invalid: ${c.name}`, () => {
        let err: unknown;
        try {
          parseInvariants(c.invariants, { at: ["invariants"] });
        } catch (e) {
          err = e;
        }
        expect(err).toBeInstanceOf(SpecError);
        const issues = (err as SpecError).issues.map((x) => ({
          path: x.path,
          code: x.code,
          ...(x.suggestion !== undefined ? { suggestion: x.suggestion } : {}),
        }));
        record(file, `invalid: ${c.name}`, { issues });
        for (const want of list(c.issues)) expect(issues).toContainEqual(want);
      });
    }
  }
});

describe("durable vectors (core crash harness)", async () => {
  // The vectors name processes `gate`; core's harness calls them `process`. A new name is a crash of the previous one.
  for (const { file, doc } of read("durable")) {
    const scenarios: CrashScenarios = {
      cases: list(doc.cases).map((c) => ({
        name: String(c.name),
        steps: list(c.steps).map(({ gate, ...step }) => ({
          ...(gate !== undefined ? { process: String(gate) } : {}),
          ...(step as Doc),
          do: String(step.do),
        })),
        expect: c.expect,
      })),
    };
    let clock = new FakeClock(Date.UTC(2026, 10, 25, 10));
    let store = new MemoryStore();
    let outcomes: Doc[] = [];
    let caseIndex = -1;
    const cases = list(doc.cases);
    const makeGate = () =>
      new Gate(doc.policy as Record<string, unknown>, {
        store,
        clock,
        receipts: true,
        channels: [{ name: "durable", deliver: async () => undefined }],
      });
    const done = (out: Doc) => {
      outcomes.push(out);
      return out;
    };
    const adapter: CrashAdapter<Gate> = {
      reset() {
        clock = new FakeClock(Date.UTC(2026, 10, 25, 10));
        store = new MemoryStore();
        outcomes = [];
        caseIndex++;
      },
      process: () => makeGate(),
      ops: {
        advance: (_g, step) => {
          clock.advance(parseDuration(String(step.by)));
          return done({});
        },
        authorize: async (g, step) => {
          const a = await g.authorize(step.action as Action, {
            wait: false,
            ...(typeof step.key === "string" ? { executionKey: step.key } : {}),
            ...(typeof step.adapter === "string" ? { adapter: step.adapter } : {}),
            ...(typeof step.bind === "string" ? { bindExecutionKey: step.bind } : {}),
          });
          return done({
            status: a.status,
            consumed: a.consumed,
            ...(a.code ? { code: a.code } : {}),
            ...(a.approval ? { approval_id: a.approval.id } : {}),
          });
        },
        respond: async (g, step) => {
          const id = String(outcomes[step.approval_from as number]?.approval_id);
          return done({ status: (await g.respond(id, step.review as Review)).status });
        },
        settle: async (g, step) => {
          try {
            const r = await g.settle(String(step.key), {
              ok: step.ok === true,
              ...(typeof step.error_type === "string" ? { errorType: step.error_type } : {}),
              ...(typeof step.tenant === "string" ? { tenant: step.tenant } : {}),
            });
            return done({ changed: r.changed });
          } catch (e) {
            return done({ error: (e as { code?: string }).code });
          }
        },
        sweep: async (g) => done({ count: await g.sweep() }),
        consume: async (g, step) => {
          const id = String(outcomes[step.approval_from as number]?.approval_id);
          try {
            const a = await g.consume(id, {
              executionKey: String(step.key),
              ...(typeof step.tenant === "string" ? { tenant: step.tenant } : {}),
            });
            return done({ status: a.status, consumed: a.consumed, ...(a.code ? { code: a.code } : {}) });
          } catch (e) {
            return done({ error: (e as { code?: string }).code });
          }
        },
        execution: async (g, step) => {
          const e = await g.execution(String(step.key), typeof step.tenant === "string" ? { tenant: step.tenant } : {});
          return done({
            found: e !== null,
            ...(e ? { settled: e.settled_at !== null && e.settled_at !== undefined } : {}),
          });
        },
      },
      async final() {
        const policy = makeGate().policy;
        const usage: Doc = {};
        for (const r of policy.rules)
          if (r.limit) usage[r.id] = await store.usage(`-|${r.id}|*`, r.limit.perMs, clock.now());
        const executed: Doc[] = [];
        for await (const r of store.receipts.read()) {
          if (r.kind === "executed")
            executed.push({
              ok: r.ok,
              execution_key: r.execution_key,
              ...(r.error_type ? { error_type: r.error_type } : {}),
            });
        }
        const steps = outcomes.map(({ approval_id: _a, ...o }) => o);
        record(file, String(cases[caseIndex]?.name), { steps, usage, executed });
        return { usage, executed };
      },
    };
    const results = await runCrashScenarios(scenarios, adapter);
    for (const r of results) it(r.name, () => expect(r.failures).toEqual([]));
  }
});

afterAll(() => {
  const out = process.env.HITL_CONFORMANCE_OUT;
  if (!out) return;
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(results, null, 2)}\n`);
});
