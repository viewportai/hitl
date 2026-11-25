import { canonicalDigest, isoTimestamp, newId } from "@viewportai/core";
import { HitlError } from "../errors.js";
import type { ReceiptStore } from "../store/types.js";

export type ReceiptKind =
  | "decision"
  | "approval_requested"
  | "approval_response"
  | "approval_decided"
  | "executed"
  | "checkpoint"
  | "operator_action";

/** The action under review, as gate entries record it (raw args never appear). */
export interface ReceiptAction {
  tool: string;
  call_id?: string;
  args_digest: string;
  action_digest?: string;
  actor_id?: string;
}

/**
 * One audit entry in canonical JSON v1 (the `viewport.run_receipt/v1` rules: no floats, snake_case keys).
 * Raw args never appear: `args_digest` binds them.
 */
export interface ReceiptFields {
  kind: ReceiptKind;
  approval_id?: string;
  tenant?: string;
  /** Gate entries: the action under review. `operator_action` entries: what the operator did (a string). */
  action?: ReceiptAction | string;
  /** `operator_action`: what the action was applied to. */
  target?: string;
  policy_digest?: string;
  rules?: string[];
  effect?: "allow" | "ask" | "deny";
  risk?: number;
  status?: string;
  by?: string;
  answer?: string;
  decided_via?: string;
  ok?: boolean;
  error_type?: string;
  reason?: string;
  /** `decision` entries: `authorize` (first evaluation) or `consume` (re-evaluation right before execution). */
  phase?: "authorize" | "consume";
  /** Refusal or rejection code, e.g. `hitl.not_a_member`. */
  code?: string;
  [key: string]: unknown;
}

/** One sealed entry: the fields plus its place in the chain. */
export interface Receipt extends ReceiptFields {
  id: string;
  seq: number;
  at: string;
  prev_digest: string | null;
  entry_digest: string;
}

/** What callers append; the log assigns id, seq, time and digests. */
export type ReceiptEntry = ReceiptFields;

const strip = (r: Receipt): Record<string, unknown> => {
  const { prev_digest: _p, entry_digest: _e, ...rest } = r;
  return rest;
};

/** `entry_digest = "sha256:" + sha256(canonical_json(entry without digests) + (prev_digest ?? ""))`. */
export function digestReceipt(r: Omit<Receipt, "entry_digest"> & { entry_digest?: string }): string {
  return canonicalDigest(strip(r as Receipt), r.prev_digest as string | null);
}

/** Drop undefined fields so the entry is valid canonical JSON. */
function clean<T extends Record<string, unknown>>(v: T): T {
  return Object.fromEntries(Object.entries(v).filter(([, x]) => x !== undefined)) as T;
}

export function seal(
  entry: ReceiptEntry,
  prev: { seq: number; digest: string } | null,
  id: string,
  at: string,
): Receipt {
  const body = clean({ ...entry, id, seq: (prev?.seq ?? 0) + 1, at, prev_digest: prev?.digest ?? null }) as Omit<
    Receipt,
    "entry_digest"
  >;
  return { ...body, entry_digest: digestReceipt(body) } as Receipt;
}

export interface ReceiptLogOptions {
  /** Waits between retries (the gate passes its clock's sleep). Default: a real timer. */
  sleep?: (ms: number) => Promise<void>;
}

export interface AppendOptions {
  /** Attempts when the store throws (head conflicts retry on their own). Default 1. */
  attempts?: number;
  /** First backoff between attempts in ms, doubling. Default 25. */
  backoffMs?: number;
}

/**
 * Appends to a receipt store: compare-and-set on the head of the entry's chain (its `tenant`, else the default
 * chain), retrying on head conflicts (another writer
 * appended first). One logical append keeps one receipt id across retries, and after a store error the log checks
 * whether that id already landed (a lost acknowledgement) before sealing again, so a retry never duplicates an entry.
 */
export class ReceiptLog {
  private readonly ids: () => string;
  private readonly now: () => string;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(
    readonly store: ReceiptStore,
    ids?: () => string,
    now?: () => string,
    options: ReceiptLogOptions = {},
  ) {
    this.ids = ids ?? (() => newId("rcp"));
    this.now = now ?? (() => isoTimestamp(Date.now()));
    this.sleep = options.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  async append(entry: ReceiptEntry, options: AppendOptions = {}): Promise<Receipt> {
    const id = this.ids();
    const attempts = Math.max(1, Math.floor(options.attempts ?? 1));
    let delay = options.backoffMs ?? 25;
    const tried: number[] = [];
    for (let attempt = 1; ; attempt++) {
      try {
        const landed = await this.landed(id, entry.tenant ?? null, tried);
        if (landed) return landed;
        return await this.appendOnce(entry, id, tried);
      } catch (e) {
        if (e instanceof HitlError && e.code === "hitl.receipt_contention") throw e;
        // The write may have landed with its acknowledgement lost: that is a success, not a failure.
        const landed = await this.landed(id, entry.tenant ?? null, tried).catch(() => null);
        if (landed) return landed;
        if (attempt >= attempts) throw e;
        await this.sleep(delay);
        delay *= 2;
      }
    }
  }

  /** Record an operator action (Console H1) on the default chain or `tenant`'s chain. */
  operatorAction(input: OperatorAction, options: AppendOptions = {}): Promise<Receipt> {
    return this.append(operatorActionEntry(input), options);
  }

  /** The entry with `id`, when one of the attempted sequence numbers holds it. */
  private async landed(id: string, chain: string | null, tried: readonly number[]): Promise<Receipt | null> {
    for (const seq of tried) {
      for await (const r of this.store.read({ chain, fromSeq: seq, limit: 1 })) {
        if (r.seq === seq && r.id === id) return r;
        break;
      }
    }
    return null;
  }

  private async appendOnce(entry: ReceiptEntry, id: string, tried: number[]): Promise<Receipt> {
    for (let attempt = 0; attempt < 25; attempt++) {
      const head = await this.store.head(entry.tenant ?? null);
      const receipt = seal(entry, head, id, this.now());
      if (!tried.includes(receipt.seq)) tried.push(receipt.seq);
      const out = await this.store.append(receipt, head?.digest ?? null);
      if (!("conflict" in out)) return out;
    }
    throw new HitlError("hitl.receipt_contention", "Could not append a receipt after 25 attempts");
  }
}

/** What an operator or control plane did (Console H1): `action` (`answer_undelivered`, `session.stop`), `by`. */
export interface OperatorAction {
  action: string;
  by: string;
  target?: string;
  /** The tenant chain to record it on; absent: the default chain. */
  tenant?: string;
  /** Any other canonical-JSON fields (`approval_id`, `code`, `source`); kind, id, seq and digests are refused. */
  [key: string]: unknown;
}

const RESERVED = new Set(["kind", "id", "seq", "at", "prev_digest", "entry_digest"]);

/** Build an `operator_action` entry. Throws `hitl.receipt_invalid` on a missing action or by, or a reserved key. */
export function operatorActionEntry(input: OperatorAction): ReceiptEntry {
  const bad = (m: string) => new HitlError("hitl.receipt_invalid", `operator_action: ${m}`);
  if (typeof input?.action !== "string" || input.action.length === 0) throw bad("action is a non-empty string");
  if (typeof input.by !== "string" || input.by.length === 0) throw bad("by is a non-empty string");
  if (input.target !== undefined && typeof input.target !== "string") throw bad("target is a string");
  if (input.tenant !== undefined && (typeof input.tenant !== "string" || input.tenant.length === 0))
    throw bad("tenant is a non-empty string");
  for (const k of Object.keys(input)) if (RESERVED.has(k)) throw bad(`${k} is set by the log`);
  return { ...input, kind: "operator_action" };
}

export interface VerifyResult {
  ok: boolean;
  count: number;
  head: { seq: number; digest: string } | null;
  /** The first broken entry, when not ok. */
  error?: { seq: number; reason: string };
}

/** Recompute every digest and check sequence continuity and chain links. */
export async function verifyReceipts(
  receipts: AsyncIterable<Receipt> | Iterable<Receipt>,
  options: { anchor?: string } = {},
): Promise<VerifyResult> {
  let prev = null as { seq: number; digest: string } | null;
  let count = 0;
  let sawAnchor = options.anchor === undefined;
  for await (const r of receipts as AsyncIterable<Receipt>) {
    count++;
    const fail = (reason: string): VerifyResult => ({ ok: false, count, head: prev, error: { seq: r.seq, reason } });
    if (r.seq !== (prev?.seq ?? 0) + 1) return fail(`expected seq ${(prev?.seq ?? 0) + 1}, found ${r.seq}`);
    if (r.prev_digest !== (prev?.digest ?? null)) return fail("prev_digest does not link to the previous entry");
    let expected: string;
    try {
      expected = digestReceipt(r);
    } catch (e) {
      return fail(`not canonical JSON: ${(e as Error).message}`);
    }
    if (expected !== r.entry_digest) return fail("entry_digest does not match the entry (tampered or corrupted)");
    prev = { seq: r.seq, digest: r.entry_digest };
    if (options.anchor !== undefined && r.entry_digest === options.anchor) sawAnchor = true;
  }
  if (!sawAnchor)
    return {
      ok: false,
      count,
      head: prev,
      error: { seq: prev?.seq ?? 0, reason: `anchor ${options.anchor} is not in the chain` },
    };
  return { ok: true, count, head: prev };
}
