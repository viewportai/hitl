import { canonicalDigest } from "@viewportai/core";
import { HitlError } from "../errors.js";
import type { ReceiptStore } from "../store/types.js";

export type ReceiptKind =
  | "decision"
  | "approval_requested"
  | "approval_response"
  | "approval_decided"
  | "executed"
  | "checkpoint";

/**
 * One audit entry in canonical JSON v1 (the `viewport.run_receipt/v1` rules: no floats, snake_case keys).
 * Raw args never appear: `args_digest` binds them.
 */
export interface ReceiptFields {
  kind: ReceiptKind;
  approval_id?: string;
  tenant?: string;
  action?: { tool: string; call_id?: string; args_digest: string; action_digest?: string; actor_id?: string };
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

/** Appends to a receipt store, retrying on head conflicts (another writer appended first). */
export class ReceiptLog {
  constructor(
    readonly store: ReceiptStore,
    private readonly ids: () => string,
    private readonly now: () => string,
  ) {}

  async append(entry: ReceiptEntry): Promise<Receipt> {
    for (let attempt = 0; attempt < 25; attempt++) {
      const head = await this.store.head();
      const receipt = seal(entry, head, this.ids(), this.now());
      const out = await this.store.append(receipt, head?.digest ?? null);
      if (!("conflict" in out)) return out;
    }
    throw new HitlError("hitl.receipt_contention", "Could not append a receipt after 25 attempts");
  }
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
