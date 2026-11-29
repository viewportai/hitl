import { HitlError } from "../errors.js";
import { type Conflict, type ReceiptReadOptions, type ReceiptStore, receiptRead } from "../store/types.js";
import type { Receipt } from "./chain.js";

interface Fs {
  existsSync(p: string): boolean;
  readFileSync(p: string, enc: "utf8"): string;
  appendFileSync(p: string, data: string): void;
  openSync(p: string, flags: string): number;
  closeSync(fd: number): void;
  unlinkSync(p: string): void;
  mkdirSync(p: string, o: { recursive: boolean }): void;
  statSync(p: string): { size: number; mtimeMs: number };
  readdirSync(p: string): string[];
  readSync(fd: number, buf: Uint8Array, off: number, len: number, pos: number): number;
}

function fs(): Fs {
  const f = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process?.getBuiltinModule?.(
    "node:fs",
  ) as Fs | undefined;
  if (!f)
    throw new HitlError(
      "hitl.filesystem_unavailable",
      "File receipts need Node; use a database store on edge runtimes",
    );
  return f;
}

const sleepSync = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

/** A tenant as a file name: percent-encoded, with `.` encoded too, so no tenant can name `..` or another path. */
const fileName = (tenant: string): string => `${encodeURIComponent(tenant).replace(/\./g, "%2E")}.jsonl`;

/**
 * Append-only JSONL receipts. Compare-and-set on the head uses an exclusive lock file, so several processes can
 * append to one file safely. The default chain is `path`; each tenant's chain is its own file under
 * `<path without .jsonl>.tenants/`, with its own lock, so tenants never wait on each other.
 */
export class FileReceipts implements ReceiptStore {
  private readonly lock: string;
  private readonly tenants = new Map<string, FileReceipts>();
  private readonly tenantDir: string;
  readonly path: string;
  private readonly single: boolean;
  constructor(path: string, single = false) {
    this.path = path;
    this.single = single;
    this.lock = `${path}.lock`;
    this.tenantDir = `${path.replace(/\.jsonl?$/, "")}.tenants`;
    const f = fs();
    const dir = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
    if (dir) f.mkdirSync(dir, { recursive: true });
  }

  private chain(tenant: string | null | undefined): FileReceipts {
    if (tenant === null || tenant === undefined || this.single) return this;
    let c = this.tenants.get(tenant);
    if (!c) {
      c = new FileReceipts(`${this.tenantDir}/${fileName(tenant)}`, true);
      this.tenants.set(tenant, c);
    }
    return c;
  }

  private withLock<T>(fn: () => T): T {
    const f = fs();
    for (let i = 0; ; i++) {
      try {
        const fd = f.openSync(this.lock, "wx");
        f.closeSync(fd);
        break;
      } catch {
        // Break a stale lock left by a crashed process.
        try {
          if (Date.now() - f.statSync(this.lock).mtimeMs > 10_000) f.unlinkSync(this.lock);
        } catch {}
        if (i > 2000) throw new HitlError("hitl.receipt_lock", `Could not lock ${this.lock}`);
        sleepSync(5);
      }
    }
    try {
      return fn();
    } finally {
      try {
        f.unlinkSync(this.lock);
      } catch {}
    }
  }

  private all(): Receipt[] {
    const f = fs();
    if (!f.existsSync(this.path)) return [];
    return f
      .readFileSync(this.path, "utf8")
      .split("\n")
      .filter((l) => l.trim() !== "")
      .map((l) => JSON.parse(l) as Receipt);
  }

  /** Read only the tail of the file to find the last entry, so appends stay O(1) in file size. */
  private last(): Receipt | undefined {
    const f = fs();
    if (!f.existsSync(this.path)) return undefined;
    const size = f.statSync(this.path).size;
    if (size === 0) return undefined;
    const fd = f.openSync(this.path, "r");
    try {
      for (let chunk = 64 * 1024; ; chunk *= 4) {
        const len = Math.min(chunk, size);
        const buf = new Uint8Array(len);
        f.readSync(fd, buf, 0, len, size - len);
        const lines = new TextDecoder()
          .decode(buf)
          .split("\n")
          .filter((l) => l.trim() !== "");
        if (lines.length >= 2 || len === size) {
          const lastLine = lines[lines.length - 1];
          return lastLine ? (JSON.parse(lastLine) as Receipt) : undefined;
        }
      }
    } finally {
      f.closeSync(fd);
    }
  }

  async append(receipt: Receipt, expectedHead: string | null): Promise<Receipt | Conflict> {
    const target = this.chain(receipt.tenant);
    return target.withLock(() => {
      const head = target.last()?.entry_digest ?? null;
      if (head !== expectedHead) return { conflict: true as const, current: null };
      fs().appendFileSync(target.path, `${JSON.stringify(receipt)}\n`);
      return receipt;
    });
  }

  async head(chain: string | null = null): Promise<{ seq: number; digest: string } | null> {
    const l = this.chain(chain).last();
    return l ? { seq: l.seq, digest: l.entry_digest } : null;
  }

  async *read(from?: number | ReceiptReadOptions): AsyncIterable<Receipt> {
    const o = receiptRead(from);
    let n = 0;
    for (const r of this.chain(o.chain).all()) {
      if (n >= o.limit) return;
      if (r.seq >= o.fromSeq) {
        n++;
        yield r;
      }
    }
  }

  async chains(): Promise<string[]> {
    const f = fs();
    if (this.single || !f.existsSync(this.tenantDir)) return [];
    return f
      .readdirSync(this.tenantDir)
      .filter((n) => n.endsWith(".jsonl"))
      .map((n) => decodeURIComponent(n.slice(0, -6)))
      .sort();
  }
}

export const fileReceipts = (path: string): FileReceipts => new FileReceipts(path);
