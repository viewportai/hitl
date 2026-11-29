/**
 * Redaction of the args the gate stores and shows: which key masks them (an explicit master key derived per tenant, a
 * development key kept in the store, or a random key per process), the default and declared-secret masking, and
 * which paths of an action are masked (so reasons never print those values).
 */
import { decodeRedactKey } from "@viewportai/core";
import { env as envVar } from "../channel/util.js";
import { fromBase64, randomBytes, toBase64 } from "../crypto/index.js";
import { freezeArgs } from "../digest.js";
import { HitlError } from "../errors.js";
import { type Masked, maskedPaths } from "../policy/masked.js";
import { deriveRedactKey, redactionMarker, redactSecrets } from "../redact.js";
import { maskDeclared } from "../redact-declared.js";
import type { HitlStore } from "../store/types.js";
import type { Action } from "../types.js";
import { errorType } from "./internals.js";
import type { AuthorizeOptions, GateOptions, Logger } from "./options.js";

type RedactMode = "custom" | "master" | "store" | "process";
type Log = (level: keyof Logger, message: string, fields?: Record<string, unknown>) => void;

/**
 * A redaction master key, decoded and checked by core (`decodeRedactKey`: `hex:` / canonical `base64:` / UTF-8, at
 * least 32 bytes with 16 distinct byte values). Bytes are checked by the same rules. Invalid keys are
 * `hitl.config_invalid`, carrying core's reason and error as the cause.
 */
function decodeMasterKey(k: string | Uint8Array): Uint8Array {
  try {
    return decodeRedactKey(typeof k === "string" ? k : `base64:${toBase64(k)}`);
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e);
    throw new HitlError(
      "hitl.config_invalid",
      `The redaction key is invalid (${why}): use a generated key (openssl rand -hex 32, then VIEWPORT_REDACT_KEY=hex:<that>)`,
      { cause: e },
    );
  }
}

/** A throwaway redaction key: finding masked paths only compares which values the redaction changes. */
const MASK_PROBE_KEY = "viewport-hitl-redaction-probe-00000000000";

/** The tenant tag in derived and stored key names: `t:<tenant>`, or `none` without a tenant. */
const tenantTag = (tenant: string | null | undefined): string =>
  tenant === null || tenant === undefined ? "none" : `t:${tenant}`;

/** The schemas declared secrets come from: inputSchema and the adapter's secretsSchema (deduped). */
export function schemasOf(options: Pick<AuthorizeOptions, "inputSchema" | "secretsSchema">): Record<string, unknown>[] {
  const { inputSchema, secretsSchema } = options;
  if (secretsSchema === undefined || secretsSchema === inputSchema)
    return inputSchema === undefined ? [] : [inputSchema];
  return inputSchema === undefined ? [secretsSchema] : [inputSchema, secretsSchema];
}

export class Redaction {
  readonly mode: RedactMode;

  private readonly options: Pick<GateOptions, "redact" | "redactKey">;
  private readonly log: Log;
  constructor(options: Pick<GateOptions, "redact" | "redactKey">, store: HitlStore, log: Log) {
    this.options = options;
    this.log = log;
    this.mode = this.decideMode(store);
  }

  private readonly keys = new Map<string, { key: Uint8Array; until: number }>();
  private processKey: Uint8Array | undefined;

  /**
   * How the default redactor gets its key. An explicit master key (`redactKey` / VIEWPORT_REDACT_KEY)
   * derives a key per tenant with no storage; `redactKey: "store"` opts into a key persisted per tenant in the store
   * (development only: store readers could brute-force masked values); a memory store without a key uses a random key
   * per gate. A shared store with no key and no opt-in is a configuration error: no silent fallback in production.
   */
  private decideMode(store: HitlStore): RedactMode {
    // Resolved eagerly: a conflicting alias or an invalid key fails construction, not the first request.
    const rk = this.explicitKey();
    if (this.options.redact !== undefined) {
      if (this.options.redact !== false && rk !== undefined && rk !== "store") this.masterKey = decodeMasterKey(rk);
      return "custom";
    }
    if (this.options.redactKey === undefined && rk === "store")
      throw new HitlError(
        "hitl.config_invalid",
        'VIEWPORT_REDACT_KEY=store is refused: store mode must be chosen in code (redactKey: "store")',
      );
    if (rk === "store") {
      this.log(
        "warn",
        "redactKey store: set VIEWPORT_REDACT_KEY in production; store readers can brute-force masked values",
      );
      return "store";
    }
    if (rk !== undefined) {
      this.masterKey = decodeMasterKey(rk);
      return "master";
    }
    if (store.getSecret && store.name !== "memory")
      throw new HitlError(
        "hitl.config_invalid",
        `The default redactor needs a key with a shared store ("${store.name}"): set VIEWPORT_REDACT_KEY (from a secret manager) or redactKey, or pass redactKey: "store" for development`,
      );
    return "process";
  }

  /** The redaction key for one tenant. Never logged, persisted (except in store mode), sent or recorded. */
  async keyFor(store: HitlStore, tenant: string | undefined): Promise<Uint8Array | string> {
    const tag = tenantTag(tenant);
    const now = Date.now();
    const cached = this.keys.get(tag);
    if (cached && cached.until > now) return cached.key;
    if (
      this.mode === "master" ||
      (this.mode === "custom" && this.explicitKey() !== undefined && this.explicitKey() !== "store")
    ) {
      this.masterKey ??= decodeMasterKey(this.explicitKey() as string | Uint8Array);
      const key = deriveRedactKey(this.masterKey, tenant);
      this.keys.set(tag, { key, until: Number.POSITIVE_INFINITY });
      return key;
    }
    if (this.mode === "store" && store.getSecret && store.putSecretIfAbsent) {
      const name = `redact:${tag}`;
      const got = (await store.getSecret(name)) ?? (await store.putSecretIfAbsent(name, toBase64(randomBytes(32))));
      const key = fromBase64(got);
      // Re-read after a minute so a rotation in another process reaches this one.
      this.keys.set(tag, { key, until: now + 60_000 });
      return key;
    }
    this.processKey ??= randomBytes(32);
    return this.processKey;
  }

  private masterKey: Uint8Array | undefined;

  /**
   * The master key: option `redactKey` > `VIEWPORT_REDACT_KEY` > `VIEWPORT_HITL_REDACT_KEY` (deprecated alias, warned
   * once). Both variables set to different values is `hitl.config_invalid`.
   */
  private explicitKey(): Uint8Array | string | undefined {
    if (this.options.redactKey !== undefined) return this.options.redactKey;
    const shared = envVar("VIEWPORT_REDACT_KEY");
    const legacy = envVar("VIEWPORT_HITL_REDACT_KEY");
    if (shared && legacy && shared !== legacy)
      throw new HitlError(
        "hitl.config_invalid",
        "VIEWPORT_REDACT_KEY and VIEWPORT_HITL_REDACT_KEY are both set and differ: keep VIEWPORT_REDACT_KEY only",
      );
    if (shared) return shared;
    if (legacy && !this.warnedLegacyKey) {
      this.warnedLegacyKey = true;
      this.log("warn", "VIEWPORT_HITL_REDACT_KEY is deprecated: rename it to VIEWPORT_REDACT_KEY (shared with core)");
    }
    return legacy || undefined;
  }

  private warnedLegacyKey = false;

  /** Replace the stored redaction key for a tenant (store mode only). */
  async rotate(store: HitlStore, tenant: string | null): Promise<void> {
    if (this.mode !== "store")
      throw new HitlError("hitl.redact_key", 'Only a stored redaction key (redactKey: "store") can be rotated here');
    if (!store.putSecret) throw new HitlError("hitl.redact_key", `store "${store.name}" keeps no secrets`);
    const tag = tenantTag(tenant);
    const key = randomBytes(32);
    await store.putSecret(`redact:${tag}`, toBase64(key));
    this.keys.set(tag, { key, until: Date.now() + 60_000 });
  }

  /** The args to store and show, and whether the redact hook changed them (compared by JCS digest). */
  args(
    action: Action,
    argsDigest: string,
    redactKey: Uint8Array | string,
    schemas: readonly Record<string, unknown>[],
    secretPaths: readonly string[],
  ): { args: unknown; changed: boolean } {
    // `redact: false` turns all redaction off explicitly.
    if (this.options.redact === false) return { args: action.args, changed: false };
    const mark = (v: string) => redactionMarker(v, redactKey);
    // Declared masking runs per schema (inputSchema and the adapter's secretsSchema, each with its own $refs);
    // suffix scoping uses the one schema, or both under allOf.
    const declare = (v: unknown): unknown => {
      let out = v;
      for (const inputSchema of schemas) out = maskDeclared(out, mark, { inputSchema });
      return maskDeclared(out, mark, { paths: secretPaths });
    };
    const scope =
      schemas.length === 0 ? {} : { inputSchema: schemas.length === 1 ? schemas[0] : { allOf: [...schemas] } };
    let args: unknown;
    try {
      // The guarantee first: declared secrets (schema annotations, policy secrets:) are masked in every shape.
      const masked = declare(structuredClone(action.args));
      const custom = this.options.redact;
      args = custom
        ? // A custom function sees the declared masking and cannot undo it: the gate re-applies it after.
          declare(custom(masked, action))
        : redactSecrets(masked, redactKey, scope);
    } catch (e) {
      this.log("warn", "redact threw; args are withheld", { error: errorType(e) });
      return { args: "[redacted]", changed: true };
    }
    let changed = true;
    try {
      changed = freezeArgs(args).digest !== argsDigest;
    } catch {
      changed = true;
    }
    return { args, changed };
  }

  /**
   * Which paths of this action the redaction masks (declared secrets, policy `secrets:`, the default rules or a
   * custom redactor), found by redacting with a throwaway key and comparing. Reasons never print those values.
   */
  masked(
    action: Action,
    schemas: readonly Record<string, unknown>[],
    secretPaths: readonly string[],
  ): Masked | undefined {
    if (this.options.redact === false) return undefined;
    const { args } = this.args(action, "", MASK_PROBE_KEY, schemas, secretPaths);
    return maskedPaths(action.args, args);
  }
}
