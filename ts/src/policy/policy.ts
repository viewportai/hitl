import { loadYaml } from "@viewportai/core/yaml";
import { HitlError, PolicyError } from "../errors.js";
import type { CompiledInvariant } from "../invariants/schema.js";
import { type FileSystem, fileSystem } from "../runtime.js";
import type { Action } from "../types.js";
import { isPlainObject } from "../util.js";
import { applyInvariants, type Decision, type EvaluateOptions, evaluatePolicy, type Facts } from "./evaluate.js";
import { maskedForAction } from "./masked.js";
import {
  type ApproverSpec,
  effectRank,
  type MergedPolicy,
  type MergeOptions,
  mergeDocuments,
  normalizeDocument,
  type PolicyDocument,
  type PolicyTest,
  type Rule,
  type SecretDeclaration,
} from "./normalize.js";

/** What a gate accepts as a policy: a path, a folder, a list of either, an inline document, shorthand, or a Policy. */
export type PolicyInput = string | readonly string[] | Record<string, unknown> | Policy;

export interface PolicyOptions extends MergeOptions {}

const joinPath = (dir: string, name: string): string => (dir.endsWith("/") ? `${dir}${name}` : `${dir}/${name}`);

/** Policy files to load for a path: the file itself, or every *.yaml / *.yml in a folder, sorted. */
export function policyFiles(path: string, fs: FileSystem = fileSystem()): string[] {
  if (!fs.existsSync(path)) {
    throw new PolicyError([{ path: "", code: "not_found", message: `no policy at ${path}`, file: path }]);
  }
  if (!fs.statSync(path).isDirectory()) return [path];
  return fs
    .readdirSync(path)
    .filter((n) => /\.ya?ml$/.test(n) && !/\.test\.ya?ml$/.test(n))
    .sort()
    .map((n) => joinPath(path, n));
}

/** A loaded, validated, merged policy. Immutable; evaluation is pure and synchronous. */
export class Policy {
  readonly default: MergedPolicy["default"];
  readonly rules: readonly Rule[];
  readonly approvers: ReadonlyMap<string, ApproverSpec>;
  readonly risk: readonly string[];
  readonly tests: readonly PolicyTest[];
  readonly invariants: readonly CompiledInvariant[];
  /** Declared secrets (`secrets:`), unioned across files. */
  readonly secrets: readonly SecretDeclaration[];
  readonly digest: string;
  readonly boundPaths: readonly string[];
  readonly files: readonly string[];
  /** @internal */
  readonly merged: MergedPolicy;

  private constructor(merged: MergedPolicy) {
    this.merged = merged;
    this.default = merged.default;
    this.rules = merged.rules;
    this.approvers = merged.approvers;
    this.risk = merged.risk;
    this.tests = merged.tests;
    this.invariants = merged.invariants;
    this.secrets = merged.secrets;
    this.digest = merged.digest;
    this.boundPaths = merged.boundPaths;
    this.files = merged.files;
    Object.freeze(this);
  }

  /** Parse YAML text. Works everywhere, including edge runtimes. */
  static parse(text: string, options: PolicyOptions & { file?: string } = {}): Policy {
    return Policy.fromDocuments([Policy.document(text, options.file)], options);
  }

  /** Parse one YAML text into a validated document (not merged). */
  static document(text: string, file?: string, tenant?: string): PolicyDocument {
    const yaml = loadYaml(text, file !== undefined ? { file } : {});
    return normalizeDocument(yaml.value, {
      ...(file !== undefined ? { file } : {}),
      ...(tenant !== undefined ? { tenant } : {}),
      locate: (p) => yaml.locate(p),
    });
  }

  /** An inline document or shorthand mapping (`{ "lookup_*": "allow", issue_refund: "ask" }`). */
  static fromObject(value: Record<string, unknown>, options: PolicyOptions = {}): Policy {
    return Policy.fromDocuments([normalizeDocument(value)], options);
  }

  static fromDocuments(docs: readonly PolicyDocument[], options: PolicyOptions = {}): Policy {
    return new Policy(mergeDocuments(docs, options));
  }

  /** Load files or folders (Node). Folders load every *.yaml except *.test.yaml, sorted by name. */
  static load(paths: string | readonly string[], options: PolicyOptions = {}): Policy {
    const fs = fileSystem();
    const files = (typeof paths === "string" ? [paths] : paths).flatMap((p) => policyFiles(p, fs));
    if (files.length === 0) {
      throw new PolicyError([{ path: "", code: "not_found", message: `no *.yaml policy files in ${String(paths)}` }]);
    }
    const docs = files.map((f) => Policy.document(fs.readFileSync(f, "utf8"), f));
    // Tenant overlays: <folder>/tenants/<tenant>/*.yaml add ask and deny rules for that tenant only.
    for (const p of typeof paths === "string" ? [paths] : paths) {
      const dir = joinPath(p, "tenants");
      if (!fs.existsSync(p) || !fs.statSync(p).isDirectory() || !fs.existsSync(dir)) continue;
      for (const tenant of fs.readdirSync(dir).sort()) {
        const tdir = joinPath(dir, tenant);
        if (!fs.statSync(tdir).isDirectory()) continue;
        for (const f of policyFiles(tdir, fs)) docs.push(Policy.document(fs.readFileSync(f, "utf8"), f, tenant));
      }
    }
    return Policy.fromDocuments(docs, options);
  }

  /** Resolve any accepted input. Without input, loads `policies/` from the working directory. */
  static from(input: PolicyInput | undefined, options: PolicyOptions = {}): Policy {
    if (input instanceof Policy) return input;
    if (input === undefined) return Policy.load("policies", options);
    if (typeof input === "string" || Array.isArray(input)) return Policy.load(input as string | string[], options);
    if (isPlainObject(input)) return Policy.fromObject(input, options);
    throw new HitlError("hitl.policy_input", "expected a policy path, a list of paths, an inline policy or a Policy");
  }

  /** The JSONPaths (over the Action document) this policy declares secret for `tool`. */
  secretPaths(tool: string): string[] {
    return [
      ...new Set(this.secrets.filter((d) => d.toolMatcher.match(tool).status !== "fail").flatMap((d) => d.paths)),
    ];
  }

  /** Pure, synchronous evaluation with the facts given (no IO). */
  evaluate(action: Action, facts: Facts = {}, options0: EvaluateOptions = {}): Decision {
    // Failure lines never print a value the redaction masks, whoever calls (gate, CLI explain, policy tests).
    const options: EvaluateOptions =
      options0.masked !== undefined
        ? options0
        : {
            ...options0,
            masked:
              maskedForAction(
                action,
                this.secretPaths(action.tool),
                options0.inputSchema ? [options0.inputSchema] : [],
              ) ?? null,
          };
    const full = applyInvariants(
      this.merged,
      action,
      evaluatePolicy(this.merged, action, facts, options),
      facts,
      options,
    );
    // A tenant overlay can only tighten. The base policy (its rules and its default) is evaluated on its own and the
    // more restrictive outcome wins, so an overlay rule never turns the base default deny into an ask.
    if (action.tenant !== undefined && this.rules.some((r) => r.tenant === action.tenant)) {
      const merged = { ...this.merged, rules: this.merged.rules.filter((r) => r.tenant === undefined) };
      const base = applyInvariants(merged, action, evaluatePolicy(merged, action, facts, options), facts, options);
      if (effectRank(base.effect) > effectRank(full.effect)) return base;
    }
    return full;
  }
}
