/**
 * @viewportai/hitl: human approval and policy gates before agent side effects. Edge safe: no Node built-ins here.
 * Policy files load through the `node` export condition (or `process.getBuiltinModule`); edge runtimes pass policies
 * inline or use `Policy.parse(text)`.
 */

export { DEFAULT_GRANT_TTL } from "./approval/grants.js";
export {
  applyReview,
  cancel,
  eligible,
  expireIfDue,
  identityChannel,
  type ReviewContext,
  type ReviewOutcome,
  satisfy,
} from "./approval/lifecycle.js";
export { approvalRequest, resolveTo } from "./approval/request.js";
export {
  type ApproveOptions,
  type Approver,
  type ApproverContext,
  approve,
  auto,
  chain,
  type Deferred,
  type DenyOptions,
  deny,
  escalate,
  type HumanOptions,
  human,
  isDeferred,
  quorum,
} from "./approvers/index.js";
export { Authorization, type AuthorizationInit } from "./authorization.js";
export type {
  ApprovalRequest,
  ApprovalStatusDoc,
  Channel,
  Delivered,
  DeliveryContext,
  Inbound,
  InboundRequest,
  InboundResponse,
  Receiver,
  Rejected,
  RespondResult,
  StatusQuery,
  Verified,
} from "./channel/types.js";
export { actionDigest, boundContext, freezeArgs, matchDigest, shortDigest } from "./digest.js";
export { ActionDenied, ApprovalPending, type AuthorizationLike, HitlError, PolicyError } from "./errors.js";
export {
  type ApproverRef,
  type AuthorizeOptions,
  Gate,
  type GatedTool,
  type GatedToolOptions,
  type GateMode,
  type GateOptions,
  gatedBy,
  type IdentityResolver,
  type Logger,
  type PolicyInfo,
  type PolicyResolver,
  type RespondOptions,
  type Reviewer,
  type Scorer,
  type ToolCallOptions,
} from "./gate.js";
export {
  Decision,
  type DecisionData,
  type EvaluateOptions,
  type Facts,
  type RuleStatus,
  type RuleTrace,
  refusal,
} from "./policy/evaluate.js";
export { type LintFinding, lintPolicy } from "./policy/lint.js";
export type { ApproverSpec, LimitSpec, PolicyTest, Rule } from "./policy/normalize.js";
export { Policy, type PolicyInput, type PolicyOptions } from "./policy/policy.js";
export { type PolicyTestResult, runPolicyTests } from "./policy/tests.js";
export {
  type AppendOptions,
  digestReceipt,
  type OperatorAction,
  operatorActionEntry,
  type Receipt,
  type ReceiptAction,
  type ReceiptEntry,
  type ReceiptFields,
  type ReceiptKind,
  ReceiptLog,
  type ReceiptLogOptions,
  seal,
  type VerifyResult,
  verifyReceipts,
} from "./receipts/chain.js";
export { FileReceipts, fileReceipts } from "./receipts/file.js";
export {
  deriveRedactKey,
  hmacSha256Hex,
  redactionMarker,
  redactSecrets,
  SECRET_KEY_SUFFIXES,
  SECRET_KEYS,
} from "./redact.js";
export { MemoryStore, memory } from "./store/memory.js";
export type {
  ApprovalQuery,
  ApprovalStore,
  Conflict,
  Execution,
  ExecutionStore,
  GrantQuery,
  GrantStore,
  HistoryAppendOptions,
  HistoryEntry,
  HistoryStore,
  HitlStore,
  LimitStore,
  Page,
  ReceiptReadOptions,
  ReceiptStore,
  ReserveInput,
  ReserveResult,
  SecretStore,
} from "./store/types.js";
export { isConflict, receiptRead, tenantMatches } from "./store/types.js";
export type {
  Action,
  Actor,
  Answer,
  Approval,
  ApprovalStatus,
  AuthorizationStatus,
  DecisionRecord,
  Delivery,
  Effect,
  Grant,
  GrantSpec,
  Requirement,
  Review,
  ReviewInput,
} from "./types.js";
export { isTerminal, TERMINAL } from "./types.js";
