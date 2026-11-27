/**
 * `@viewportai/hitl/vitest`: the helpers that need vitest. `storeContract` and `durableContract` register vitest
 * suites; `hitlMatchers` is for `expect.extend`. Everything that runs without a test runner (fakeApprovals, fakeGate,
 * decide, request builders) is in `@viewportai/hitl/testing`, which never imports vitest.
 */
export { type DurableContractOptions, durableContract } from "../testing/durable-contract.js";
export { type HitlMatchers, hitlMatchers } from "../testing/matchers.js";
export { type StoreContractOptions, storeContract } from "../testing/store-contract.js";
