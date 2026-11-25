import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 20000,
    coverage: {
      provider: "v8",
      include: ["src/**"],
      // Entry shims and the framework adapters (covered by their own suites) are excluded.
      // Without VIEWPORT_HITL_TEST_POSTGRES_DSN the postgres contract suite is skipped, so its source is not measured.
      exclude: [
        ...(process.env.VIEWPORT_HITL_TEST_POSTGRES_DSN ? [] : ["src/postgres/**"]),"src/cli/bin.ts", "src/node.ts", "src/langgraph/**", "src/claude-agent-sdk/**", "src/openai-agents/**", "src/ai-sdk/**", "src/channel/types.ts"],
      reporter: ["text-summary"],
    },
  },
});
