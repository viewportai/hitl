import { cpSync, existsSync, mkdirSync } from "node:fs";
import { defineConfig } from "tsup";

/** Adapter entries are added by the adapter build when their sources exist. */
const adapters = ["langgraph", "claude-agent-sdk", "openai-agents", "ai-sdk"].filter((a) => existsSync(`src/${a}/index.ts`));

export default defineConfig({
  entry: {
    index: "src/index.ts",
    node: "src/node.ts",
    bin: "src/cli/bin.ts",
    "testing/index": "src/testing/index.ts",
    "vitest/index": "src/vitest/index.ts",
    "sqlite/index": "src/sqlite/index.ts",
    "postgres/index": "src/postgres/index.ts",
    "terminal/index": "src/terminal/index.ts",
    "slack/index": "src/slack/index.ts",
    "webhook/index": "src/webhook/index.ts",
    "web/index": "src/web/index.ts",
    "console/index": "src/console/index.ts",
    "crypto/index": "src/crypto/index.ts",
    ...Object.fromEntries(adapters.map((a) => [`${a}/index`, `src/${a}/index.ts`])),
  },
  format: ["esm"],
  dts: true,
  clean: true,
  splitting: true,
  target: "es2022",
  platform: "neutral",
  removeNodeProtocol: false,
  external: [/^node:/, "better-sqlite3", "pg", "vitest", /^@langchain\//, "langchain", "@openai/agents", "@openai/agents-core", "ai", "@anthropic-ai/claude-agent-sdk", "@opentelemetry/api", /^@viewportai\/core/],
  onSuccess: async () => {
    mkdirSync("schemas", { recursive: true });
    cpSync("../spec/schemas/hitl", "schemas", { recursive: true });
  },
});
