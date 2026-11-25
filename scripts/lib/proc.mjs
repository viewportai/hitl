// Shared helpers for the repo scripts: child processes with a timeout (macOS has no `timeout`), a key-free
// environment, and CI detection. Node built-ins only, so the scripts run before `make setup`.
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

/** True when running in CI (`CI=true`, as GitHub Actions sets) or when `--ci` was passed. */
export const isCI = process.env.CI === "true" || process.env.CI === "1" || process.argv.includes("--ci");

const SECRET_NAMES = new Set([
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_AUTH_TOKEN",
  "GOOGLE_API_KEY",
  "GEMINI_API_KEY",
  "SLACK_BOT_TOKEN",
  "LANGSMITH_API_KEY",
  "LANGCHAIN_API_KEY",
]);

/**
 * The current environment minus model and service credentials, so examples and docs snippets prove they run with
 * no keys. Removes the names above and anything ending in `_API_KEY`.
 */
export function keylessEnv(extra = {}) {
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    if (SECRET_NAMES.has(name) || name.endsWith("_API_KEY")) delete env[name];
  }
  return { ...env, ...extra };
}

/**
 * Run a command, streaming or capturing output. Resolves with `{ code, signal, timedOut, stdout, stderr }`.
 * Never rejects on a non-zero exit; a spawn failure (command not found) resolves with code 127.
 */
export function run(cmd, args, { cwd = repoRoot, env = process.env, timeoutMs = 300_000, capture = false } = {}) {
  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const child = spawn(cmd, args, {
      cwd,
      env,
      stdio: ["ignore", capture ? "pipe" : "inherit", capture ? "pipe" : "inherit"],
      shell: process.platform === "win32",
    });
    if (capture) {
      child.stdout.on("data", (d) => {
        stdout += d;
      });
      child.stderr.on("data", (d) => {
        stderr += d;
      });
    }
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeoutMs);
    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({ code: 127, signal: null, timedOut, stdout, stderr: `${stderr}${err.message}\n` });
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code: code ?? 1, signal, timedOut, stdout, stderr });
    });
  });
}

export function relative(path) {
  return path.startsWith(repoRoot) ? path.slice(repoRoot.length + 1) : path;
}

export const log = (msg) => process.stdout.write(`${msg}\n`);
export const fail = (msg) => process.stderr.write(`${msg}\n`);
