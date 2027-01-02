/**
 * Shared CLI plumbing: repository paths, boolean flag parsing and the local Hub
 * runtime file (`~/.opentiara/runtime.json`) helpers used across `opentiara` commands.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { resolveRuntimePath, resolveRuntimePathCandidates } from "../core/paths.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const REPO_ROOT = path.resolve(__dirname, "../..");
export const WORKFLOWS_DIR = path.join(REPO_ROOT, "workflows");
export const HARNESS_PATH = path.join(REPO_ROOT, "test-harness/login-2fa.html");
export const DEFAULT_RUNTIME_PATH = resolveRuntimePath();

// Flags that never take a value. Keeping them boolean lets positional arguments follow
// them (e.g. `opentiara scan --no-defaults <path>` must not swallow `<path>`).
export const BOOLEAN_FLAGS = new Set([
  "all",
  "auto-connect",
  "dry-run",
  "elicitation-interop",
  "enforce-signed-critical",
  "ephemeral",
  "fast",
  "help",
  "imessage-otp",
  "json",
  "keep-awake",
  "launch-chrome",
  "leak-check",
  "list",
  "list-presets",
  "no-color",
  "no-defaults",
  "no-enforce-signed-critical",
  "no-open",
  "no-qr",
  "no-require-e2e",
  "no-runtime-file",
  "no-tunnel",
  "persistent-pair",
  "probe-ws",
  "require-device-signature",
  "require-e2e",
  "unwrap-mcp",
  "wrap-mcp",
  "yes",
]);

export function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith("--")) {
      const key = token.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        args[key] = true;
        continue;
      }
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        args[key] = next;
        i += 1;
      } else {
        args[key] = true;
      }
    } else if (token === "-h") {
      args.help = true;
    } else {
      args._.push(token);
    }
  }
  return args;
}

export function writeRuntimeFile(runtimePath, data) {
  fs.mkdirSync(path.dirname(runtimePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(runtimePath, JSON.stringify(data, null, 2), { mode: 0o600 });
}

export function removeOwnRuntimeFile(runtimePath) {
  try {
    if (!fs.existsSync(runtimePath)) return;
    const raw = JSON.parse(fs.readFileSync(runtimePath, "utf8"));
    if (raw.pid === process.pid) {
      fs.unlinkSync(runtimePath);
    }
  } catch {
    // ignore cleanup error
  }
}

async function probeSingleRuntimeFile(runtimePath) {
  try {
    if (!fs.existsSync(runtimePath)) return null;
    const info = JSON.parse(fs.readFileSync(runtimePath, "utf8"));
    if (!info?.baseUrl || !info?.token) return null;
    const res = await fetch(`${info.baseUrl}/api/status?light=1`, {
      headers: { Authorization: `Bearer ${info.token}` },
      signal: AbortSignal.timeout(1000),
    });
    if (!res.ok) return null;
    return { ...info, runtimePath };
  } catch {
    return null;
  }
}

export async function probeRunningHub(runtimePath = DEFAULT_RUNTIME_PATH) {
  const candidates =
    !runtimePath || runtimePath === DEFAULT_RUNTIME_PATH
      ? resolveRuntimePathCandidates()
      : [runtimePath];
  for (const candidate of candidates) {
    const found = await probeSingleRuntimeFile(candidate);
    if (found) return found;
  }
  return null;
}

