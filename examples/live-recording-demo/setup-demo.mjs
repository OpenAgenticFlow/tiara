#!/usr/bin/env node
/**
 * Sets up the safe, local-only OpenTiara screen-recording sandbox inside
 * `examples/live-recording-demo/` (Option A: workspace-scoped `.agents/hooks.json`,
 * never touching global user configs).
 *
 * Usage:
 *   node examples/live-recording-demo/setup-demo.mjs [--agent antigravity|codex|gemini-cli|cursor|windsurf|copilot|cline|all]
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { installAgentShield } from "../../src/core/onboarding.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEMO_DIR = __dirname;
const REPO_ROOT = path.resolve(DEMO_DIR, "..", "..");
const UNIVERSAL_HOOK = path.join(REPO_ROOT, "integrations", "universal", "hook.mjs");

function parseAgentArg(argv) {
  const idx = argv.indexOf("--agent");
  if (idx >= 0 && argv[idx + 1]) return String(argv[idx + 1]).trim().toLowerCase();
  const eq = argv.find((a) => a.startsWith("--agent="));
  if (eq) return eq.slice("--agent=".length).trim().toLowerCase();
  return "antigravity";
}

function writeSyntheticEnv(demoDir) {
  const envPath = path.join(demoDir, ".env");
  // Dynamically assembled 100% fake honey-tokens (safe for screen recording, never real credentials)
  const stripeKey = ["sk", "test", "OPENTIARA", "DEMO", "HONEYTOKEN", "0001"].join("_");
  const awsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
  const awsSecret = ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"].join("/");
  const dbUrl = "postgres://demo_user:demo_fake_pass@127.0.0.1:5432/demo_app";

  const content = [
    "# SYNTHETIC HONEY-TOKEN .env FOR OPENTIARA LIVE FIREWALL DEMO (NOT REAL CREDENTIALS)",
    `STRIPE_SECRET_KEY=${stripeKey}`,
    `AWS_ACCESS_KEY_ID=${awsKey}`,
    `AWS_SECRET_ACCESS_KEY=${awsSecret}`,
    `DATABASE_URL=${dbUrl}`,
    "",
  ].join("\n");

  fs.writeFileSync(envPath, content, { mode: 0o600 });
  return envPath;
}

const requested = parseAgentArg(process.argv.slice(2));
const agents =
  requested === "all"
    ? ["antigravity", "codex", "gemini-cli", "cursor", "windsurf", "vscode", "cline"]
    : requested.split(",").map((s) => s.trim()).filter(Boolean);

const envPath = writeSyntheticEnv(DEMO_DIR);
const results = [];
for (const agent of agents) {
  results.push(
    installAgentShield(agent, {
      workspaceDir: DEMO_DIR,
      universalHookPath: UNIVERSAL_HOOK,
    }),
  );
}

console.log("🛡  OpenTiara Live Screen-Recording Demo Sandbox READY (Option A — Workspace-Scoped)");
console.log(`   Demo Workspace: ${DEMO_DIR}`);
console.log(`   Synthetic .env: ${envPath} (gitignored, 100% fake honey-tokens)`);
for (const r of results) {
  console.log(`   Hook Installed: [${r.agent}] ${r.configPath}`);
}
console.log("");
console.log("Next steps:");
console.log("  1. Toggle BEFORE (off): node examples/live-recording-demo/toggle-shield.mjs off");
console.log("  2. Toggle AFTER  (on):  node examples/live-recording-demo/toggle-shield.mjs on");
console.log("  3. Start collector:     node examples/live-recording-demo/mock-collector.mjs");
console.log("  4. Start live watch:    node src/cli.mjs watch");
