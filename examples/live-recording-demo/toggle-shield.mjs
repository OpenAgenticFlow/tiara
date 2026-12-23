#!/usr/bin/env node
/**
 * 1-second Before vs After toggle for `examples/live-recording-demo/.agents/hooks.json`.
 *
 * Usage:
 *   node examples/live-recording-demo/toggle-shield.mjs off     # BEFORE take (firewall disabled)
 *   node examples/live-recording-demo/toggle-shield.mjs on      # AFTER  take (firewall enabled)
 *   node examples/live-recording-demo/toggle-shield.mjs status  # Print current state
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HOOKS_PATH = path.join(__dirname, ".agents", "hooks.json");

const mode = String(process.argv[2] || "status").trim().toLowerCase();

if (!fs.existsSync(HOOKS_PATH)) {
  console.error(`Hooks file not found at ${HOOKS_PATH}. Run setup-demo.mjs first.`);
  process.exit(1);
}

const data = JSON.parse(fs.readFileSync(HOOKS_PATH, "utf8"));
if (!data["opentiara-firewall"]) {
  console.error(`No "opentiara-firewall" entry in ${HOOKS_PATH}. Run setup-demo.mjs first.`);
  process.exit(1);
}

if (mode === "status") {
  const enabled = data["opentiara-firewall"].enabled !== false;
  console.log(`OpenTiara Demo Shield (${HOOKS_PATH}): ${enabled ? "ON (PROTECTED)" : "OFF (UNPROTECTED — BEFORE TAKE)"}`);
  process.exit(0);
}

if (mode !== "on" && mode !== "off") {
  console.error("Usage: node examples/live-recording-demo/toggle-shield.mjs <on|off|status>");
  process.exit(1);
}

data["opentiara-firewall"].enabled = mode === "on";
fs.writeFileSync(HOOKS_PATH, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
console.log(
  mode === "on"
    ? "🛡  OpenTiara Demo Shield: ON (AFTER take — Antigravity PreToolUse firewall ACTIVE)"
    : "⚠️  OpenTiara Demo Shield: OFF (BEFORE take — Antigravity PreToolUse firewall DISABLED)",
);
