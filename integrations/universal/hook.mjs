#!/usr/bin/env node
/**
 * Universal Multi-Agent Real-Time Firewall Hook Entrypoint for OpenTiara.
 *
 * Usage:
 *   node integrations/universal/hook.mjs --agent <antigravity|claude-code|codex|gemini-cli|cursor|windsurf|vscode|cline> [--event <pre|post>]
 */

import { runUniversalHookCli } from "../../src/firewall/universal-hook.mjs";

function parseArgs(argv) {
  let agent = "antigravity";
  let eventHint = "pre";
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--agent" && argv[i + 1]) {
      agent = argv[++i];
    } else if (arg.startsWith("--agent=")) {
      agent = arg.slice("--agent=".length);
    } else if (arg === "--event" && argv[i + 1]) {
      eventHint = argv[++i];
    } else if (arg.startsWith("--event=")) {
      eventHint = arg.slice("--event=".length);
    }
  }
  return { agent, eventHint };
}

const { agent, eventHint } = parseArgs(process.argv.slice(2));
await runUniversalHookCli({ agent, eventHint });
