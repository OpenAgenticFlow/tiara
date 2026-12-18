#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { TiaraOrchestrator } from "./core/orchestrator.mjs";
import { loadWorkflowsFromDir } from "./core/yaml.mjs";
import { ChromeCdpNode, SimulatorNode } from "./nodes/index.mjs";
import { createTiaraServer } from "./tunnel/server.mjs";
import { BlindOtpVault } from "./vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const WORKFLOWS_DIR = path.join(REPO_ROOT, "workflows");

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith("--")) {
      const key = token.slice(2);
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

function printHelp() {
  console.log(`OpenTiara v0.1 CLI — Local-first Cross-Device Control Plane

Usage:
  opentiara start [--host 127.0.0.1] [--port 7742] [--cdp-url http://127.0.0.1:9222] [--token <secret>]
  opentiara validate
  opentiara cdp-tabs [--cdp-url http://127.0.0.1:9222]
`);
}

async function cmdValidate() {
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  console.log(`Validated ${workflows.length} OpenTiara workflow(s) against SECURITY.md invariants:`);
  for (const wf of workflows) {
    console.log(
      `  ✓ ${wf.metadata.id} (${wf.steps.length} steps, blind_otp=${Boolean(wf.auth_bridge.blind_otp)}, pause_state=${wf.validatedHitl.pauseState})`,
    );
  }
}

async function cmdCdpTabs(cdpUrl) {
  const cdp = new ChromeCdpNode({ cdpUrl });
  const result = await cdp.probe();
  if (!result.connected) {
    console.log(`No Chrome CDP listener detected at ${result.cdpUrl}.`);
    console.log(
      'Tip (macOS): /Applications/Google\\ Chrome.app/Contents/MacOS/Google\\ Chrome --remote-debugging-port=9222 --user-data-dir="$HOME/.opentiara-chrome-profile"',
    );
    return;
  }
  console.log(`Connected to Chrome CDP at ${result.cdpUrl} (${result.tabs.length} page tab(s)):`);
  for (const tab of result.tabs) {
    console.log(`  • ${tab.title} — ${tab.url}`);
  }
}

async function cmdStart(opts) {
  const host = String(opts.host || process.env.OPENTIARA_HOST || "127.0.0.1");
  const port = Number(opts.port ?? process.env.OPENTIARA_PORT ?? 7742);
  const cdpUrl = String(opts["cdp-url"] || process.env.OPENTIARA_CDP_URL || "http://127.0.0.1:9222");

  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl });
  const orchestrator = new TiaraOrchestrator({
    workflows,
    vault,
    simulatorNode,
    chromeCdpNode,
  });

  const tiaraServer = createTiaraServer({
    orchestrator,
    vault,
    chromeCdpNode,
    host,
    port,
    token: typeof opts.token === "string" ? opts.token : undefined,
  });

  const addr = await tiaraServer.start();
  const cdpProbe = await chromeCdpNode.probe();
  const displayHost = addr.host.includes(":") ? `[${addr.host}]` : addr.host;
  const pairUrl = `http://${displayHost}:${addr.port}/?pair=${tiaraServer.token}`;

  console.log("\nOpenTiara v0.1 Control Hub running (local-first, zero telemetry)\n");
  console.log(`  Pair Pocket Deck : ${pairUrl}`);
  console.log(`  Blind OTP Webhook: POST http://${displayHost}:${addr.port}/api/otp/webhook`);
  console.log(
    `  Chrome CDP Node  : ${cdpProbe.connected ? `Connected (${cdpProbe.tabs.length} tab(s) @ ${cdpUrl})` : `Not detected (${cdpUrl}) — Simulator ready`}`,
  );
  if (addr.host === "127.0.0.1" || addr.host === "localhost") {
    console.log(
      `  Cloudflare Tunnel: cloudflared tunnel --url http://${displayHost}:${addr.port}`,
    );
  }
  console.log("\nPress Ctrl+C to shut down cleanly.\n");

  const shutdown = async () => {
    await tiaraServer.stop();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    printHelp();
    return;
  }

  const command = args._[0] || "start";
  if (command === "validate") {
    await cmdValidate();
  } else if (command === "cdp-tabs") {
    await cmdCdpTabs(String(args["cdp-url"] || "http://127.0.0.1:9222"));
  } else if (command === "start") {
    await cmdStart(args);
  } else {
    console.error(`Unknown command: ${command}`);
    printHelp();
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
