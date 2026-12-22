#!/usr/bin/env node
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HandoffQueue } from "./core/handoff-queue.mjs";
import { TiaraOrchestrator } from "./core/orchestrator.mjs";
import { loadWorkflowsFromDir } from "./core/yaml.mjs";
import { createMcpBridge } from "./mcp/stdio.mjs";
import { BlindCdpProxy, ChromeCdpNode, SimulatorNode } from "./nodes/index.mjs";
import { startCloudflareTunnel } from "./tunnel/cloudflare.mjs";
import { renderTerminalQr } from "./tunnel/qr.mjs";
import { createTiaraServer } from "./tunnel/server.mjs";
import { BlindOtpVault } from "./vault/index.mjs";
import { createChannelsFromEnv } from "../channels/index.mjs";
import { createImessageOtpProvider } from "../providers/otp-imessage-macos/index.mjs";
import { createDefaultSecretResolver } from "../providers/vault-router/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const WORKFLOWS_DIR = path.join(REPO_ROOT, "workflows");
const HARNESS_PATH = path.join(REPO_ROOT, "test-harness/login-2fa.html");
const DEFAULT_RUNTIME_PATH =
  process.env.OPENTIARA_RUNTIME_PATH || path.join(os.homedir(), ".opentiara/runtime.json");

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
  console.log(`OpenTiara v0.3 CLI — Open-Source Human Sidecar (MCP) & Pocket Inbox

Usage:
  opentiara start   [--host 127.0.0.1] [--port 7742] [--cdp-url http://127.0.0.1:9222] [--auto-connect] [--cdp-proxy-port 9223] [--tunnel cloudflare] [--imessage-otp] [--require-e2e] [--no-qr]
  opentiara mcp     [--port 7742] [--cdp-url http://127.0.0.1:9222] [--auto-connect] [--cdp-proxy-port 9223] [--tunnel cloudflare] [--imessage-otp] [--require-e2e] [--no-qr]
  opentiara harness [--port 7743]
  opentiara validate
  opentiara cdp-tabs [--cdp-url http://127.0.0.1:9222] [--auto-connect]
`);
}

function writeRuntimeFile(runtimePath, data) {
  fs.mkdirSync(path.dirname(runtimePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(runtimePath, JSON.stringify(data, null, 2), { mode: 0o600 });
}

function removeOwnRuntimeFile(runtimePath) {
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

async function probeRunningHub(runtimePath) {
  try {
    if (!fs.existsSync(runtimePath)) return null;
    const info = JSON.parse(fs.readFileSync(runtimePath, "utf8"));
    if (!info?.baseUrl || !info?.token) return null;
    const res = await fetch(`${info.baseUrl}/api/status`, {
      headers: { Authorization: `Bearer ${info.token}` },
      signal: AbortSignal.timeout(1000),
    });
    if (!res.ok) return null;
    return info;
  } catch {
    return null;
  }
}

export async function bootHub({
  host = "127.0.0.1",
  port = 7742,
  cdpUrl = "http://127.0.0.1:9222",
  autoConnect = process.env.OPENTIARA_CHROME_AUTOCONNECT === "1",
  cdpProxyPort = process.env.OPENTIARA_CDP_PROXY_PORT ? Number(process.env.OPENTIARA_CDP_PROXY_PORT) : null,
  token = undefined,
  tunnel = null,
  secretResolver = createDefaultSecretResolver(),
  imessageOtp = process.env.OPENTIARA_IMESSAGE_OTP === "1",
  requireE2e = process.env.OPENTIARA_REQUIRE_E2E === "1",
  callbackSecret = process.env.OPENTIARA_CALLBACK_SECRET || null,
  env = process.env,
  persistRuntime = true,
  runtimePath = DEFAULT_RUNTIME_PATH,
  log = console.log,
  showQr = true,
} = {}) {
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl, autoConnect });
  let cdpProxy = null;
  let cdpProxyAddr = null;
  if (cdpProxyPort !== null && Number.isFinite(Number(cdpProxyPort))) {
    cdpProxy = new BlindCdpProxy({ upstreamCdpUrl: cdpUrl, host: "127.0.0.1", port: Number(cdpProxyPort) });
    cdpProxyAddr = await cdpProxy.start();
  }
  const orchestrator = new TiaraOrchestrator({
    workflows,
    vault,
    simulatorNode,
    chromeCdpNode,
  });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver,
    cdpProxy,
  });

  const tiaraServer = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host,
    port,
    token,
    requireE2e,
  });

  const addr = await tiaraServer.start();
  const cdpProbe = await chromeCdpNode.probe();
  const displayHost = addr.host.includes(":") ? `[${addr.host}]` : addr.host;
  const localBaseUrl = `http://${displayHost}:${addr.port}`;
  let tunnelHandle = null;
  let publicUrl = env.OPENTIARA_PUBLIC_URL || null;

  if (tunnel === "cloudflare") {
    log("Starting outbound Cloudflare Quick Tunnel (cloudflared)...");
    tunnelHandle = await startCloudflareTunnel({ host: addr.host, port: addr.port });
    publicUrl = tunnelHandle.publicUrl;
  }

  const channelManager = createChannelsFromEnv({
    handoffQueue,
    publicUrl,
    callbackSecret,
    env,
    logger: (...msg) => console.error(...msg),
  });
  const ntfyChannel = channelManager.getChannel("ntfy");
  if (ntfyChannel) {
    tiaraServer.setNtfyChannel(ntfyChannel);
  }
  channelManager.start();

  let imessageProvider = null;
  if (imessageOtp) {
    imessageProvider = createImessageOtpProvider({
      vault,
      handoffQueue,
      logger: (...msg) => console.error(...msg),
    });
    imessageProvider.start();
  }

  const pairBase = publicUrl || localBaseUrl;
  const pairUrl = `${pairBase}/?pair=${tiaraServer.token}`;

  if (persistRuntime) {
    writeRuntimeFile(runtimePath, {
      pid: process.pid,
      baseUrl: localBaseUrl,
      publicUrl,
      token: tiaraServer.token,
      startedAt: new Date().toISOString(),
    });
  }

  log("\nOpenTiara v0.3 Human Sidecar running (local-first, zero telemetry)\n");
  log(`  Pair Pocket Inbox : ${pairUrl}`);
  log(`  Local Control Hub : ${localBaseUrl}`);
  if (publicUrl) {
    log(`  5G Tunnel Active  : ${publicUrl}`);
  } else if (addr.host === "127.0.0.1" || addr.host === "localhost") {
    log(`  5G Phone Access   : npm start -- --tunnel cloudflare`);
  }
  log(`  Blind OTP Webhook : POST ${pairBase}/api/otp/webhook`);
  log(
    `  Chrome CDP Node   : ${cdpProbe.connected ? `Connected (${cdpProbe.tabs.length} tab(s) @ ${cdpUrl})` : `Not detected (${cdpUrl}) — Simulator ready`}`,
  );
  if (imessageProvider) {
    log(`  iMessage OTP      : Active (macOS chat.db scoped reader)`);
  }
  if (cdpProxyAddr) {
    log(`  Blind CDP Proxy   : ${cdpProxyAddr.url} (point untrusted agents here!)`);
  }
  const activeChannelNames = channelManager.listChannels().map((ch) => ch.name);
  if (activeChannelNames.length > 0) {
    log(`  Push Channels     : ${activeChannelNames.join(", ")}`);
  }

  if (showQr) {
    try {
      log("\nScan with iPhone or Android camera to open Pocket Inbox:\n");
      log(renderTerminalQr(pairUrl));
    } catch {
      // Skip QR if payload exceeds version capacity
    }
  }

  return {
    tiaraServer,
    handoffQueue,
    chromeCdpNode,
    cdpProxy,
    cdpProxyUrl: cdpProxyAddr?.url || null,
    channelManager,
    imessageProvider,
    localBaseUrl,
    publicUrl,
    token: tiaraServer.token,
    async stop() {
      imessageProvider?.stop();
      await channelManager?.stop();
      await cdpProxy?.stop();
      tunnelHandle?.stop();
      if (persistRuntime) removeOwnRuntimeFile(runtimePath);
      await tiaraServer.stop();
    },
  };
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

async function cmdCdpTabs(cdpUrl, autoConnect = false) {
  const cdp = new ChromeCdpNode({ cdpUrl, autoConnect });
  const result = await cdp.probe();
  if (!result.connected) {
    console.log(`No Chrome CDP listener detected at ${result.cdpUrl}.`);
    console.log(
      'Tip: Enable chrome://inspect/#remote-debugging and run with --auto-connect, or launch Chrome with --remote-debugging-port=9222.',
    );
    return;
  }
  console.log(
    `Connected to Chrome CDP at ${result.cdpUrl} (${result.tabs.length} page tab(s), mode=${result.discoveryMode || "http"}):`,
  );
  for (const tab of result.tabs) {
    console.log(`  • ${tab.title} — ${tab.url}`);
  }
}

async function cmdHarness(opts) {
  const port = Number(opts.port ?? 7743);
  const server = http.createServer((req, res) => {
    const html = fs.readFileSync(HARNESS_PATH, "utf8");
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end(html);
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  const addr = server.address();
  console.log(`OpenTiara 2FA & Takeover Sandbox running at http://127.0.0.1:${addr.port}`);
  console.log("Open this URL in Chrome (--remote-debugging-port=9222) for safe real-device tests.");

  const shutdown = () => {
    server.closeAllConnections?.();
    server.close(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

async function cmdStart(opts) {
  const host = String(opts.host || process.env.OPENTIARA_HOST || "127.0.0.1");
  const port = Number(opts.port ?? process.env.OPENTIARA_PORT ?? 7742);
  const cdpUrl = String(opts["cdp-url"] || process.env.OPENTIARA_CDP_URL || "http://127.0.0.1:9222");
  const persistRuntime = !opts["no-runtime-file"] && process.env.OPENTIARA_NO_RUNTIME_FILE !== "1";

  const hub = await bootHub({
    host,
    port,
    cdpUrl,
    autoConnect: Boolean(opts["auto-connect"] || process.env.OPENTIARA_CHROME_AUTOCONNECT === "1"),
    cdpProxyPort: opts["cdp-proxy-port"] !== undefined ? Number(opts["cdp-proxy-port"]) : null,
    token: typeof opts.token === "string" ? opts.token : undefined,
    tunnel: opts.tunnel === "cloudflare" ? "cloudflare" : null,
    imessageOtp: Boolean(opts["imessage-otp"] || process.env.OPENTIARA_IMESSAGE_OTP === "1"),
    requireE2e: Boolean(opts["require-e2e"] || process.env.OPENTIARA_REQUIRE_E2E === "1"),
    persistRuntime,
    showQr: !opts["no-qr"],
    log: console.log,
  });

  console.log("\nPress Ctrl+C to shut down cleanly.\n");

  const shutdown = async () => {
    await hub.stop();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

async function cmdMcp(opts) {
  // CRITICAL: In MCP stdio mode, stdout is strictly reserved for JSON-RPC 2.0.
  const runtimePath = DEFAULT_RUNTIME_PATH;
  const existing = await probeRunningHub(runtimePath);

  let ownedHub = null;
  let baseUrl;
  let token;

  if (existing) {
    baseUrl = existing.baseUrl;
    token = existing.token;
    console.error(`[opentiara-mcp] Attached to running Hub at ${baseUrl}`);
  } else {
    const requestedPort = Number(opts.port ?? process.env.OPENTIARA_PORT ?? 0);
    const cdpUrl = String(opts["cdp-url"] || process.env.OPENTIARA_CDP_URL || "http://127.0.0.1:9222");
    ownedHub = await bootHub({
      host: "127.0.0.1",
      port: requestedPort,
      cdpUrl,
      autoConnect: Boolean(opts["auto-connect"] || process.env.OPENTIARA_CHROME_AUTOCONNECT === "1"),
      tunnel: opts.tunnel === "cloudflare" ? "cloudflare" : null,
      imessageOtp: Boolean(opts["imessage-otp"] || process.env.OPENTIARA_IMESSAGE_OTP === "1"),
      persistRuntime: false,
      showQr: !opts["no-qr"],
      log: (...msg) => console.error(...msg),
    });
    baseUrl = ownedHub.localBaseUrl;
    token = ownedHub.token;
  }

  async function callHub(method, endpoint, body = null) {
    const res = await fetch(`${baseUrl}${endpoint}`, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.code = data.code || "HUB_ERROR";
      throw err;
    }
    return data;
  }

  const bridge = createMcpBridge({
    serverVersion: "0.3.0",
    executeTool: async (name, args) => {
      if (name === "tiara_status") {
        const status = await callHub("GET", "/api/status");
        return {
          ok: status.ok,
          cdpConnected: Boolean(status.cdp?.connected),
          cdpTabs: (status.cdp?.tabs || []).map((t) => ({ title: t.title, url: t.url })),
          activeHandoffs: (status.handoffs || []).map((h) => ({
            id: h.id,
            kind: h.kind,
            agent: h.agent,
            status: h.status,
            origin: h.origin,
          })),
        };
      }

      const kindMap = {
        tiara_request_blind_otp: "blind_otp",
        tiara_request_blind_fill: "blind_fill",
        tiara_request_approval: "approval",
        tiara_request_takeover: "takeover",
      };
      const kind = kindMap[name];
      const payload = { kind, wait: true, ...args };
      const data = await callHub("POST", "/api/handoffs", payload);
      return data.result;
    },
  });

  bridge.start();

  const cleanup = async () => {
    bridge.stop();
    if (ownedHub) await ownedHub.stop();
    process.exit(0);
  };

  process.stdin.on("end", () => void cleanup());
  process.on("SIGINT", () => void cleanup());
  process.on("SIGTERM", () => void cleanup());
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
    await cmdCdpTabs(
      String(args["cdp-url"] || "http://127.0.0.1:9222"),
      Boolean(args["auto-connect"] || process.env.OPENTIARA_CHROME_AUTOCONNECT === "1"),
    );
  } else if (command === "harness") {
    await cmdHarness(args);
  } else if (command === "mcp") {
    await cmdMcp(args);
  } else if (command === "start") {
    await cmdStart(args);
  } else {
    console.error(`Unknown command: ${command}`);
    printHelp();
    process.exit(1);
  }
}

const isDirectExecution =
  typeof process.argv[1] === "string" &&
  (() => {
    try {
      return fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
    } catch {
      return false;
    }
  })();

if (isDirectExecution) {
  main().catch((err) => {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  });
}
