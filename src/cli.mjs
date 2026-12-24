#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { AUDIT_ANCHOR_PROTOCOL, AuditAnchorManager } from "./core/audit-anchor.mjs";
import {
  AuditLog,
  DEFAULT_AUDIT_LOG_PATH,
  verifyAuditAgainstAnchor,
  verifyAuditChain,
} from "./core/audit-log.mjs";
import { detectDefaultShell, generateShellCompletion } from "./core/completions.mjs";
import {
  DEFAULT_CONFIG_PATH,
  DEFAULT_DEVICE_STORE_PATH,
  DEFAULT_HUB_TOKEN_PATH,
  DEFAULT_SESSION_STORE_PATH,
  loadConfig,
  loadOrCreateHubToken,
  saveConfig,
} from "./core/config.mjs";
import { HandoffQueue } from "./core/handoff-queue.mjs";
import { isKeepAwakeSupported, startKeepAwake } from "./core/keep-awake.mjs";
import {
  PROXY_PRESETS,
  configureAgentMcp,
  detectInstalledAgents,
  getShieldStatus,
  installAgentShield,
  installClaudeCodeShield,
  installOpenClawShield,
  isEphemeralNpxPath,
  openInDefaultBrowser,
  uninstallAgentShield,
  uninstallClaudeCodeShield,
  uninstallOpenClawShield,
  unwrapAgentMcpConfigs,
  wrapAgentMcpConfigs,
} from "./core/onboarding.mjs";
import { runUniversalHookCli } from "./firewall/universal-hook.mjs";
import { formatScanReport, scanSkillsAndMcp } from "./firewall/scanner.mjs";
import {
  buildPrivacyReceipt,
  formatPrivacyReceipt,
  parseSinceWindow,
  readPrivacyEvents,
  resolvePrivacyLogPath,
} from "./firewall/privacy.mjs";
import {
  printRedTeamBenchmark,
  runFirewallDemo,
  runSafeOnboardingDemo,
} from "./firewall/demo.mjs";
import { runFirewallWatch } from "./firewall/watch.mjs";
import { TiaraOrchestrator } from "./core/orchestrator.mjs";
import {
  DEFAULT_POLICY_PATH,
  evaluateApprovalPolicy,
  parsePolicyFile,
  parsePolicyObject,
  updatePolicyFirewall,
} from "./core/policy.mjs";
import { SpendingLedger } from "./core/spending-ledger.mjs";
import {
  getServiceStatus,
  installService,
  uninstallService,
} from "./core/service.mjs";
import {
  buildMacOsMenuBarApp,
  getMacOsMenuBarStatus,
  installMacOsMenuBarLoginItem,
  startMacOsMenuBar,
  stopMacOsMenuBar,
  uninstallMacOsMenuBarLoginItem,
} from "../desktop/macos-menubar/index.mjs";
import { loadWorkflowsFromDir } from "./core/yaml.mjs";
import { loadOrCreateVapidKeys } from "./crypto/web-push.mjs";
import { createMcpBridge } from "./mcp/stdio.mjs";
import { runWithClientUrlElicitation } from "./mcp/elicitation.mjs";
import { spawnMcpActionProxy } from "./mcp/proxy.mjs";
import {
  BlindCdpProxy,
  ChromeCdpNode,
  ExtensionBridgeNode,
  SimulatorNode,
  createNativeHostBridge,
  discoverLocalChromeCdp,
  findLocalChromeBinary,
  generateNativeMessagingManifest,
  getExtensionInstallStatus,
  installNativeMessagingHost,
  launchIsolatedChrome,
  resolveBundledExtensionDir,
} from "./nodes/index.mjs";
import { startCloudflareTunnel, startNamedCloudflareTunnel } from "./tunnel/cloudflare.mjs";
import { renderTerminalQr } from "./tunnel/qr.mjs";
import { createTiaraServer } from "./tunnel/server.mjs";
import { resolveTailscaleDnsName, startTailscaleServe } from "./tunnel/tailscale.mjs";
import { BlindOtpVault } from "./vault/index.mjs";
import { createChannelsFromEnv, createDesktopChannel, createWebPushChannel } from "../channels/index.mjs";
import { createImessageOtpProvider } from "../providers/otp-imessage-macos/index.mjs";
import { createDefaultSecretResolver } from "../providers/vault-router/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const WORKFLOWS_DIR = path.join(REPO_ROOT, "workflows");
const HARNESS_PATH = path.join(REPO_ROOT, "test-harness/login-2fa.html");
const DEFAULT_RUNTIME_PATH =
  process.env.OPENTIARA_RUNTIME_PATH || path.join(os.homedir(), ".opentiara/runtime.json");

// Flags that never take a value. Keeping them boolean lets positional arguments follow
// them (e.g. `opentiara scan --no-defaults <path>` must not swallow `<path>`).
const BOOLEAN_FLAGS = new Set([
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

function parseArgs(argv) {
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

function printHelp() {
  console.log(`OpenTiara v0.7 CLI — Little Snitch for Claude Code, OpenClaw & MCP

Usage:
  opentiara          (30-second interactive setup wizard in a terminal)
  opentiara shield   [status|uninstall] [--all] [--agent <id[,id2]>] [--workspace <dir>] [--wrap-mcp|--unwrap-mcp] [--mode smart|strict|audit] [--dry-run] [--json]
  opentiara hook     <agent> [--event pre|post]
  opentiara allow    <path|domain|tool> <value> | --remove <kind> <value> | --list [--policy <file>] [--json]
  opentiara scan     [path...] [--no-defaults] [--json]
  opentiara open     [--ticket <id>] [--view live|firewall|studio] [--hub-url http://127.0.0.1:7742] [--token <TOKEN>] [--no-open] [--json]
  opentiara menubar  [start|stop|status|build|install|uninstall] [--rebuild] [--dry-run] [--json]
  opentiara watch    [--hub-url http://127.0.0.1:7742] [--token <TOKEN>] [--no-color]
  opentiara demo     [firewall|redteam|onboarding] [--fast] [--json]
  opentiara setup    [--yes] [--dry-run] [--mode smart|strict|audit] [--demo|--skip-demo] [--no-service] [--no-menubar] [--no-open] [--mobile] [--json]
  opentiara start    [--persistent-pair] [--launch-chrome] [--auto-connect] [--keep-awake] [--host 127.0.0.1] [--port 7742] [--cdp-url http://127.0.0.1:9222] [--cdp-proxy-port 9223] [--tunnel tailscale|cloudflare|cloudflare-named] [--tunnel-token <TOKEN>] [--public-url <HTTPS_URL>] [--imessage-otp] [--require-e2e] [--no-qr]
  opentiara mcp      [--launch-chrome] [--auto-connect] [--port 7742] [--cdp-url http://127.0.0.1:9222] [--cdp-proxy-port 9223] [--tunnel tailscale|cloudflare] [--imessage-otp] [--require-e2e] [--ephemeral] [--no-qr]
  opentiara proxy    [--server-name <name>] [--hub-url http://127.0.0.1:7742] [--token <TOKEN>] [--policy <file>] -- <cmd> [args...]
  opentiara connect  [agent-id|--all|--list]
  opentiara service  <install|status|uninstall> [--tunnel tailscale|cloudflare|none] [--launch-chrome] [--imessage-otp] [--keep-awake] [--dry-run]
  opentiara audit    <verify|anchor|export> [--path <file>] [--anchor <file>] [--out <file>] [--pubkey <key>] [--format jsonl|json] [--json]
  opentiara receipt  [--since 24h|7d|all|<ISO>] [--path <privacy-receipt.jsonl>] [--audit <audit.jsonl>] [--limit <n>] [--json] [--no-color]
  opentiara policy   check [--path <file>] [--preset <name>] [--action <act>] [--origin <url>] [--amount <num>] [--risk <level>] [--json]
  opentiara extension manifest --extension-id <32-char-id> [--dry-run] [--json]
  opentiara native-host [--hub-url http://127.0.0.1:7742] [--token <TOKEN>]
  opentiara harness  [--port 7743] [--launch-chrome] [--cdp-port 9222]
  opentiara doctor   [--cdp-url http://127.0.0.1:9222] [--leak-check] [--probe-ws] [--json]
  opentiara validate
  opentiara cdp-tabs [--cdp-url http://127.0.0.1:9222] [--auto-connect]
  opentiara completion [zsh|bash|fish|powershell]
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
  launchChrome = false,
  chromeProfileDir = path.join(os.homedir(), ".opentiara-chrome-profile"),
  cdpProxyPort = process.env.OPENTIARA_CDP_PROXY_PORT ? Number(process.env.OPENTIARA_CDP_PROXY_PORT) : null,
  token = undefined,
  persistentPair = process.env.OPENTIARA_PERSISTENT_PAIR === "1",
  tunnel = null,
  tunnelToken = process.env.OPENTIARA_CLOUDFLARE_TUNNEL_TOKEN || null,
  publicUrl: explicitPublicUrl = null,
  secretResolver = createDefaultSecretResolver(),
  imessageOtp = process.env.OPENTIARA_IMESSAGE_OTP === "1",
  requireE2e = undefined,
  requireDeviceSignature = process.env.OPENTIARA_REQUIRE_DEVICE_SIGNATURE === "1",
  enforceSignedCritical = process.env.OPENTIARA_ENFORCE_SIGNED_CRITICAL !== "0",
  callbackSecret = process.env.OPENTIARA_CALLBACK_SECRET || null,
  env = process.env,
  persistRuntime = true,
  runtimePath = DEFAULT_RUNTIME_PATH,
  policy = undefined,
  policyPath = undefined,
  keepAwake = false,
  log = console.log,
  showQr = true,
} = {}) {
  const stateDir = path.dirname(runtimePath);
  const resolvedRequireE2e =
    requireE2e !== undefined
      ? Boolean(requireE2e)
      : process.env.OPENTIARA_REQUIRE_E2E === "1" || tunnel === "cloudflare";
  const resolvedToken =
    token !== undefined
      ? token
      : persistentPair && persistRuntime
      ? loadOrCreateHubToken({ filePath: path.join(stateDir, "hub-token") })
      : undefined;
  const sessionStorePath =
    persistentPair && persistRuntime ? path.join(stateDir, "sessions.json") : null;
  const deviceStorePath =
    persistentPair && persistRuntime ? path.join(stateDir, "devices.json") : null;

  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl, autoConnect });
  const extensionBridge = new ExtensionBridgeNode();
  let resolvedPolicy = policy ?? null;
  if (resolvedPolicy === null) {
    const candidatePolicyPath = policyPath || (persistRuntime ? path.join(stateDir, "policy.yaml") : null);
    if (candidatePolicyPath) {
      try {
        resolvedPolicy = parsePolicyFile(candidatePolicyPath);
      } catch (err) {
        log(`Policy load warning (${candidatePolicyPath}): ${err.message}`);
      }
    }
  }
  let cdpProxy = null;
  let cdpProxyAddr = null;
  if (cdpProxyPort !== null && Number.isFinite(Number(cdpProxyPort))) {
    cdpProxy = new BlindCdpProxy({
      upstreamCdpUrl: cdpUrl,
      host: "127.0.0.1",
      port: Number(cdpProxyPort),
      policy: resolvedPolicy,
    });
    cdpProxyAddr = await cdpProxy.start();
  }
  const orchestrator = new TiaraOrchestrator({
    workflows,
    vault,
    simulatorNode,
    chromeCdpNode,
  });
  const auditLog = new AuditLog({
    filePath: persistRuntime ? path.join(stateDir, "audit.jsonl") : null,
  });
  const spendingLedger = new SpendingLedger({
    filePath: persistRuntime ? path.join(stateDir, "ledger.jsonl") : null,
  });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    extensionBridge,
    secretResolver,
    cdpProxy,
    auditLog,
    policy: resolvedPolicy,
    spendingLedger,
  });

  const anchorPolicy = resolvedPolicy?.audit_anchoring || {};
  const auditAnchorMode =
    env.OPENTIARA_AUDIT_ANCHOR_MODE || anchorPolicy.mode || "off";
  const auditAnchorManager = new AuditAnchorManager({
    mode: auditAnchorMode,
    intervalSec: Number(env.OPENTIARA_AUDIT_ANCHOR_INTERVAL_SEC || anchorPolicy.interval_sec || 300),
    filePath: env.OPENTIARA_AUDIT_ANCHOR_FILE || anchorPolicy.file_path || null,
    webhookUrl: env.OPENTIARA_AUDIT_ANCHOR_WEBHOOK || anchorPolicy.webhook_url || null,
    webhookSecret: env.OPENTIARA_AUDIT_ANCHOR_SECRET || null,
    logger: (msg) => console.error(msg),
  });
  auditAnchorManager.start(() => auditLog.getHead());

  const tiaraServer = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    extensionBridge,
    host,
    port,
    token: resolvedToken,
    requireE2e: resolvedRequireE2e,
    requireDeviceSignature,
    enforceSignedCritical,
    trustProxyHeaders:
      tunnel === "cloudflare" || tunnel === "cloudflare-named"
        ? "cloudflare"
        : tunnel === "tailscale"
        ? "tailscale"
        : false,
    sessionStorePath,
    deviceStorePath,
    auditAnchorManager,
  });

  const addr = await tiaraServer.start();
  let cdpProbe = await chromeCdpNode.probe();
  if (!cdpProbe.connected && launchChrome) {
    let targetPort = 9222;
    try {
      const parsedPort = Number(new URL(chromeCdpNode.cdpUrl).port);
      if (Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535) {
        targetPort = parsedPort;
      }
    } catch {
      // default 9222
    }
    try {
      log(`Launching isolated loopback Chrome profile (${chromeProfileDir}) on 127.0.0.1:${targetPort}...`);
      const launched = await launchIsolatedChrome({ port: targetPort, userDataDir: chromeProfileDir });
      if (launched?.cdpUrl) {
        chromeCdpNode.cdpUrl = launched.cdpUrl;
      }
      if (launched?.fallbackFromPort) {
        log(
          `Note: 127.0.0.1:${launched.fallbackFromPort} was occupied (e.g. main Chrome remote debugging); isolated Chrome bound to ${launched.cdpUrl}.`,
        );
      }
      cdpProbe = await chromeCdpNode.probe();
    } catch (err) {
      log(`Chrome auto-launch skipped: ${err.message}`);
    }
  }
  const displayHost = addr.host.includes(":") ? `[${addr.host}]` : addr.host;
  const localBaseUrl = `http://${displayHost}:${addr.port}`;
  let tunnelHandle = null;
  let publicUrl = explicitPublicUrl || env.OPENTIARA_PUBLIC_URL || null;

  if (tunnel === "tailscale") {
    log("Configuring permanent Tailscale Serve HTTPS forwarding...");
    tunnelHandle = startTailscaleServe({ port: addr.port });
    publicUrl = tunnelHandle.publicUrl;
  } else if (tunnel === "cloudflare-named") {
    log("Starting permanent Named Cloudflare Tunnel (cloudflared)...");
    tunnelHandle = await startNamedCloudflareTunnel({
      host: addr.host,
      port: addr.port,
      tunnelToken: tunnelToken || env.OPENTIARA_CLOUDFLARE_TUNNEL_TOKEN,
      publicUrl,
    });
    publicUrl = tunnelHandle.publicUrl;
  } else if (tunnel === "cloudflare") {
    log("Starting outbound Cloudflare Quick Tunnel (cloudflared)...");
    tunnelHandle = await startCloudflareTunnel({ host: addr.host, port: addr.port });
    publicUrl = tunnelHandle.publicUrl;
  }

  const vapidPath = persistRuntime ? path.join(path.dirname(runtimePath), "vapid.json") : null;
  const pushSubsPath = persistRuntime
    ? path.join(path.dirname(runtimePath), "push-subscriptions.json")
    : null;
  const vapidKeys = loadOrCreateVapidKeys({ filePath: vapidPath });
  const webPushChannel = createWebPushChannel({
    vapidKeys,
    subscriptionsPath: pushSubsPath,
    logger: (...msg) => console.error(...msg),
  });
  tiaraServer.setWebPushChannel(webPushChannel);

  const resolvedPolicyPath =
    policyPath || (persistRuntime ? path.join(stateDir, "policy.yaml") : DEFAULT_POLICY_PATH);
  const desktopHitlEnabled =
    (["darwin", "win32", "linux"].includes(process.platform) || env.OPENTIARA_DESKTOP_HITL === "1") &&
    persistRuntime !== false &&
    env.OPENTIARA_DESKTOP_HITL !== "0" &&
    env.OPENTIARA_NOTIFY_DESKTOP !== "0" &&
    env.CI !== "true" &&
    env.NODE_ENV !== "test";

  const desktopChannel = desktopHitlEnabled
    ? createDesktopChannel({
        handoffQueue,
        env,
        logger: (...msg) => console.error(...msg),
        openConsoleFn: ({ ticketId = null, view = null } = {}) => {
          const minted = tiaraServer.mintLocalBootstrapUrl({ ticketId, view });
          openInDefaultBrowser(minted.url);
        },
        allowFirewallFn: ({ kind, value }) => {
          const patch = { filePath: resolvedPolicyPath };
          if (kind === "path") patch.addPath = value;
          else if (kind === "domain") patch.addDomain = value;
          else patch.addTool = value;
          const updated = updatePolicyFirewall(patch);
          const refreshed = parsePolicyFile(resolvedPolicyPath);
          if (refreshed) handoffQueue.setPolicy(refreshed);
          return updated;
        },
      })
    : null;

  const channelManager = createChannelsFromEnv({
    handoffQueue,
    publicUrl,
    callbackSecret,
    webPushChannel,
    desktopChannel,
    env,
    logger: (...msg) => console.error(...msg),
  });
  const ntfyChannel = channelManager.getChannel("ntfy");
  if (ntfyChannel) {
    tiaraServer.setNtfyChannel(ntfyChannel);
  }
  const slackChannel = channelManager.getChannel("slack");
  if (slackChannel) {
    tiaraServer.setSlackChannel(slackChannel);
  }
  const discordChannel = channelManager.getChannel("discord");
  if (discordChannel) {
    tiaraServer.setDiscordChannel(discordChannel);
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

  let keepAwakeHandle = null;
  if (keepAwake) {
    keepAwakeHandle = startKeepAwake({ logger: (...msg) => console.error(...msg) });
  }

  const pairBase = publicUrl || localBaseUrl;
  const oneTimeCode = tiaraServer.mintOneTimePairingCode();
  const pairUrl = `${pairBase}/#pair=${oneTimeCode}`;

  if (persistRuntime) {
    writeRuntimeFile(runtimePath, {
      pid: process.pid,
      baseUrl: localBaseUrl,
      publicUrl,
      token: tiaraServer.token,
      startedAt: new Date().toISOString(),
    });
  }

  log("\nOpenTiara v0.7 Human Sidecar running (local-first, zero telemetry)\n");
  log(`  Pair Pocket Inbox : ${pairUrl}`);
  log(`  Local Control Hub : ${localBaseUrl}`);
  log(`  Mobile Onboarding : Tier 1 (Default) Phone Browser PWA — zero app install needed`);
  log(`                      Tier 2 (Optional) ntfy / Telegram push alerts | Tier 3 Android Companion APK`);
  if (publicUrl) {
    log(
      `  5G Tunnel Active  : ${publicUrl}${tunnelHandle?.permanent ? " (Permanent HTTPS — phone stays paired across restarts)" : ""}`,
    );
    if (tunnel === "cloudflare" || /trycloudflare\.com/i.test(publicUrl)) {
      log(
        `  Warning           : Ephemeral trycloudflare.com trial URL rotates on restart (breaks iOS Home Screen PWA Push). Use --tunnel tailscale or --tunnel cloudflare-named for permanent pairing.`,
      );
    }
  } else if (addr.host === "127.0.0.1" || addr.host === "localhost") {
    log(`  5G Phone Access   : npx -y opentiara start --tunnel tailscale (permanent) or --tunnel cloudflare`);
  }
  if (keepAwakeHandle) {
    log(
      `  Keep-Awake        : ${keepAwakeHandle.active ? `Active (macOS caffeinate -di -w ${keepAwakeHandle.pid})` : `Skipped (${keepAwakeHandle.reason})`}`,
    );
  }
  if (persistentPair) {
    log(`  Persistent Pair   : Enabled (${tiaraServer.sessionCount()} saved session(s), hashed-only on disk)`);
  }
  log(`  Blind OTP Webhook : POST ${pairBase}/api/otp/webhook`);
  log(
    `  Chrome CDP Node   : ${cdpProbe.connected ? `Connected (${cdpProbe.tabs.length} tab(s) @ ${cdpProbe.cdpUrl})` : `Not detected (${cdpUrl}) — Simulator ready (or re-run with --launch-chrome)`}`,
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
      log("\nScan with your iPhone or Android camera to open Pocket Inbox PWA (zero app install needed):\n");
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
    keepAwake: keepAwakeHandle,
    localBaseUrl,
    publicUrl,
    token: tiaraServer.token,
    async stop() {
      keepAwakeHandle?.stop();
      auditAnchorManager.stop();
      imessageProvider?.stop();
      await channelManager?.stop();
      await cdpProxy?.stop();
      tunnelHandle?.stop();
      chromeCdpNode?.close?.();
      extensionBridge?.close?.();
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
  try {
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
  } finally {
    cdp.close();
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
  const sandboxUrl = `http://127.0.0.1:${addr.port}`;
  console.log(`OpenTiara 2FA, Passkey/Turnstile & Takeover Sandbox running at ${sandboxUrl}`);

  if (opts["launch-chrome"]) {
    const cdpPort = Number(opts["cdp-port"] ?? 9222);
    const launched = await launchIsolatedChrome({ port: cdpPort, url: sandboxUrl });
    if (launched.fallbackFromPort) {
      console.log(
        `Note: 127.0.0.1:${launched.fallbackFromPort} was already occupied (e.g. main Chrome remote debugging); bound isolated Chrome to ${launched.cdpUrl} instead.`,
      );
      console.log(`Tip: Pass --cdp-url ${launched.cdpUrl} to \`opentiara start\`.`);
    }
    console.log(
      `Isolated loopback Chrome launched (${launched.cdpUrl}, ready=${launched.ready}, profile=${launched.userDataDir}).`,
    );
  } else {
    console.log("Tip: Re-run with --launch-chrome to open an isolated loopback Chrome automatically.");
  }

  const shutdown = () => {
    server.closeAllConnections?.();
    server.close(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

function hasCliBinary(binName) {
  try {
    const res = spawnSync(binName, ["--version"], { stdio: "ignore", timeout: 1500 });
    return res.status === 0;
  } catch {
    return false;
  }
}

function probeTailscaleStatus() {
  try {
    const dnsName = resolveTailscaleDnsName();
    return { connected: true, dnsName };
  } catch {
    return { connected: false, dnsName: null };
  }
}

async function cmdDoctor(opts) {
  const cdpUrl = String(opts["cdp-url"] || process.env.OPENTIARA_CDP_URL || "http://127.0.0.1:9222");
  const probeWs = Boolean(opts["probe-ws"]);
  const nodeMajor = Number(process.versions.node.split(".")[0]);
  const chromeBinary = findLocalChromeBinary();
  const activePort = discoverLocalChromeCdp();
  // Passive by default: never open a browser WebSocket to Chrome's DevToolsActivePort
  // during `doctor`, which would trigger Chrome 136+'s interactive "Allow remote debugging?" dialog.
  const cdp = new ChromeCdpNode({ cdpUrl, autoConnect: probeWs });
  let cdpProbe;
  try {
    cdpProbe = await cdp.probe();
  } finally {
    cdp.close();
  }
  const runningHub = await probeRunningHub(DEFAULT_RUNTIME_PATH);
  let hubExtensionBridge = { connected: false, extensionId: null };
  if (runningHub?.baseUrl && runningHub?.token) {
    try {
      const stRes = await fetch(`${runningHub.baseUrl}/api/status?light=1`, {
        headers: { Authorization: `Bearer ${runningHub.token}` },
        signal: AbortSignal.timeout(1000),
      });
      if (stRes.ok) {
        const stJson = await stRes.json();
        hubExtensionBridge = {
          connected: Boolean(stJson?.extensionBridge?.connected),
          extensionId: stJson?.extensionBridge?.extensionId || null,
        };
      }
    } catch {
      // Ignore transient status fetch error
    }
  }
  let manifestPath = null;
  let manifestInstalled = false;
  try {
    const generated = generateNativeMessagingManifest({
      hostPath: fileURLToPath(import.meta.url),
      extensionId: "a".repeat(32),
    });
    manifestPath = generated.manifestPath;
    manifestInstalled = Boolean(manifestPath && fs.existsSync(manifestPath));
  } catch {
    manifestInstalled = false;
  }

  const hasCloudflared = hasCliBinary("cloudflared");
  const hasTailscale = hasCliBinary("tailscale");
  const tsStatus = hasTailscale ? probeTailscaleStatus() : { connected: false, dnsName: null };
  const hasNamedCloudflareEnv = Boolean(
    process.env.OPENTIARA_CLOUDFLARE_TUNNEL_TOKEN && process.env.OPENTIARA_PUBLIC_URL,
  );
  const activePublicUrl = runningHub?.publicUrl || null;
  const activePermanent = activePublicUrl
    ? !/trycloudflare\.com/i.test(activePublicUrl)
    : false;
  const vaults = {
    osKeychain: process.platform === "darwin" ? fs.existsSync("/usr/bin/security") : false,
    bitwardenCli: hasCliBinary("bw"),
    bitwardenUnlocked: Boolean(process.env.BW_SESSION),
    onePasswordCli: hasCliBinary("op"),
    onePasswordServiceToken: Boolean(process.env.OP_SERVICE_ACCOUNT_TOKEN),
    keepassxcCli: hasCliBinary("keepassxc-cli"),
    passCli: hasCliBinary("pass"),
  };
  const keepAwakeSupport = isKeepAwakeSupported();
  const detectedAgents = detectInstalledAgents().map((a) => ({
    id: a.id,
    name: a.name,
    detected: a.detected,
  }));
  const serviceStatus = getServiceStatus({ cliPath: fileURLToPath(import.meta.url) });
  const persistence = {
    configExists: fs.existsSync(DEFAULT_CONFIG_PATH),
    persistentTokenExists: fs.existsSync(DEFAULT_HUB_TOKEN_PATH),
    sessionStoreExists: fs.existsSync(DEFAULT_SESSION_STORE_PATH),
    deviceStoreExists: fs.existsSync(DEFAULT_DEVICE_STORE_PATH),
  };

  const recommendations = [];
  if (!cdpProbe.connected) {
    if (activePort && !probeWs) {
      recommendations.push(
        `Chrome native remote debugging occupies 127.0.0.1:${activePort.port} — \`--launch-chrome\` will automatically pick an open loopback port (e.g. 9333) to avoid conflicts and repeated Allow popups.`,
      );
    } else {
      recommendations.push(
        "Chrome CDP not detected — run `npx -y opentiara harness --launch-chrome` or `npx -y opentiara start --launch-chrome` (no need to restart your main Chrome).",
      );
    }
  }
  if (!hasCloudflared && !hasTailscale) {
    recommendations.push(
      "Install `tailscale` (permanent HTTPS) or `cloudflared` to pair your phone browser PWA over 5G with zero open ports.",
    );
  }
  if (activePublicUrl && /trycloudflare\.com/i.test(activePublicUrl)) {
    recommendations.push(
      "Running Hub uses an ephemeral trycloudflare.com trial URL (rotates on restart, breaking iOS PWA Push). Switch to `--tunnel tailscale` or `--tunnel cloudflare-named` for permanent pairing.",
    );
  }
  if (!serviceStatus.installed && serviceStatus.supported) {
    recommendations.push(
      "Run `npx -y opentiara service install` to keep your paired Pocket Inbox Hub running in the background across restarts.",
    );
  }

  const pkgVersion = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"),
  ).version;
  const leakCheck = opts["leak-check"] ? await runLeakSelfCheck() : null;

  const report = {
    ok: nodeMajor >= 22 && (!leakCheck || leakCheck.passed),
    openTiaraVersion: pkgVersion,
    nodeVersion: process.version,
    nodeSupported: nodeMajor >= 22,
    chromeBinary,
    cdp: {
      connected: cdpProbe.connected,
      cdpUrl: cdpProbe.cdpUrl,
      discoveryMode: cdpProbe.discoveryMode || null,
      tabCount: cdpProbe.tabs.length,
    },
    devToolsActivePort: activePort
      ? {
          found: true,
          port: activePort.port,
          sourcePath: activePort.sourcePath,
          passiveOnly: !probeWs,
        }
      : { found: false, port: null, sourcePath: null, passiveOnly: !probeWs },
    runningHub: {
      running: Boolean(runningHub),
      baseUrl: runningHub?.baseUrl || null,
      publicUrl: activePublicUrl,
    },
    tunnels: {
      cloudflared: hasCloudflared,
      tailscale: hasTailscale,
      tailscaleDnsName: tsStatus.dnsName,
      activePublicUrl,
      activePermanent,
      hasNamedCloudflareEnv,
    },
    vaults,
    extensionBridge: {
      manifestInstalled,
      manifestPath,
      hubBridgeConnected: hubExtensionBridge.connected,
      extensionId: hubExtensionBridge.extensionId,
    },
    keepAwake: keepAwakeSupport,
    persistence,
    service: serviceStatus,
    detectedAgents,
    ...(leakCheck ? { leakCheck } : {}),
    recommendations,
  };

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
    if (leakCheck && !leakCheck.passed) {
      process.exit(1);
    }
    return;
  }

  const foundAgentNames = detectedAgents.filter((a) => a.detected).map((a) => a.name);
  console.log(`OpenTiara v${report.openTiaraVersion} Doctor\n`);
  console.log(`  Node.js            : ${report.nodeVersion} (${report.nodeSupported ? "OK" : "Requires >= 22"})`);
  console.log(`  Chrome Binary      : ${report.chromeBinary || "Not found (set OPENTIARA_CHROME_BIN)"}`);
  console.log(
    `  Chrome CDP         : ${report.cdp.connected ? `Connected (${report.cdp.tabCount} tab(s) @ ${report.cdp.cdpUrl}, mode=${report.cdp.discoveryMode || "http"})` : `Not connected (${cdpUrl})`}`,
  );
  console.log(
    `  DevToolsActivePort : ${report.devToolsActivePort.found ? `Found (port ${report.devToolsActivePort.port}${report.devToolsActivePort.passiveOnly ? ", passive check — pass --probe-ws to probe live WS" : ""})` : "Not found"}`,
  );
  console.log(
    `  Running Hub        : ${report.runningHub.running ? `Active (${report.runningHub.baseUrl})` : "Stopped"}`,
  );
  console.log(
    `  5G Tunnels         : tailscale=${report.tunnels.tailscale ? (report.tunnels.tailscaleDnsName || "yes") : "no"}, cloudflared=${report.tunnels.cloudflared ? "yes" : "no"}, namedCf=${report.tunnels.hasNamedCloudflareEnv ? "yes" : "no"}`,
  );
  console.log(
    `  Vaults             : keychain=${vaults.osKeychain ? "yes" : "no"}, bw=${vaults.bitwardenCli ? (vaults.bitwardenUnlocked ? "unlocked" : "locked") : "no"}, op=${vaults.onePasswordCli ? (vaults.onePasswordServiceToken ? "token-set" : "cli") : "no"}, keepassxc=${vaults.keepassxcCli ? "yes" : "no"}, pass=${vaults.passCli ? "yes" : "no"}`,
  );
  console.log(
    `  Extension Bridge   : manifest=${manifestInstalled ? "yes" : "no"}, connected=${hubExtensionBridge.connected ? "yes" : "no"}`,
  );
  console.log(
    `  Keep-Awake         : ${keepAwakeSupport.supported ? `Supported (${keepAwakeSupport.binary})` : "Unsupported on this OS"}`,
  );
  console.log(
    `  Persistent Pair    : config=${persistence.configExists ? "yes" : "no"}, sessions=${persistence.sessionStoreExists ? "yes" : "no"}, devices=${persistence.deviceStoreExists ? "yes" : "no"}`,
  );
  console.log(
    `  Background Service : ${serviceStatus.installed ? `Installed (${serviceStatus.servicePath})` : "Not installed"}`,
  );
  console.log(
    `  Detected AI Agents : ${foundAgentNames.length > 0 ? foundAgentNames.join(", ") : "None yet (run `opentiara connect --list`)"}`,
  );
  if (leakCheck) {
    console.log(
      `  Zero-Leak Canary   : ${leakCheck.passed ? "PASS (0 bytes leaked across MCP, HTTP, SSE & audit log)" : `FAIL (${leakCheck.leakedBytes} leaked byte(s))`}`,
    );
  }
  if (report.recommendations.length > 0) {
    console.log("\nRecommended next steps:");
    for (const rec of report.recommendations) {
      console.log(`  • ${rec}`);
    }
  } else {
    console.log("\nAll checks look good — ready for zero-install Phone PWA pairing.");
  }
  if (leakCheck && !leakCheck.passed) {
    process.exit(1);
  }
}

async function runLeakSelfCheck() {
  const canaryPassword = `TIARA-CANARY-PW-${crypto.randomBytes(8).toString("hex")}`;
  const canaryOtp = String(crypto.randomInt(100000, 999999));
  let passwordInjected = false;
  let otpInjected = false;

  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode({
    onBlindSecretForTest: ({ code }) => {
      if (code === canaryPassword) passwordInjected = true;
      if (code === canaryOtp) otpInjected = true;
    },
  });
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:1" });
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const orchestrator = new TiaraOrchestrator({
    workflows,
    vault,
    simulatorNode,
    chromeCdpNode,
  });
  const auditLog = new AuditLog({ filePath: null });
  const secretResolver = async ({ vaultRef }) => {
    if (vaultRef === "canary.example.com/password") {
      return { ok: true, secret: canaryPassword, provider: "doctor-canary" };
    }
    return { ok: false, secret: null, code: "KEYCHAIN_ITEM_NOT_FOUND" };
  };
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver,
    auditLog,
    frameIntervalMs: 0,
  });
  const leakToken = crypto.randomBytes(16).toString("hex");
  const tiaraServer = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    token: leakToken,
  });

  const addr = await tiaraServer.start();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const headers = {
    Authorization: `Bearer ${leakToken}`,
    "Content-Type": "application/json",
    "X-Tiara-Csrf": "1",
  };

  let observedTranscript = "";
  let sseTranscript = "";
  const sseAbort = new AbortController();
  const ssePromise = fetch(`${baseUrl}/api/events`, {
    headers: { Authorization: `Bearer ${leakToken}` },
    signal: sseAbort.signal,
  })
    .then(async (res) => {
      if (!res.body) return;
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        sseTranscript += decoder.decode(value, { stream: true });
      }
    })
    .catch(() => {
      // Expected on abort
    });

  const waitForTicketAndRun = async (predicate, action) => {
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const pending = handoffQueue.listTickets().find(predicate);
      if (pending) {
        await action(pending);
        return;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error("Timed out waiting for canary handoff ticket");
  };

  try {
    // 1. Canary Blind Fill via MCP JSON-RPC
    const fillPromise = fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "tiara_request_blind_fill",
          arguments: {
            agent: "doctor-leak-check",
            origin: "https://canary.example.com",
            vault_ref: "canary.example.com/password",
            selector: 'input[type="password"]',
          },
        },
      }),
    }).then((r) => r.text());

    await waitForTicketAndRun(
      (t) => t.kind === "blind_fill" && t.status === "PAUSED_FOR_HUMAN",
      async (t) => {
        const res = await fetch(`${baseUrl}/api/handoffs/${t.id}/approve`, {
          method: "POST",
          headers,
          body: JSON.stringify({ note: "Approved in doctor leak-check" }),
        });
        observedTranscript += await res.text();
      },
    );
    observedTranscript += await fillPromise;

    // 2. Canary Blind OTP via MCP JSON-RPC
    const otpPromise = fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "tiara_request_blind_otp",
          arguments: {
            agent: "doctor-leak-check",
            origin: "https://canary.example.com",
            selector: 'input[name="otp"]',
            service_hint: "Canary 2FA",
          },
        },
      }),
    }).then((r) => r.text());

    await waitForTicketAndRun(
      (t) => t.kind === "blind_otp" && t.status === "AWAITING_OTP",
      async (t) => {
        const res = await fetch(`${baseUrl}/api/otp/webhook`, {
          method: "POST",
          headers,
          body: JSON.stringify({
            runId: t.id,
            origin: "https://canary.example.com",
            message: `Canary verification code is ${canaryOtp}`,
            source: "doctor-canary",
          }),
        });
        observedTranscript += await res.text();
      },
    );
    observedTranscript += await otpPromise;

    // 3. Inspect HTTP status & audit endpoints
    const statusRes = await fetch(`${baseUrl}/api/status?light=1`, {
      headers: { Authorization: `Bearer ${leakToken}` },
    });
    observedTranscript += await statusRes.text();

    const auditRes = await fetch(`${baseUrl}/api/audit`, {
      headers: { Authorization: `Bearer ${leakToken}` },
    });
    observedTranscript += await auditRes.text();
  } finally {
    sseAbort.abort();
    await ssePromise;
    await tiaraServer.stop();
  }

  observedTranscript += sseTranscript;
  observedTranscript += JSON.stringify(auditLog.list());

  const passwordLeaked = observedTranscript.includes(canaryPassword);
  const otpLeaked = observedTranscript.includes(canaryOtp);
  const leakedBytes =
    (passwordLeaked ? Buffer.byteLength(canaryPassword) : 0) +
    (otpLeaked ? Buffer.byteLength(canaryOtp) : 0);

  return {
    passed: passwordInjected && otpInjected && !passwordLeaked && !otpLeaked && leakedBytes === 0,
    passwordInjected,
    otpInjected,
    passwordLeaked,
    otpLeaked,
    leakedBytes,
    checkedSurfaces: ["mcp-jsonrpc", "http-status", "sse-stream", "audit-log"],
  };
}

async function cmdStart(opts) {
  const saved = loadConfig();
  const host = String(opts.host || process.env.OPENTIARA_HOST || saved.host || "127.0.0.1");
  const port = Number(opts.port ?? process.env.OPENTIARA_PORT ?? saved.port ?? 7742);
  const cdpUrl = String(opts["cdp-url"] || process.env.OPENTIARA_CDP_URL || saved.cdpUrl || "http://127.0.0.1:9222");
  const persistRuntime = !opts["no-runtime-file"] && process.env.OPENTIARA_NO_RUNTIME_FILE !== "1";
  const tunnelVal =
    opts.tunnel === "none"
      ? null
      : typeof opts.tunnel === "string"
      ? opts.tunnel
      : saved.tunnel && saved.tunnel !== "none"
      ? saved.tunnel
      : null;

  const hub = await bootHub({
    host,
    port,
    cdpUrl,
    autoConnect: Boolean(opts["auto-connect"] || process.env.OPENTIARA_CHROME_AUTOCONNECT === "1" || saved.autoConnect),
    launchChrome: Boolean(opts["launch-chrome"] || saved.launchChrome),
    cdpProxyPort: opts["cdp-proxy-port"] !== undefined ? Number(opts["cdp-proxy-port"]) : null,
    token: typeof opts.token === "string" ? opts.token : undefined,
    persistentPair: Boolean(
      opts["persistent-pair"] || process.env.OPENTIARA_PERSISTENT_PAIR === "1" || saved.persistentPair,
    ),
    tunnel: tunnelVal,
    tunnelToken: typeof opts["tunnel-token"] === "string" ? opts["tunnel-token"] : undefined,
    publicUrl: typeof opts["public-url"] === "string" ? opts["public-url"] : saved.publicUrl || null,
    imessageOtp: Boolean(opts["imessage-otp"] || process.env.OPENTIARA_IMESSAGE_OTP === "1" || saved.imessageOtp),
    requireE2e:
      opts["no-require-e2e"]
        ? false
        : opts["require-e2e"] !== undefined
        ? Boolean(opts["require-e2e"])
        : process.env.OPENTIARA_REQUIRE_E2E === "1"
        ? true
        : undefined,
    requireDeviceSignature: Boolean(
      opts["require-device-signature"] ||
        process.env.OPENTIARA_REQUIRE_DEVICE_SIGNATURE === "1" ||
        saved.requireDeviceSignature,
    ),
    enforceSignedCritical:
      opts["no-enforce-signed-critical"]
        ? false
        : opts["enforce-signed-critical"] !== undefined
        ? Boolean(opts["enforce-signed-critical"])
        : saved.enforceSignedCritical !== undefined
        ? Boolean(saved.enforceSignedCritical)
        : process.env.OPENTIARA_ENFORCE_SIGNED_CRITICAL !== "0",
    persistRuntime,
    keepAwake: Boolean(opts["keep-awake"] || process.env.OPENTIARA_KEEP_AWAKE === "1" || saved.keepAwake),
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
    const saved = loadConfig();
    const ephemeral = Boolean(opts.ephemeral || process.env.OPENTIARA_NO_RUNTIME_FILE === "1");
    const requestedPort = Number(
      opts.port ?? process.env.OPENTIARA_PORT ?? (ephemeral ? 0 : saved.port ?? 7742),
    );
    const cdpUrl = String(opts["cdp-url"] || process.env.OPENTIARA_CDP_URL || saved.cdpUrl || "http://127.0.0.1:9222");
    const tunnelVal =
      opts.tunnel === "none"
        ? null
        : typeof opts.tunnel === "string"
        ? opts.tunnel
        : !ephemeral && saved.tunnel && saved.tunnel !== "none"
        ? saved.tunnel
        : null;
    const persistentPair = !ephemeral && Boolean(
      opts["persistent-pair"] || process.env.OPENTIARA_PERSISTENT_PAIR === "1" || saved.persistentPair,
    );
    const hasSavedPair =
      persistentPair &&
      (fs.existsSync(DEFAULT_SESSION_STORE_PATH) ||
        fs.existsSync(path.join(path.dirname(runtimePath), "push-subscriptions.json")));

    const commonOpts = {
      host: "127.0.0.1",
      cdpUrl,
      autoConnect: Boolean(opts["auto-connect"] || process.env.OPENTIARA_CHROME_AUTOCONNECT === "1" || saved.autoConnect),
      launchChrome: Boolean(opts["launch-chrome"]),
      cdpProxyPort: opts["cdp-proxy-port"] !== undefined ? Number(opts["cdp-proxy-port"]) : undefined,
      tunnel: tunnelVal,
      imessageOtp: Boolean(opts["imessage-otp"] || process.env.OPENTIARA_IMESSAGE_OTP === "1" || saved.imessageOtp),
      requireE2e:
        opts["no-require-e2e"]
          ? false
          : opts["require-e2e"] !== undefined
          ? Boolean(opts["require-e2e"])
          : undefined,
      persistentPair,
      persistRuntime: !ephemeral,
      runtimePath,
      showQr: !opts["no-qr"] && !hasSavedPair,
      log: (...msg) => console.error(...msg),
    };

    try {
      ownedHub = await bootHub({ ...commonOpts, port: requestedPort });
      baseUrl = ownedHub.localBaseUrl;
      token = ownedHub.token;
    } catch (err) {
      if (err?.code === "EADDRINUSE") {
        const raced = await probeRunningHub(runtimePath);
        if (raced) {
          baseUrl = raced.baseUrl;
          token = raced.token;
          console.error(`[opentiara-mcp] Attached to concurrently started Hub at ${baseUrl}`);
        } else {
          ownedHub = await bootHub({ ...commonOpts, port: 0, persistRuntime: false });
          baseUrl = ownedHub.localBaseUrl;
          token = ownedHub.token;
        }
      } else {
        throw err;
      }
    }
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

  const elicitationInterop = Boolean(
    opts["elicitation-interop"] || process.env.OPENTIARA_ELICITATION_INTEROP === "1",
  );

  const bridge = createMcpBridge({
    serverVersion: "0.9.0",
    executeTool: async (name, args, context) => {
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

      if (name === "tiara_verify_execution") {
        const tid = args.ticketId || args.ticket_id;
        return callHub("POST", `/api/handoffs/${encodeURIComponent(tid)}/verify-execution`, {
          action: args.action,
          origin: args.origin,
          params: args.params,
          idempotencyKey: args.idempotencyKey ?? args.idempotency_key ?? null,
          leaseSec: args.leaseSec ?? args.lease_sec,
          domTotalSelector: args.domTotalSelector ?? args.dom_total_selector ?? null,
          domTotalTolerance: args.domTotalTolerance ?? args.dom_total_tolerance ?? 0,
        });
      }

      if (name === "tiara_record_outcome") {
        const tid = args.ticketId || args.ticket_id;
        return callHub("POST", `/api/handoffs/${encodeURIComponent(tid)}/outcome`, {
          status: args.status,
          idempotencyKey: args.idempotencyKey ?? args.idempotency_key ?? null,
          externalRef: args.externalRef ?? args.external_ref ?? "",
          summary: args.summary || "",
        });
      }

      const kindMap = {
        tiara_request_blind_otp: "blind_otp",
        tiara_request_blind_fill: "blind_fill",
        tiara_request_blind_totp: "blind_totp",
        tiara_request_approval: "approval",
        tiara_request_takeover: "takeover",
      };
      const kind = kindMap[name];
      if (
        elicitationInterop &&
        context?.supportsUrlElicitation &&
        (kind === "approval" || kind === "takeover")
      ) {
        const created = await callHub("POST", "/api/handoffs", { kind, wait: false, ...args });
        const ticket = created.ticket;
        const terminalStatuses = new Set(["APPROVED", "REJECTED", "HANDED_BACK", "EXPIRED", "KILLED", "FAILED", "COMPLETED"]);
        return runWithClientUrlElicitation({
          ticket,
          publicUrl: baseUrl,
          requestUrlElicitation: context.requestUrlElicitation,
          sendElicitationComplete: context.sendElicitationComplete,
          onClientDeclineOrCancel: async (action) => {
            try {
              const endpoint =
                kind === "approval" && action === "decline"
                  ? `/api/handoffs/${encodeURIComponent(ticket.id)}/reject`
                  : `/api/handoffs/${encodeURIComponent(ticket.id)}/kill`;
              await callHub("POST", endpoint, { note: `Desktop MCP elicitation ${action}` });
            } catch {
              // Ignore if ticket already resolved on phone
            }
          },
          waitTicket: async () => {
            while (true) {
              const cur = await callHub("GET", `/api/handoffs/${encodeURIComponent(ticket.id)}`);
              const t = cur.ticket;
              if (t && terminalStatuses.has(t.status)) {
                if (kind === "approval") {
                  return {
                    decision: t.decision || t.status.toLowerCase(),
                    ticketId: t.id,
                    action: t.action,
                    approvalDigest: t.approvalDigest || null,
                    signedBy: t.signedBy || null,
                    note: t.note || "",
                  };
                }
                return {
                  status: t.status.toLowerCase(),
                  ticketId: t.id,
                  actionsPerformed: t.actionsPerformed || 0,
                  durationMs: t.durationMs || 0,
                  note: t.note || "",
                };
              }
              await new Promise((r) => setTimeout(r, 250));
            }
          },
        });
      }

      const payload = { kind, wait: true, ...args };
      const data = await callHub("POST", "/api/handoffs", payload);
      const res = data.result;
      if (kind === "approval" && res && typeof res === "object") {
        return {
          ...res,
          consoleUrl: baseUrl,
          openCommand: "npx -y opentiara open",
          desktopGuidance:
            "On macOS, approve or block directly in the OpenTiara desktop popup — or run `npx -y opentiara open` in Terminal to open the local Desktop Console already signed in (no mobile app required).",
        };
      }
      return res;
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

async function askYesNo(rl, promptText, defaultYes = true) {
  if (!rl) return defaultYes;
  const suffix = defaultYes ? " [Y/n] " : " [y/N] ";
  const answer = (await rl.question(`${promptText}${suffix}`)).trim().toLowerCase();
  if (!answer) return defaultYes;
  return answer === "y" || answer === "yes";
}

async function cmdConnect(opts) {
  if (opts["list-presets"]) {
    console.log("Available `opentiara proxy` hard-interception presets:\n");
    for (const p of Object.values(PROXY_PRESETS)) {
      console.log(`  • ${p.id.padEnd(16)} (${p.serverName}) — ${p.description}`);
    }
    console.log("\nExample: npx -y opentiara connect cursor --proxy playwright");
    console.log("         npx -y opentiara connect claude-code --proxy playwright --cdp-proxy-port 9223");
    return;
  }

  const agents = detectInstalledAgents();
  const target = opts._[1];
  const proxyPreset = opts.proxy ? String(opts.proxy).trim() : null;
  const cdpProxyPort = opts["cdp-proxy-port"] !== undefined ? Number(opts["cdp-proxy-port"]) : 9223;
  const bridgeElicitation = opts["bridge-elicitation"] ? String(opts["bridge-elicitation"]).trim() : null;

  if (opts.list || (!target && !opts.all)) {
    console.log(`Supported AI Agents (${agents.length}):\n`);
    for (const a of agents) {
      console.log(
        `  ${a.detected ? "✓" : "·"} ${a.id.padEnd(15)} ${a.name.padEnd(25)} (${a.detected ? "detected" : "not detected"})`,
      );
    }
    console.log("\nUsage: opentiara connect <agent-id> [--proxy playwright|chrome-devtools|playwright-raw]");
    console.log("       opentiara connect --all | opentiara connect --list-presets");
    return;
  }

  const targets = opts.all
    ? agents.filter((a) => a.detected)
    : agents.filter((a) => a.id === target);

  if (targets.length === 0) {
    if (opts.all) {
      console.log("No supported AI agents detected automatically. Run `opentiara connect --list` to configure one explicitly.");
      return;
    }
    throw new Error(`Unknown agent "${target}". Run "opentiara connect --list" to see supported IDs.`);
  }

  for (const agent of targets) {
    const res = configureAgentMcp(agent.id, {
      proxyPreset,
      cdpProxyPort,
      bridgeElicitation,
    });
    const presetTag = res.proxyPreset ? ` [preset=${res.proxyPreset}: ${(res.servers || []).join(" + ")}]` : "";
    console.log(
      `  ✓ ${agent.name}${presetTag}: ${res.alreadyConfigured ? "already configured" : `configured (${res.configPath})`}`,
    );
  }
}

async function cmdService(opts) {
  const action = opts._[1] || "status";
  const cliPath = fileURLToPath(import.meta.url);

  if (action === "status") {
    const status = getServiceStatus({ cliPath });
    if (opts.json) {
      console.log(JSON.stringify(status, null, 2));
      return;
    }
    console.log(
      `OpenTiara Background Service (${status.platform}): ${status.installed ? `Installed at ${status.servicePath}` : "Not installed"}`,
    );
    return;
  }

  if (action === "install") {
    const args = ["start", "--persistent-pair", "--auto-connect", "--no-qr"];
    if (opts.tunnel && opts.tunnel !== "none") {
      args.push("--tunnel", String(opts.tunnel));
    }
    if (opts["launch-chrome"]) args.push("--launch-chrome");
    if (opts["imessage-otp"]) args.push("--imessage-otp");
    if (opts["keep-awake"]) args.push("--keep-awake");

    const res = installService({
      cliPath,
      args,
      dryRun: Boolean(opts["dry-run"]),
    });
    if (res.dryRun) {
      console.log(`# Dry-run (${res.platform}) -> ${res.servicePath}\n${res.content}`);
      return;
    }
    console.log(`Installed OpenTiara background service: ${res.servicePath} (loaded=${res.loaded})`);
    if (res.loadError) console.log(`Note: ${res.loadError}`);
    return;
  }

  if (action === "uninstall") {
    const res = uninstallService({ cliPath });
    console.log(`Uninstalled OpenTiara background service (${res.servicePath}, removed=${res.removed}).`);
    return;
  }

  throw new Error(`Unknown service action "${action}". Use: install | status | uninstall`);
}

async function cmdAudit(opts) {
  const action = opts._[1] || "verify";
  const auditPath = String(opts.path || DEFAULT_AUDIT_LOG_PATH);

  if (action === "verify") {
    const anchorPath = opts.anchor ? String(opts.anchor) : null;
    const pubkey = opts.pubkey ? String(opts.pubkey) : null;
    const result = anchorPath
      ? verifyAuditAgainstAnchor(auditPath, anchorPath, { publicKeySpki: pubkey })
      : verifyAuditChain(auditPath);
    if (opts.json) {
      console.log(JSON.stringify({ path: auditPath, anchor: anchorPath, ...result }, null, 2));
    } else if (result.valid) {
      const suffix = anchorPath ? ` (anchored at seq ${result.anchoredSeq})` : "";
      console.log(`Audit chain VERIFIED (${result.count} entries)${suffix} — ${auditPath}`);
    } else {
      console.error(`Audit chain BROKEN at seq ${result.brokenAtSeq}: ${result.reason}`);
    }
    if (!result.valid) process.exit(1);
    return;
  }

  if (action === "anchor") {
    const verifyRes = verifyAuditChain(auditPath);
    if (!verifyRes.valid) {
      console.error(`Cannot anchor broken audit chain at seq ${verifyRes.brokenAtSeq}: ${verifyRes.reason}`);
      process.exit(1);
    }
    const anchor = {
      protocol: AUDIT_ANCHOR_PROTOCOL,
      seq: verifyRes.count,
      headHash: verifyRes.headHash,
      count: verifyRes.count,
      anchoredAt: new Date().toISOString(),
      reason: "cli",
      hubId: "",
      cosignature: null,
    };
    const outPath = opts.out ? String(opts.out) : null;
    if (outPath) {
      fs.mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
      fs.writeFileSync(outPath, `${JSON.stringify(anchor)}\n`, { mode: 0o600 });
      try {
        fs.chmodSync(outPath, 0o600);
      } catch {
        // Ignore chmod on Windows
      }
    }
    if (opts.json || !outPath) {
      console.log(JSON.stringify(anchor, null, 2));
    } else {
      console.log(`Wrote audit anchor (seq=${anchor.seq}, head=${anchor.headHash.slice(0, 16)}…) → ${outPath}`);
    }
    return;
  }

  if (action === "export") {
    const format = String(opts.format || "jsonl").toLowerCase();
    const raw = fs.existsSync(auditPath) ? fs.readFileSync(auditPath, "utf8") : "";
    if (format === "json") {
      const entries = raw
        .split(/\r?\n/)
        .filter((l) => l.trim().length > 0)
        .map((l) => JSON.parse(l));
      console.log(JSON.stringify(entries, null, 2));
    } else {
      process.stdout.write(raw);
    }
    return;
  }

  throw new Error(`Unknown audit action "${action}". Use: verify | anchor | export`);
}

function readAuditEntriesForReceipt(auditPath) {
  try {
    if (!auditPath || !fs.existsSync(auditPath)) return [];
    const raw = fs.readFileSync(auditPath, "utf8");
    const entries = [];
    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        entries.push(JSON.parse(line));
      } catch {
        // Skip malformed lines without failing the receipt
      }
    }
    return entries;
  } catch {
    return [];
  }
}

async function cmdReceipt(opts) {
  const privacyLogPath = String(opts.path || resolvePrivacyLogPath());
  const auditPath = String(opts.audit || DEFAULT_AUDIT_LOG_PATH);
  const sinceArg = opts.all ? "all" : String(opts.since || "24h");
  const window = parseSinceWindow(sinceArg);
  const limit = Math.min(10000, Math.max(1, Number(opts.limit) || 5000));
  const events = readPrivacyEvents({ logPath: privacyLogPath, since: window.since, limit });
  const auditEntries = readAuditEntriesForReceipt(auditPath);
  const receipt = buildPrivacyReceipt({
    events,
    auditEntries,
    since: window.since,
    sinceLabel: window.label,
    now: Date.now(),
  });
  if (opts.json) {
    console.log(JSON.stringify({ path: privacyLogPath, auditPath, ...receipt }, null, 2));
    return;
  }
  const color = !opts["no-color"] && Boolean(process.stdout.isTTY);
  console.log(formatPrivacyReceipt(receipt, { color }));
}

async function cmdSetup(opts) {
  const dryRun = Boolean(opts["dry-run"]);
  const jsonMode = Boolean(opts.json);
  const mobileMode = Boolean(opts.mobile || opts.foreground);
  const interactive = !opts.yes && !jsonMode && !dryRun && Boolean(process.stdin.isTTY && process.stdout.isTTY);
  const rl = interactive
    ? readline.createInterface({ input: process.stdin, output: process.stdout })
    : null;
  const log = (msg) => {
    if (!jsonMode) console.log(msg);
  };

  const cliPath = fileURLToPath(import.meta.url);
  const hookScriptPath = path.join(REPO_ROOT, "integrations", "claude-code", "pre-tool-use-hook.mjs");
  const postHookScriptPath = path.join(REPO_ROOT, "integrations", "claude-code", "post-tool-use-hook.mjs");
  const openclawPluginPath = path.join(REPO_ROOT, "integrations", "openclaw", "opentiara-firewall-plugin.mjs");
  const universalHookPath = path.join(REPO_ROOT, "integrations", "universal", "hook.mjs");
  const multiAgentIds = ["antigravity", "codex", "gemini-cli", "cursor", "windsurf", "vscode", "cline"];
  const mode = String(opts.mode || "smart").toLowerCase();
  const host = String(opts.host || process.env.OPENTIARA_HOST || "127.0.0.1");
  const port = Number(opts.port ?? process.env.OPENTIARA_PORT ?? 7742);
  const cdpUrl = String(opts["cdp-url"] || process.env.OPENTIARA_CDP_URL || "http://127.0.0.1:9222");
  const imessageOtp = Boolean(opts["imessage-otp"] || process.env.OPENTIARA_IMESSAGE_OTP === "1");
  const keepAwake = Boolean(opts["keep-awake"] || process.env.OPENTIARA_KEEP_AWAKE === "1");
  const launchChrome = Boolean(opts["launch-chrome"]);
  const ephemeralNpx = isEphemeralNpxPath(cliPath);

  const summary = {
    ok: true,
    dryRun,
    ephemeralNpx,
    scan: null,
    detectedAgents: [],
    shield: { claudeCode: null, openclaw: null, agents: {}, wrappedMcpCount: 0 },
    mcpConfigured: [],
    policy: null,
    service: null,
    hub: { running: false, baseUrl: `http://${host}:${port}` },
    menubar: null,
    consoleOpened: false,
    demo: null,
  };

  log(`\n🛡  OpenTiara — Zero-Touch Desktop Setup${dryRun ? " (dry-run)" : ""}`);
  log("   Little Snitch for AI Agents · <0.1ms Firewall · Native Desktop Approvals · 1-Click Console\n");

  let selectedTunnel = opts.tunnel ? String(opts.tunnel) : null;
  let runDemo = Boolean(opts.demo);

  try {
    // Step 1/5: Pre-Flight Risk Audit (read-only)
    log("Step 1/5 · Pre-Flight Risk Audit (`opentiara scan`)");
    const scanReport = scanSkillsAndMcp({ includeDefaults: true });
    summary.scan = {
      filesScanned: scanReport.summary.filesScanned,
      critical: scanReport.summary.critical,
      high: scanReport.summary.high,
      medium: scanReport.summary.medium,
      totalFindings: scanReport.summary.totalFindings,
    };
    log(
      `  ✓ Scanned ${scanReport.summary.filesScanned} file(s): ${scanReport.summary.critical} critical, ${scanReport.summary.high} high, ${scanReport.summary.medium} medium risk finding(s).`,
    );

    // Step 2/5: Universal Firewall Shield + MCP Registration across all detected AI agents
    log("\nStep 2/5 · Universal Firewall Shield & MCP Registration");
    const agents = detectInstalledAgents();
    const detected = agents.filter((a) => a.detected);
    const detectedMap = new Map(agents.map((a) => [a.id, a.detected]));
    summary.detectedAgents = detected.map((a) => a.id);

    const shouldArmClaude = detectedMap.get("claude-code") || fs.existsSync(path.join(os.homedir(), ".claude"));
    if (shouldArmClaude) {
      summary.shield.claudeCode = installClaudeCodeShield({
        hookScriptPath,
        postHookScriptPath,
        dryRun,
      });
      log(
        `  ✓ Claude Code Pre+Post Shield: ${dryRun ? "would configure" : summary.shield.claudeCode.alreadyConfigured ? "already active" : "installed"} (${summary.shield.claudeCode.settingsPath})`,
      );
    }

    if (detectedMap.get("openclaw") || fs.existsSync(path.join(os.homedir(), ".openclaw"))) {
      summary.shield.openclaw = installOpenClawShield({ pluginPath: openclawPluginPath, dryRun });
      log(`  ✓ OpenClaw Firewall Plugin: ${dryRun ? "would configure" : "active"}`);
    }

    for (const id of multiAgentIds) {
      if (detectedMap.get(id)) {
        const res = installAgentShield(id, { universalHookPath, dryRun });
        summary.shield.agents[id] = res;
        log(`  ✓ ${id} Firewall Hook: ${dryRun ? "would configure" : res.alreadyConfigured ? "already active" : "installed"} (${res.configPath})`);
      }
    }

    const wrapRes = wrapAgentMcpConfigs({ dryRun });
    summary.shield.wrappedMcpCount = wrapRes.wrapped.length;
    if (wrapRes.wrapped.length > 0) {
      log(`  ✓ Wrapped ${wrapRes.wrapped.length} third-party MCP server(s) with opentiara proxy${dryRun ? " (dry-run)" : ""}.`);
    }

    for (const agent of detected) {
      if (dryRun) {
        summary.mcpConfigured.push({ id: agent.id, name: agent.name, dryRun: true });
        log(`  • Would register OpenTiara MCP in ${agent.name}`);
      } else {
        try {
          const res = configureAgentMcp(agent.id);
          summary.mcpConfigured.push({
            id: agent.id,
            name: agent.name,
            alreadyConfigured: Boolean(res.alreadyConfigured),
            configPath: res.configPath,
          });
          log(
            `  ✓ ${agent.name} MCP: ${res.alreadyConfigured ? "already configured" : `configured (${res.configPath})`}`,
          );
        } catch (err) {
          summary.mcpConfigured.push({ id: agent.id, name: agent.name, error: err.message });
          log(`  ! ${agent.name} MCP skipped: ${err.message}`);
        }
      }
    }
    if (detected.length === 0) {
      log("  • No AI agent config directories detected yet. Run `npx -y opentiara shield --all` after installing an agent.");
    }

    if (!dryRun) {
      summary.policy = updatePolicyFirewall({
        filePath: opts.policy ? String(opts.policy) : DEFAULT_POLICY_PATH,
        mode,
        enabled: true,
      });
      log(`  ✓ Firewall Policy: mode=${summary.policy.firewall.mode}, enabled=true (${summary.policy.filePath})`);
    } else {
      summary.policy = { dryRun: true, mode, filePath: opts.policy ? String(opts.policy) : DEFAULT_POLICY_PATH };
      log(`  • Would ensure policy.yaml (mode=${mode}, enabled=true)`);
    }

    // Step 3/5: Local Background Hub Daemon
    log("\nStep 3/5 · Local Background Hub Daemon");
    if (!dryRun) {
      saveConfig({
        host,
        port,
        cdpUrl,
        autoConnect: true,
        launchChrome,
        tunnel: selectedTunnel || "none",
        imessageOtp,
        keepAwake,
        persistentPair: true,
      });
    }

    if (opts["no-service"]) {
      summary.service = { skipped: true };
      log("  • Skipped background Hub service (--no-service).");
    } else if (dryRun) {
      summary.service = installService({ cliPath, dryRun: true });
      log(`  • Would install background service: ${summary.service.servicePath}`);
    } else if (!mobileMode) {
      try {
        summary.service = installService({ cliPath, dryRun: false });
        log(
          `  ✓ Background Hub service installed (${summary.service.servicePath})${summary.service.loaded ? " & loaded" : ""}.`,
        );
      } catch (err) {
        summary.service = { installed: false, error: err.message };
        log(`  ! Background service registration skipped: ${err.message}`);
      }

      // Ensure Hub is actually reachable right now
      let liveRuntime = await probeRunningHub(DEFAULT_RUNTIME_PATH);
      if (!liveRuntime) {
        for (let i = 0; i < 6; i += 1) {
          await new Promise((r) => setTimeout(r, 250));
          liveRuntime = await probeRunningHub(DEFAULT_RUNTIME_PATH);
          if (liveRuntime) break;
        }
      }
      if (!liveRuntime) {
        try {
          const child = spawn(
            process.execPath,
            [cliPath, "start", "--persistent-pair", "--no-qr", "--host", host, "--port", String(port)],
            { detached: true, stdio: "ignore", shell: false },
          );
          child.unref?.();
          for (let i = 0; i < 10; i += 1) {
            await new Promise((r) => setTimeout(r, 250));
            liveRuntime = await probeRunningHub(DEFAULT_RUNTIME_PATH);
            if (liveRuntime) break;
          }
        } catch {
          // best effort
        }
      }
      if (liveRuntime) {
        summary.hub = { running: true, baseUrl: liveRuntime.baseUrl, pid: liveRuntime.pid ?? null };
        log(`  ✓ Local Hub LIVE at ${liveRuntime.baseUrl} (0 public ports).`);
      } else {
        log(`  • Local Hub will start automatically on next MCP call or via \`opentiara start\`.`);
      }
    }

    // Step 4/5: Native macOS Menu Bar + 1-Click Desktop Console
    log("\nStep 4/5 · Native Desktop Menu Bar & 1-Click Console");
    if (process.platform === "darwin" && !opts["no-menubar"]) {
      if (dryRun) {
        const b = buildMacOsMenuBarApp({ dryRun: true });
        const li = installMacOsMenuBarLoginItem({ cliPath, dryRun: true });
        summary.menubar = { dryRun: true, appPath: b.appPath, launchAgentPath: li.launchAgentPath };
        log(`  • Would build & launch macOS Menu Bar app (${b.appPath}) + Login Item.`);
      } else {
        try {
          const li = installMacOsMenuBarLoginItem({ cliPath });
          const started = startMacOsMenuBar({ cliPath });
          summary.menubar = {
            installed: li.installed,
            loaded: li.loaded,
            started: started.started,
            alreadyRunning: started.alreadyRunning,
            pid: started.pid,
            appPath: started.appPath,
          };
          log(
            `  ✓ macOS Menu Bar Shield ${started.alreadyRunning ? "already running" : "LAUNCHED"} in top-right status bar${started.pid ? ` (pid ${started.pid})` : ""} + Login Item installed.`,
          );
        } catch (err) {
          summary.menubar = { installed: false, error: err.message };
          log(`  ! macOS Menu Bar skipped: ${err.message}`);
        }
      }
    } else if (opts["no-menubar"]) {
      summary.menubar = { skipped: true };
      log("  • Skipped macOS Menu Bar (--no-menubar).");
    } else {
      summary.menubar = { supported: false, platform: process.platform };
      log(`  • Native macOS Menu Bar skipped on ${process.platform} (use \`opentiara open\` for 1-click Desktop Console).`);
    }

    if (!opts["no-open"] && !dryRun && !jsonMode && process.env.CI !== "true" && summary.hub.running) {
      try {
        const rt = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
        const res = await fetch(`${rt.baseUrl}/api/auth/local-link`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${rt.token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ view: "live" }),
          signal: AbortSignal.timeout(2500),
        });
        if (res.ok) {
          const data = await res.json();
          openInDefaultBrowser(data.url);
          summary.consoleOpened = true;
          log("  ✓ Opened 1-click Desktop Console in your browser (auto-signed-in, zero token paste).");
        }
      } catch {
        // non-fatal
      }
    }

    // Step 5/5: Interactive Guided Safe Onboarding Demo (#162)
    log("\nStep 5/5 · Safe Onboarding Demo (0 Real Secrets)");
    if (dryRun) {
      log("  • Would offer 15-second Safe Onboarding Demo (`opentiara demo onboarding`).");
    } else if (opts["skip-demo"]) {
      log("  • Skipped safe demo (--skip-demo). Run anytime: `npx -y opentiara demo onboarding`");
    } else {
      if (interactive && !runDemo) {
        runDemo = await askYesNo(
          rl,
          "  Run the 15-second Safe Demo (1 synthetic firewall block + 1 dummy approval popup, 0 real secrets)?",
          true,
        );
      }
      if (runDemo) {
        let rt = null;
        try {
          if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
            rt = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
          }
        } catch {
          rt = null;
        }
        summary.demo = await runSafeOnboardingDemo({
          fast: !interactive || Boolean(opts.yes || opts.fast),
          json: false,
          interactive,
          color: !opts["no-color"] && Boolean(process.stdout.isTTY),
          hubUrl: summary.hub.running ? rt?.baseUrl || "" : "",
          token: summary.hub.running ? rt?.token || "" : "",
          stdout: jsonMode ? { write: () => {} } : process.stdout,
        });
      } else {
        log("  • Run anytime to test a safe synthetic block & dummy approval: `npx -y opentiara demo onboarding`");
      }
    }
  } finally {
    rl?.close();
  }

  if (mobileMode && !dryRun) {
    // Opt-in legacy foreground Hub + QR/tunnel flow
    log("\nLaunching foreground Hub for Mobile Pairing (`--mobile`)...");
    const hub = await bootHub({
      host,
      port,
      cdpUrl,
      autoConnect: true,
      launchChrome,
      tunnel: selectedTunnel,
      imessageOtp,
      keepAwake,
      persistentPair: true,
      persistRuntime: true,
      showQr: !opts["no-qr"],
      log: console.log,
    });
    const shutdown = async () => {
      await hub.stop();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  if (jsonMode) {
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  if (ephemeralNpx) {
    log("\nTip: Installed via ephemeral `npx` cache — hooks & daemon use resilient `opentiara` commands.");
    log("     For instant zero-cache startup, install globally: `npm i -g opentiara` or `brew install openkeep/tap/opentiara`");
  }
  log("\n✅ OpenTiara Desktop Shield is ready!");
  log("   • Open Console anytime : `npx -y opentiara open`");
  log("   • Check diagnostics    : `npx -y opentiara doctor`");
  log("   • macOS Menu Bar       : `npx -y opentiara menubar status`\n");
}

function cmdPolicy(opts) {
  const sub = String(opts._[1] || "check").toLowerCase();
  if (sub !== "check") {
    throw new Error(`Unknown policy subcommand "${sub}". Use: opentiara policy check`);
  }
  const policyFile = String(opts.path || DEFAULT_POLICY_PATH);
  const loadedPolicy = opts.preset
    ? parsePolicyObject({ preset: String(opts.preset) })
    : parsePolicyFile(policyFile);
  const action = String(opts.action || "submit_payment");
  const origin = String(opts.origin || "https://example.com");
  const riskLevel = String(opts.risk || "medium");
  const boundParams = opts.amount !== undefined ? { amount: opts.amount } : null;

  let result;
  let exitCode = 0;
  try {
    result = evaluateApprovalPolicy(loadedPolicy, {
      action,
      origin,
      riskLevel,
      boundParams,
    });
  } catch (err) {
    exitCode = 1;
    result = {
      allowed: false,
      code: err?.code || "POLICY_DENIED",
      error: err?.message || "Denied by policy",
      action,
      origin,
    };
  }

  const output = {
    policyPath: policyFile,
    policyLoaded: Boolean(loadedPolicy),
    ...result,
  };

  if (opts.json) {
    console.log(JSON.stringify(output, null, 2));
  } else {
    console.log(`Policy file : ${policyFile} (${loadedPolicy ? "loaded" : "not found — default allow"})`);
    if (result.allowed) {
      console.log(`Decision    : ALLOWED (effectiveRiskLevel=${result.effectiveRiskLevel})`);
      if (result.matchedRules?.length) {
        console.log(`Rules       : ${result.matchedRules.join(", ")}`);
      }
      if (result.escalateAfterSec) {
        console.log(`Escalation  : after ${result.escalateAfterSec}s → ${result.escalationChannels.join(", ")}`);
      }
    } else {
      console.log(`Decision    : DENIED (${result.code}) — ${result.error}`);
    }
  }
  if (exitCode !== 0) process.exit(exitCode);
}

async function cmdExtension(opts) {
  const sub = String(opts._[1] || "install").toLowerCase();
  const cliPath = fileURLToPath(import.meta.url);

  if (sub === "path") {
    const extensionDir = resolveBundledExtensionDir();
    const ready =
      fs.existsSync(path.join(extensionDir, "manifest.json")) &&
      fs.existsSync(path.join(extensionDir, "background.js"));
    if (opts.json) {
      console.log(JSON.stringify({ extensionDir, ready }, null, 2));
    } else {
      console.log(extensionDir);
    }
    return;
  }

  if (sub === "status") {
    const status = getExtensionInstallStatus();
    let hubConnected = false;
    try {
      const running = await probeRunningHub(DEFAULT_RUNTIME_PATH);
      if (running) {
        const res = await fetch(`${running.baseUrl}/api/status`, {
          headers: { Authorization: `Bearer ${running.token}` },
          signal: AbortSignal.timeout(1500),
        });
        if (res.ok) {
          const data = await res.json();
          hubConnected = Boolean(data?.extensionBridge?.connected);
        }
      }
    } catch {
      hubConnected = false;
    }
    const out = { ...status, hubConnected };
    if (opts.json) {
      console.log(JSON.stringify(out, null, 2));
      return;
    }
    console.log("OpenTiara Zero-CDP Chrome MV3 Extension Status\n");
    console.log(`  Bundled Extension : ${out.bundledDir} (${out.bundledReady ? "ready" : "missing"})`);
    console.log(`  Native Host Bin   : ${out.wrapperPath} (${out.wrapperInstalled ? "installed" : "not installed"})`);
    console.log(
      `  Browser Manifests : ${
        out.installedManifests.length > 0
          ? out.installedManifests.map((m) => `${m.browser} (${m.manifestPath})`).join(", ")
          : "none installed"
      }`,
    );
    console.log(`  Live Hub Bridge   : ${out.hubConnected ? "Connected" : "Not connected"}`);
    return;
  }

  if (sub === "install") {
    const extensionDir = resolveBundledExtensionDir();
    let extensionId = String(opts["extension-id"] || opts.id || "").trim();
    const browser = String(opts.browser || "chrome").trim();

    if (!extensionId && !opts.json && process.stdin.isTTY && process.stdout.isTTY) {
      console.log("\nOpenTiara Zero-CDP Chrome MV3 Extension — 1-Click Installer\n");
      console.log("  1. Open chrome://extensions -> enable Developer mode -> click Load unpacked");
      console.log(`  2. Select folder: ${extensionDir}`);
      console.log("  3. Copy the 32-character Extension ID shown on the OpenTiara Companion card.\n");
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      try {
        extensionId = (await rl.question("Paste 32-char Chrome Extension ID: ")).trim();
      } finally {
        rl.close();
      }
    }

    const installed = installNativeMessagingHost({
      extensionId,
      cliPath,
      browser,
      dryRun: Boolean(opts["dry-run"]),
    });

    if (opts.json) {
      console.log(JSON.stringify(installed, null, 2));
      return;
    }

    console.log(
      `${installed.dryRun ? "[dry-run] Would install" : "Installed"} OpenTiara Native Messaging host wrapper: ${installed.wrapperPath}`,
    );
    for (const m of installed.manifests) {
      console.log(`  ✓ ${m.label}: ${m.manifestPath}`);
    }
    if (installed.windowsRegistryHints.length > 0) {
      console.log("\nWindows Registry registration (run once in PowerShell/CMD):");
      for (const hint of installed.windowsRegistryHints) {
        console.log(`  ${hint}`);
      }
    }
    console.log("\nDone! Reload the extension in chrome://extensions while `opentiara start` is running.");
    return;
  }

  if (sub !== "manifest") {
    throw new Error(
      `Unknown extension subcommand "${sub}". Use: opentiara extension <install|manifest|path|status>`,
    );
  }
  const extensionId = String(opts["extension-id"] || opts.id || "").trim();
  const hostPath = String(opts["host-path"] || cliPath);
  const generated = generateNativeMessagingManifest({
    hostPath,
    extensionId,
  });

  if (!opts["dry-run"]) {
    fs.mkdirSync(path.dirname(generated.manifestPath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      generated.manifestPath,
      `${JSON.stringify(generated.manifest, null, 2)}\n`,
      { mode: 0o600 },
    );
  }

  if (opts.json) {
    console.log(JSON.stringify({ dryRun: Boolean(opts["dry-run"]), ...generated }, null, 2));
  } else {
    console.log(`${opts["dry-run"] ? "[dry-run] Would write" : "Wrote"} Native Messaging manifest: ${generated.manifestPath}`);
    console.log(JSON.stringify(generated.manifest, null, 2));
  }
}

async function cmdNativeHost(opts) {
  // CRITICAL: stdout is strictly reserved for 4-byte LE framed Chrome Native Messaging JSON.
  let runtime = null;
  try {
    if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
      runtime = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
    }
  } catch {
    runtime = null;
  }
  const hubUrl = String(
    opts["hub-url"] || process.env.OPENTIARA_HUB_URL || runtime?.baseUrl || "http://127.0.0.1:7742",
  );
  const token = String(
    opts.token || process.env.OPENTIARA_HUB_TOKEN || runtime?.token || "",
  );
  if (!token) {
    process.stderr.write(
      "[opentiara-native-host] Missing Hub Bearer token. Run `opentiara start` first or pass --token.\n",
    );
    process.exit(1);
  }
  const hostBridge = createNativeHostBridge({
    hubUrl,
    token,
  });
  hostBridge.start();

  const shutdown = () => {
    hostBridge.stop();
    process.exit(0);
  };
  process.stdin.on("end", shutdown);
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

function cmdCompletion(opts) {
  const shell = opts._[1] || detectDefaultShell();
  process.stdout.write(generateShellCompletion(shell));
}

async function cmdProxy(rawArgv) {
  // CRITICAL: In MCP action proxy stdio mode, stdout is strictly reserved for JSON-RPC 2.0.
  const dashDashIdx = rawArgv.indexOf("--");
  if (dashDashIdx === -1 || dashDashIdx >= rawArgv.length - 1) {
    process.stderr.write(
      "[opentiara-proxy] Missing upstream MCP command after \"--\".\n" +
        "Usage: opentiara proxy [--hub-url <url>] [--token <tok>] [--policy <file>] -- <cmd> [args...]\n",
    );
    process.exit(1);
  }
  const proxyOpts = parseArgs(rawArgv.slice(0, dashDashIdx));
  const upstreamCmd = rawArgv[dashDashIdx + 1];
  const upstreamArgs = rawArgv.slice(dashDashIdx + 2);

  let runtime = null;
  try {
    if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
      runtime = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
    }
  } catch {
    runtime = null;
  }

  const hubUrl = String(
    proxyOpts["hub-url"] || process.env.OPENTIARA_HUB_URL || runtime?.baseUrl || "http://127.0.0.1:7742",
  );
  const token = String(
    proxyOpts.token || process.env.OPENTIARA_HUB_TOKEN || runtime?.token || "",
  );
  const policyFilePath = proxyOpts.policy
    ? String(proxyOpts.policy)
    : DEFAULT_POLICY_PATH;
  let loadedPolicy = null;
  try {
    loadedPolicy = parsePolicyFile(policyFilePath);
  } catch (err) {
    process.stderr.write(`[opentiara-proxy] Policy load error (${policyFilePath}): ${err.message}\n`);
    process.exit(1);
  }

  const handle = spawnMcpActionProxy({
    command: upstreamCmd,
    args: upstreamArgs,
    hubUrl,
    token,
    policy: loadedPolicy,
    serverName: proxyOpts["server-name"] ? String(proxyOpts["server-name"]) : "",
    bridgeElicitation: String(proxyOpts["bridge-elicitation"] || "auto"),
    urlElicitationKind: proxyOpts["elicitation-takeover"] ? "takeover" : "approval",
  });

  handle.child.on("exit", (code, signal) => {
    handle.proxy.stop();
    if (signal) {
      process.kill(process.pid, signal);
    } else {
      process.exit(code ?? 0);
    }
  });
  handle.child.on("error", (err) => {
    process.stderr.write(`[opentiara-proxy] Failed to spawn upstream MCP server: ${err.message}\n`);
    handle.proxy.stop();
    process.exit(1);
  });

  const shutdown = () => {
    handle.stop();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

function cmdShield(opts) {
  const action = String(opts._[1] || "install").toLowerCase();
  const dryRun = Boolean(opts["dry-run"]);
  const allFlag = Boolean(opts.all);
  const workspaceDir = opts.workspace
    ? path.resolve(String(opts.workspace))
    : opts.project
      ? path.resolve(String(opts.project))
      : null;
  const agentIds = opts.agent
    ? String(opts.agent)
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
    : null;
  const hookScriptPath = path.join(REPO_ROOT, "integrations", "claude-code", "pre-tool-use-hook.mjs");
  const postHookScriptPath = path.join(REPO_ROOT, "integrations", "claude-code", "post-tool-use-hook.mjs");
  const openclawPluginPath = path.join(REPO_ROOT, "integrations", "openclaw", "opentiara-firewall-plugin.mjs");
  const universalHookPath = path.join(REPO_ROOT, "integrations", "universal", "hook.mjs");
  const multiAgentIds = ["antigravity", "codex", "gemini-cli", "cursor", "windsurf", "vscode", "cline"];

  if (action === "status") {
    const status = getShieldStatus({ workspaceDir });
    if (opts.json) {
      console.log(JSON.stringify({ ...status, openclawPluginPath, universalHookPath }, null, 2));
      return;
    }
    const cc = status.claudeCode;
    console.log(
      `Claude Code PreToolUse Shield:  ${cc.preToolUse ? `ACTIVE (${cc.matcher})` : "NOT INSTALLED"} — ${cc.settingsPath}`,
    );
    console.log(`Claude Code PostToolUse DLP:    ${cc.postToolUse ? "ACTIVE" : "NOT INSTALLED"}`);
    console.log(
      `Antigravity PreToolUse Hook:    ${status.antigravity?.installed ? (status.antigravity.enabled ? "ACTIVE" : "DISABLED") : "NOT INSTALLED"} — ${status.antigravity?.configPath}`,
    );
    console.log(`OpenAI Codex PreToolUse Hook:   ${status.codex?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.codex?.configPath}`);
    console.log(`Gemini CLI Before/After Hook:   ${status.geminiCli?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.geminiCli?.configPath}`);
    console.log(`Cursor Lifecycle Hooks:         ${status.cursor?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.cursor?.configPath}`);
    console.log(`Windsurf Cascade Hooks:         ${status.windsurf?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.windsurf?.configPath}`);
    console.log(`GitHub Copilot / VS Code Hooks: ${status.copilot?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.copilot?.configPath}`);
    console.log(`Cline PreToolUse Hook:          ${status.cline?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.cline?.configPath}`);
    console.log(`OpenClaw tool:pre/post Plugin:  ${status.openclaw?.installed ? "ACTIVE" : "NOT INSTALLED"} — ${status.openclaw?.pluginsPath}`);
    console.log(`Wrapped 3rd-party MCP Servers:  ${status.wrappedMcpCount}`);
    return;
  }

  if (action === "uninstall" || action === "remove") {
    if (agentIds && !allFlag) {
      const removedAgents = {};
      for (const id of agentIds) {
        removedAgents[id] = uninstallAgentShield(id, { workspaceDir, dryRun });
      }
      const unwrapRes = opts["unwrap-mcp"] ? unwrapAgentMcpConfigs({ agentIds, dryRun }) : null;
      if (opts.json) {
        console.log(JSON.stringify({ agents: removedAgents, ...(unwrapRes ? { unwrap: unwrapRes } : {}) }, null, 2));
        return;
      }
      for (const [id, r] of Object.entries(removedAgents)) {
        console.log(
          r.removed
            ? `Removed OpenTiara shield for ${id} (${r.configPath || r.settingsPath || r.pluginsPath})${dryRun ? " (dry-run)" : ""}.`
            : `No OpenTiara shield entry found for ${id}.`,
        );
      }
      return;
    }

    const res = uninstallClaudeCodeShield({ dryRun });
    const ocRes = uninstallOpenClawShield({ dryRun });
    const extraRemoved = {};
    for (const id of multiAgentIds) {
      extraRemoved[id] = uninstallAgentShield(id, { workspaceDir, dryRun });
    }
    const unwrapRes = opts["unwrap-mcp"] || allFlag ? unwrapAgentMcpConfigs({ agentIds, dryRun }) : null;
    if (opts.json) {
      console.log(
        JSON.stringify(
          { claudeCode: res, openclaw: ocRes, agents: extraRemoved, ...(unwrapRes ? { unwrap: unwrapRes } : {}) },
          null,
          2,
        ),
      );
      return;
    }
    console.log(
      res.removed
        ? `Removed OpenTiara firewall hooks from ${res.settingsPath}${dryRun ? " (dry-run)" : ""}.`
        : `No OpenTiara firewall shield entry found in ${res.settingsPath}.`,
    );
    if (ocRes.removed) {
      console.log(`Removed OpenClaw firewall plugin from ${ocRes.pluginsPath}${dryRun ? " (dry-run)" : ""}.`);
    }
    for (const [id, r] of Object.entries(extraRemoved)) {
      if (r.removed) {
        console.log(`Removed OpenTiara shield for ${id} (${r.configPath})${dryRun ? " (dry-run)" : ""}.`);
      }
    }
    if (unwrapRes) {
      console.log(`Unwrapped ${unwrapRes.unwrapped.length} MCP server(s) across ${unwrapRes.agentsUpdated} agent config(s).`);
    }
    return;
  }

  if (opts["unwrap-mcp"] && !opts["wrap-mcp"] && !opts.mode && !allFlag) {
    const unwrapRes = unwrapAgentMcpConfigs({ agentIds, dryRun });
    if (opts.json) {
      console.log(JSON.stringify(unwrapRes, null, 2));
      return;
    }
    console.log(
      `Unwrapped ${unwrapRes.unwrapped.length} MCP server(s) across ${unwrapRes.agentsUpdated} agent config(s)${dryRun ? " (dry-run)" : ""}.`,
    );
    return;
  }

  const modeRes =
    opts.mode && !dryRun
      ? updatePolicyFirewall({
          filePath: opts.policy ? String(opts.policy) : DEFAULT_POLICY_PATH,
          mode: String(opts.mode),
        })
      : null;

  // Targeted installation for specific --agent <id[,id2]>
  if (agentIds && !allFlag) {
    const installedAgents = {};
    for (const id of agentIds) {
      installedAgents[id] = installAgentShield(id, {
        workspaceDir,
        universalHookPath,
        claudePreHookPath: hookScriptPath,
        claudePostHookPath: postHookScriptPath,
        openclawPluginPath,
        dryRun,
      });
    }
    const wrapRes = opts["wrap-mcp"] ? wrapAgentMcpConfigs({ agentIds, dryRun }) : null;
    if (opts.json) {
      console.log(
        JSON.stringify(
          {
            agents: installedAgents,
            ...(wrapRes ? { wrapMcp: wrapRes } : {}),
            ...(modeRes ? { policy: modeRes } : {}),
          },
          null,
          2,
        ),
      );
      return;
    }
    console.log(`🛡  OpenTiara Firewall Shield ${dryRun ? "ready (dry-run)" : "INSTALLED"}!`);
    for (const [id, r] of Object.entries(installedAgents)) {
      console.log(`   ${id}: ${r.configPath || r.settingsPath || r.pluginsPath}`);
    }
    if (wrapRes) {
      console.log(`   Wrapped MCPs: ${wrapRes.wrapped.length} server(s)`);
    }
    if (modeRes) {
      console.log(`   Firewall mode: ${modeRes.firewall.mode} (${modeRes.filePath})`);
    }
    return;
  }

  // Default or --all: install Claude Code + OpenClaw + all detected multi-agents (+ wrap MCPs on --all/--wrap-mcp)
  const res = installClaudeCodeShield({ hookScriptPath, postHookScriptPath, dryRun });
  const ocRes =
    allFlag || fs.existsSync(path.join(os.homedir(), ".openclaw"))
      ? installOpenClawShield({ pluginPath: openclawPluginPath, dryRun })
      : null;

  const detectedMap = new Map(detectInstalledAgents().map((a) => [a.id, a.detected]));
  const extraAgents = {};
  if (allFlag) {
    for (const id of multiAgentIds) {
      if (detectedMap.get(id) || workspaceDir) {
        extraAgents[id] = installAgentShield(id, {
          workspaceDir,
          universalHookPath,
          dryRun,
        });
      }
    }
  }

  const wrapRes = opts["wrap-mcp"] || allFlag ? wrapAgentMcpConfigs({ agentIds, dryRun }) : null;

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          claudeCode: res,
          openclaw: ocRes,
          openclawPluginPath,
          ...(Object.keys(extraAgents).length > 0 ? { agents: extraAgents } : {}),
          ...(wrapRes ? { wrapMcp: wrapRes } : {}),
          ...(modeRes ? { policy: modeRes } : {}),
        },
        null,
        2,
      ),
    );
    return;
  }
  console.log(
    `🛡  OpenTiara Bidirectional Firewall Shield ${res.alreadyConfigured && !wrapRes?.wrapped?.length && Object.keys(extraAgents).length === 0 ? "already active" : dryRun ? "ready (dry-run)" : "INSTALLED"}!`,
  );
  console.log(`   Claude Code Pre+Post: ${res.settingsPath}`);
  console.log(`   Matcher:              ${res.matcher}`);
  if (ocRes) {
    console.log(`   OpenClaw plugin:      ACTIVE (${ocRes.pluginsPath})`);
  } else {
    console.log(`   OpenClaw plugin:      ${openclawPluginPath}`);
  }
  for (const [id, r] of Object.entries(extraAgents)) {
    console.log(`   ${id.padEnd(20)}  ACTIVE (${r.configPath})`);
  }
  if (wrapRes) {
    console.log(
      `   Wrapped MCPs:         ${wrapRes.wrapped.length} server(s) across ${wrapRes.agentsUpdated} agent config(s)${dryRun ? " (dry-run)" : ""}`,
    );
    for (const item of wrapRes.wrapped) {
      console.log(`     • ${item.agentId}: ${item.serverName}`);
    }
  }
  if (modeRes) {
    console.log(`   Firewall mode:        ${modeRes.firewall.mode} (${modeRes.filePath})`);
  }
  console.log(`   Next: run \`npx -y opentiara demo redteam\` to test all 20 attacks live.`);
}

function cmdAllow(opts) {
  const policyPath = opts.policy ? String(opts.policy) : DEFAULT_POLICY_PATH;

  if (opts.list) {
    const existing = parsePolicyFile(policyPath) || parsePolicyObject({});
    if (opts.json) {
      console.log(JSON.stringify({ policyPath, firewall: existing.firewall }, null, 2));
      return;
    }
    const fw = existing.firewall;
    console.log(`OpenTiara Firewall Allowlists (${policyPath}) — mode: ${fw.mode}`);
    console.log(`  paths:   ${fw.allowlist_paths.length ? fw.allowlist_paths.join(", ") : "(none)"}`);
    console.log(`  domains: ${fw.allowlist_domains.length ? fw.allowlist_domains.join(", ") : "(none)"}`);
    console.log(`  tools:   ${fw.allowlist_tools.length ? fw.allowlist_tools.join(", ") : "(none)"}`);
    return;
  }

  const isRemove = Boolean(opts.remove);
  const kind = String(isRemove ? opts.remove : opts._[1] || "").trim().toLowerCase();
  const value = String(isRemove ? opts._[1] || "" : opts._[2] || "").trim();

  if (!["path", "domain", "tool"].includes(kind) || !value) {
    throw new Error(
      "Usage: opentiara allow <path|domain|tool> <value> | --remove <path|domain|tool> <value> | --list",
    );
  }

  const patch = { filePath: policyPath };
  if (isRemove) {
    if (kind === "path") patch.removePath = value;
    else if (kind === "domain") patch.removeDomain = value;
    else patch.removeTool = value;
  } else {
    if (kind === "path") patch.addPath = value;
    else if (kind === "domain") patch.addDomain = value;
    else patch.addTool = value;
  }

  const res = updatePolicyFirewall(patch);
  if (opts.json) {
    console.log(JSON.stringify({ ok: true, action: isRemove ? "removed" : "added", kind, value, ...res }, null, 2));
    return;
  }
  console.log(
    `${isRemove ? "Removed" : "Allowlisted"} ${kind} "${value}" in ${res.filePath} (mode: ${res.firewall.mode}).`,
  );
}

function cmdScan(opts) {
  const targetPaths = opts._.slice(1);
  const includeDefaults = !opts["no-defaults"];
  const report = scanSkillsAndMcp({ targetPaths, includeDefaults });
  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatScanReport(report, { color: Boolean(process.stdout.isTTY) }));
  }
  if (report.summary.critical + report.summary.high > 0) {
    process.exit(1);
  }
}

async function cmdOpen(opts) {
  let runtime = null;
  try {
    if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
      runtime = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
    }
  } catch {
    runtime = null;
  }
  const hubUrl = String(
    opts["hub-url"] || process.env.OPENTIARA_HUB_URL || runtime?.baseUrl || "http://127.0.0.1:7742",
  ).replace(/\/+$/, "");
  const token = String(
    opts.token || process.env.OPENTIARA_HUB_TOKEN || process.env.OPENTIARA_TOKEN || runtime?.token || "",
  ).trim();
  if (!token) {
    throw new Error(
      "OpenTiara Hub is not running (or no token found in ~/.opentiara/runtime.json). Start it with: npx -y opentiara start",
    );
  }
  const ticketId = typeof opts.ticket === "string" && opts.ticket.trim() ? opts.ticket.trim() : null;
  const view = typeof opts.view === "string" && opts.view.trim() ? opts.view.trim().toLowerCase() : null;

  let res;
  try {
    res = await fetch(`${hubUrl}/api/auth/local-link`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ticketId, view }),
      signal: AbortSignal.timeout(5000),
    });
  } catch (err) {
    throw new Error(
      `Could not reach OpenTiara Hub at ${hubUrl} (${err?.message || "offline"}). Start it with: npx -y opentiara start`,
    );
  }
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new Error(`OpenTiara Hub rejected local-link request (HTTP ${res.status}): ${body.slice(0, 160)}`);
  }
  const data = await res.json();
  const noOpen = Boolean(opts["no-open"] || opts["dry-run"]);
  if (!noOpen) {
    openInDefaultBrowser(data.url);
  }
  if (opts.json) {
    console.log(JSON.stringify({ ok: true, opened: !noOpen, url: data.url, expiresInSec: data.expiresInSec }, null, 2));
    return;
  }
  console.log(
    noOpen
      ? `OpenTiara Desktop Console 1-click auto-login URL (valid ${data.expiresInSec}s):\n  ${data.url}`
      : `🛡  Opened OpenTiara Desktop Console in your browser (auto-signed-in, no token paste needed).`,
  );
}

async function cmdMenubar(opts) {
  const action = String(opts._[1] || "start").toLowerCase();
  const forceRebuild = Boolean(opts.rebuild);
  const dryRun = Boolean(opts["dry-run"]);
  const cliPath = fileURLToPath(import.meta.url);

  let result;
  if (action === "status") {
    result = getMacOsMenuBarStatus();
  } else if (action === "build") {
    result = buildMacOsMenuBarApp({ force: forceRebuild, dryRun });
  } else if (action === "start") {
    result = startMacOsMenuBar({ cliPath, forceRebuild, dryRun });
  } else if (action === "stop") {
    result = stopMacOsMenuBar();
  } else if (action === "install") {
    result = installMacOsMenuBarLoginItem({ cliPath, forceRebuild, dryRun });
  } else if (action === "uninstall") {
    result = uninstallMacOsMenuBarLoginItem();
  } else {
    throw new Error(
      `Unknown menubar subcommand "${action}". Use: start | stop | status | build | install | uninstall`,
    );
  }

  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (action === "status") {
    if (!result.supported) {
      console.log(`macOS Menu Bar agent is not supported on ${result.platform}.`);
      return;
    }
    console.log(
      `OpenTiara Menu Bar: ${result.running ? `RUNNING (pid ${result.pid})` : "STOPPED"} · App: ${
        result.built ? (result.upToDate ? "built (up-to-date)" : "built (stale)") : "not built"
      } · Login item: ${result.loginItemInstalled ? "installed" : "off"}`,
    );
    return;
  }
  if (action === "build") {
    console.log(
      result.dryRun
        ? `[dry-run] Would ${result.rebuilt ? "compile" : "reuse"} ${result.appPath}`
        : `🛡  ${result.rebuilt ? "Compiled" : "Up-to-date"}: ${result.appPath}`,
    );
    return;
  }
  if (action === "start") {
    if (result.dryRun) {
      console.log(`[dry-run] Would launch ${result.appPath}`);
    } else if (result.alreadyRunning) {
      console.log(`🛡  OpenTiara Menu Bar is already running (pid ${result.pid}).`);
    } else {
      console.log(
        `🛡  OpenTiara Menu Bar launched in the top-right status bar${result.pid ? ` (pid ${result.pid})` : ""}.`,
      );
    }
    return;
  }
  if (action === "stop") {
    console.log(
      result.stopped
        ? `Stopped OpenTiara Menu Bar (pid ${result.pid}).`
        : "OpenTiara Menu Bar was not running.",
    );
    return;
  }
  if (action === "install") {
    console.log(
      result.dryRun
        ? `[dry-run] Would install LaunchAgent at ${result.launchAgentPath}`
        : `🛡  Installed Menu Bar Login Item: ${result.launchAgentPath}${result.loaded ? " (loaded)" : ""}`,
    );
    return;
  }
  console.log(
    result.removed
      ? `Removed Menu Bar Login Item: ${result.launchAgentPath}`
      : "Menu Bar Login Item was not installed.",
  );
}

async function cmdWatch(opts) {
  let runtime = null;
  try {
    if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
      runtime = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
    }
  } catch {
    runtime = null;
  }
  const hubUrl = String(
    opts["hub-url"] || process.env.OPENTIARA_HUB_URL || runtime?.baseUrl || "http://127.0.0.1:7742",
  );
  const token = String(
    opts.token || process.env.OPENTIARA_HUB_TOKEN || process.env.OPENTIARA_TOKEN || runtime?.token || "",
  );
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  try {
    await runFirewallWatch({
      hubUrl,
      token,
      color: !opts["no-color"] && Boolean(process.stdout.isTTY),
      signal: controller.signal,
    });
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  }
}

async function cmdDemo(opts) {
  const target = String(opts._[1] || "firewall").toLowerCase();
  if (target === "redteam") {
    const report = printRedTeamBenchmark({
      json: Boolean(opts.json),
      color: !opts["no-color"] && Boolean(process.stdout.isTTY),
    });
    if (report.bypasses > 0 || report.falsePositives > 0) {
      process.exit(1);
    }
    return;
  }
  if (target !== "firewall" && target !== "onboarding") {
    throw new Error(`Unknown demo "${target}". Available: firewall | redteam | onboarding`);
  }
  let runtime = null;
  try {
    if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
      runtime = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
    }
  } catch {
    runtime = null;
  }
  const hubUrl = String(
    opts["hub-url"] || process.env.OPENTIARA_HUB_URL || runtime?.baseUrl || "",
  );
  const token = String(
    opts.token || process.env.OPENTIARA_HUB_TOKEN || process.env.OPENTIARA_TOKEN || runtime?.token || "",
  );
  if (target === "onboarding") {
    await runSafeOnboardingDemo({
      fast: Boolean(opts.fast),
      json: Boolean(opts.json),
      interactive: !opts.fast && Boolean(process.stdin.isTTY && process.stdout.isTTY),
      color: !opts["no-color"] && Boolean(process.stdout.isTTY),
      hubUrl,
      token,
    });
    return;
  }
  await runFirewallDemo({
    fast: Boolean(opts.fast),
    json: Boolean(opts.json),
    color: !opts["no-color"] && Boolean(process.stdout.isTTY),
    hubUrl,
    token,
  });
}

async function main() {
  const rawArgv = process.argv.slice(2);
  if (typeof rawArgv[0] === "string" && rawArgv[0].startsWith("chrome-extension://")) {
    await cmdNativeHost({});
    return;
  }
  if (rawArgv[0] === "proxy") {
    if (rawArgv.includes("--help") || rawArgv.includes("-h")) {
      const dd = rawArgv.indexOf("--");
      const helpBeforeDd = dd === -1 || rawArgv.indexOf("--help") < dd || rawArgv.indexOf("-h") < dd;
      if (helpBeforeDd) {
        printHelp();
        return;
      }
    }
    await cmdProxy(rawArgv.slice(1));
    return;
  }
  const args = parseArgs(rawArgv);
  if (args.help) {
    printHelp();
    return;
  }

  const isBareTty = rawArgv.length === 0 && Boolean(process.stdin.isTTY && process.stdout.isTTY);
  const command = args._[0] || (isBareTty ? "setup" : "start");
  if (command === "setup" || command === "init") {
    await cmdSetup(args);
  } else if (command === "shield") {
    cmdShield(args);
  } else if (command === "hook") {
    await runUniversalHookCli({
      agent: String(args._[1] || args.agent || "antigravity"),
      eventHint: String(args.event || "pre"),
    });
  } else if (command === "allow") {
    cmdAllow(args);
  } else if (command === "scan") {
    cmdScan(args);
  } else if (command === "open") {
    await cmdOpen(args);
  } else if (command === "menubar") {
    await cmdMenubar(args);
  } else if (command === "watch") {
    await cmdWatch(args);
  } else if (command === "demo") {
    await cmdDemo(args);
  } else if (command === "connect") {
    await cmdConnect(args);
  } else if (command === "service") {
    await cmdService(args);
  } else if (command === "audit") {
    await cmdAudit(args);
  } else if (command === "receipt") {
    await cmdReceipt(args);
  } else if (command === "policy") {
    cmdPolicy(args);
  } else if (command === "extension") {
    await cmdExtension(args);
  } else if (command === "native-host") {
    await cmdNativeHost(args);
  } else if (command === "validate") {
    await cmdValidate();
  } else if (command === "completion" || command === "completions") {
    cmdCompletion(args);
  } else if (command === "cdp-tabs") {
    await cmdCdpTabs(
      String(args["cdp-url"] || "http://127.0.0.1:9222"),
      Boolean(args["auto-connect"] || process.env.OPENTIARA_CHROME_AUTOCONNECT === "1"),
    );
  } else if (command === "doctor" || command === "cdp-doctor") {
    await cmdDoctor(args);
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
