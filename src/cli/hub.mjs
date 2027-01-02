/**
 * Local Hub bootstrap (`opentiara start`) — wires the orchestrator, handoff queue,
 * MCP stdio bridge, tunnel, vault and HTTP server, then writes the runtime file.
 */
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { AuditAnchorManager } from "../core/audit-anchor.mjs";
import { AuditLog } from "../core/audit-log.mjs";
import { loadConfig, loadOrCreateHubToken } from "../core/config.mjs";
import { HandoffQueue } from "../core/handoff-queue.mjs";
import { startKeepAwake } from "../core/keep-awake.mjs";
import { openInDefaultBrowser } from "../core/onboarding.mjs";
import { TiaraOrchestrator } from "../core/orchestrator.mjs";
import { DEFAULT_POLICY_PATH, parsePolicyFile, updatePolicyFirewall } from "../core/policy.mjs";
import { SpendingLedger } from "../core/spending-ledger.mjs";
import { loadWorkflowsFromDir } from "../core/yaml.mjs";
import { loadOrCreateVapidKeys } from "../crypto/web-push.mjs";
import {
  BlindCdpProxy,
  ChromeCdpNode,
  ExtensionBridgeNode,
  SimulatorNode,
  launchIsolatedChrome,
} from "../nodes/index.mjs";
import { startCloudflareTunnel, startNamedCloudflareTunnel } from "../tunnel/cloudflare.mjs";
import { renderTerminalQr } from "../tunnel/qr.mjs";
import { createTiaraServer } from "../tunnel/server.mjs";
import { startTailscaleServe } from "../tunnel/tailscale.mjs";
import { BlindOtpVault } from "../vault/index.mjs";
import { createChannelsFromEnv, createDesktopChannel, createWebPushChannel } from "../../channels/index.mjs";
import { createImessageOtpProvider } from "../../providers/otp-imessage-macos/index.mjs";
import { createDefaultSecretResolver } from "../../providers/vault-router/index.mjs";
import {
  WORKFLOWS_DIR,
  DEFAULT_RUNTIME_PATH,
  writeRuntimeFile,
  removeOwnRuntimeFile,
} from "./shared.mjs";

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
      : process.env.OPENTIARA_REQUIRE_E2E === "1" ||
        tunnel === "cloudflare" ||
        tunnel === "cloudflare-named";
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


export async function cmdStart(opts) {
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

