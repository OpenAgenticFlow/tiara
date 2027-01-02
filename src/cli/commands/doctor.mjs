/** `opentiara doctor` — environment diagnostics and the local leak self-check. */
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { AuditLog } from "../../core/audit-log.mjs";
import {
  DEFAULT_CONFIG_PATH,
  DEFAULT_DEVICE_STORE_PATH,
  DEFAULT_HUB_TOKEN_PATH,
  DEFAULT_SESSION_STORE_PATH,
} from "../../core/config.mjs";
import { HandoffQueue } from "../../core/handoff-queue.mjs";
import { isKeepAwakeSupported } from "../../core/keep-awake.mjs";
import { getNativeEngineStatus } from "../../core/native-rust.mjs";
import { detectInstalledAgents } from "../../core/onboarding.mjs";
import { TiaraOrchestrator } from "../../core/orchestrator.mjs";
import { getServiceStatus } from "../../core/service.mjs";
import { loadWorkflowsFromDir } from "../../core/yaml.mjs";
import {
  ChromeCdpNode,
  SimulatorNode,
  discoverLocalChromeCdp,
  findLocalChromeBinary,
  generateNativeMessagingManifest,
} from "../../nodes/index.mjs";
import { createTiaraServer } from "../../tunnel/server.mjs";
import { resolveTailscaleDnsName } from "../../tunnel/tailscale.mjs";
import { BlindOtpVault } from "../../vault/index.mjs";
import {
  REPO_ROOT,
  WORKFLOWS_DIR,
  DEFAULT_RUNTIME_PATH,
  probeRunningHub,
} from "../shared.mjs";

export function hasCliBinary(binName) {
  try {
    const res = spawnSync(binName, ["--version"], { stdio: "ignore", timeout: 1500 });
    return res.status === 0;
  } catch {
    return false;
  }
}


export function probeTailscaleStatus() {
  try {
    const dnsName = resolveTailscaleDnsName();
    return { connected: true, dnsName };
  } catch {
    return { connected: false, dnsName: null };
  }
}


export async function cmdDoctor(opts) {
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
    cdpProbe = await cdp.probe({ allowInteractiveWs: probeWs });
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

  const desktopOnly = Boolean(opts["desktop-only"]);
  const recommendations = [];
  if (!desktopOnly) {
    if (!cdpProbe.connected) {
      if (activePort && !probeWs) {
        recommendations.push(
          `[Optional: Browser Vault] Chrome native remote debugging occupies 127.0.0.1:${activePort.port} — \`--launch-chrome\` will automatically pick an open loopback port (e.g. 9333) to avoid conflicts and repeated Allow popups.`,
        );
      } else {
        recommendations.push(
          "[Optional: Browser Vault] Chrome CDP not detected — run `npx -y opentiara harness --launch-chrome` or install the MV3 extension (`npx -y opentiara extension install`).",
        );
      }
    }
    if (!hasCloudflared && !hasTailscale) {
      recommendations.push(
        "[Optional: Mobile Pairing] Install `tailscale` (permanent HTTPS) or `cloudflared` only if you want phone browser approvals over 5G.",
      );
    }
    if (activePublicUrl && /trycloudflare\.com/i.test(activePublicUrl)) {
      recommendations.push(
        "[Optional: Mobile Pairing] Running Hub uses an ephemeral trycloudflare.com URL (rotates on restart, breaking iOS PWA Push). Switch to `--tunnel tailscale` or `--tunnel cloudflare-named` for permanent pairing.",
      );
    }
  }
  if (!serviceStatus.installed && serviceStatus.supported) {
    recommendations.push(
      "Run `npx -y opentiara service install` to keep your paired Pocket Inbox Hub running in the background across restarts.",
    );
  }

  const pkgVersion = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"),
  ).version;
  const nativeEngine = getNativeEngineStatus();
  const leakCheck = opts["leak-check"] ? await runLeakSelfCheck() : null;

  const report = {
    ok: nodeMajor >= 22 && (!leakCheck || leakCheck.passed),
    openTiaraVersion: pkgVersion,
    nodeVersion: process.version,
    nodeSupported: nodeMajor >= 22,
    nativeEngine,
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
  console.log(
    `  Native Engine      : ${report.nativeEngine.available ? `rust-native (${report.nativeEngine.version} @ ${report.nativeEngine.binary})` : "node-js-fallback (install veto-rs for the optional Rust engine)"}`,
  );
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
      `  Synthetic Canary   : ${leakCheck.passed ? "PASS (canary not found across MCP, HTTP, SSE & audit log)" : `FAIL (${leakCheck.leakedBytes} leaked byte(s))`}`,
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


export async function runLeakSelfCheck() {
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

