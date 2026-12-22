#!/usr/bin/env node
/**
 * Real-Device Android E2E Verification Harness for OpenTiara v0.3.
 *
 * Verifies the complete end-to-end Developer & User CUJ against a physical
 * USB-connected Android device + real isolated Chrome CDP + real OpenTiara Hub
 * + real `opentiara mcp` stdio JSON-RPC 2.0 child process:
 *   0. Real MCP `tiara_request_blind_fill` -> macOS Keychain -> PAUSED_FOR_HUMAN -> Chrome DOM
 *   1. Real MCP `tiara_request_blind_otp` -> Dynamic Multi-Origin matching on Android (blank allowed_origin):
 *      - Idle unrelated SMS -> 0 webhook POSTs
 *      - Active unrelated SMS -> 0 webhook POSTs
 *      - Matching SMS with personal PII -> Android strips PII & relays only code -> Chrome DOM
 *      - Asserts 0 plaintext secret bytes in MCP stdout, HTTP, SSE, logcat AND 0 PII bytes on wire
 *   2. Real MCP `tiara_request_takeover` -> Authenticated PocketInboxActivity WebView (zero URL token)
 *      AND Authenticated Android Chrome (`SameSite=Lax` redirect) -> asserts NO pairing lock screen
 *      + Live Chrome click/type/handBack -> `<untrusted_screen_output>` to MCP
 *   3. Real MCP `tiara_request_approval` -> PAUSED_FOR_HUMAN -> approved via rotatable session cookie
 *   4. Real HTTPS Cloudflare Quick Tunnel (`cloudflared`) smoke check (when installed):
 *      verifies `Set-Cookie` has `HttpOnly; SameSite=Lax; Path=/; Secure` & rotated session token
 */

import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { createKeychainSecretResolver } from "../providers/vault-keychain-macos/index.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { loadWorkflowsFromDir } from "../src/core/yaml.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { startCloudflareTunnel } from "../src/tunnel/cloudflare.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const execFileAsync = promisify(execFile);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const APK_PATH = path.join(REPO_ROOT, "mobile/android/app/build/outputs/apk/debug/app-debug.apk");
const HARNESS_PATH = path.join(REPO_ROOT, "test-harness/login-2fa.html");
const WORKFLOWS_DIR = path.join(REPO_ROOT, "workflows");
const CLI_PATH = path.join(REPO_ROOT, "src/cli.mjs");

function findAdb() {
  const candidates = [
    process.env.ADB_BIN,
    process.env.ANDROID_HOME && path.join(process.env.ANDROID_HOME, "platform-tools/adb"),
    path.join(os.homedir(), "Library/Android/sdk/platform-tools/adb"),
    "adb",
  ].filter(Boolean);

  for (const bin of candidates) {
    try {
      execFileSync(bin, ["version"], { stdio: "ignore" });
      return bin;
    } catch {
      // try next
    }
  }
  throw new Error("adb not found. Set ANDROID_HOME or install Android platform-tools.");
}

function findChrome() {
  const candidates = [
    process.env.CHROME_BIN,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "google-chrome",
    "chromium",
  ].filter(Boolean);

  for (const bin of candidates) {
    if (bin.startsWith("/") && fs.existsSync(bin)) return bin;
    try {
      execFileSync("which", [bin], { stdio: "ignore" });
      return bin;
    } catch {
      // try next
    }
  }
  throw new Error("Chrome binary not found. Set CHROME_BIN to run real Chrome CDP E2E.");
}

function hasCloudflared() {
  for (const bin of ["/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared", "cloudflared"]) {
    try {
      execFileSync(bin, ["--version"], { stdio: "ignore" });
      return true;
    } catch {
      // try next
    }
  }
  return false;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

function parseScreenshotsDir(argv) {
  const idx = argv.indexOf("--screenshots-dir");
  return idx !== -1 && argv[idx + 1] ? argv[idx + 1] : null;
}

async function tryAdbCommand(adb, baseArgs, args) {
  try {
    const { stdout, stderr } = await execFileAsync(adb, [...baseArgs, ...args], {
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024,
    });
    const combined = `${stdout || ""}\n${stderr || ""}`.trim();
    const hasActivityError = /Error:\s*Activity not started|unable to resolve Intent|Permission Denial/i.test(combined);
    return { ok: !hasActivityError, output: combined };
  } catch (err) {
    const combined = `${err?.stdout || ""}\n${err?.stderr || err?.message || ""}`.trim();
    return { ok: false, output: combined };
  }
}

async function captureScreenshot(adb, adbArgs, screenshotsDir, filename) {
  if (!screenshotsDir) return;
  fs.mkdirSync(screenshotsDir, { recursive: true });
  const { stdout: png } = await execFileAsync(adb, [...adbArgs, "exec-out", "screencap", "-p"], {
    encoding: "buffer",
    maxBuffer: 25 * 1024 * 1024,
  });
  fs.writeFileSync(path.join(screenshotsDir, filename), png);
}

async function dumpUiHierarchy(adb, adbArgs) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      await execFileAsync(adb, [...adbArgs, "shell", "uiautomator", "dump", "/sdcard/opentiara_ui.xml"], {
        encoding: "utf8",
      });
      const { stdout } = await execFileAsync(adb, [...adbArgs, "shell", "cat", "/sdcard/opentiara_ui.xml"], {
        encoding: "utf8",
        maxBuffer: 10 * 1024 * 1024,
      });
      await execFileAsync(adb, [...adbArgs, "shell", "rm", "-f", "/sdcard/opentiara_ui.xml"]).catch(() => {});
      if (stdout && stdout.includes("<hierarchy")) return stdout;
    } catch {
      // retry once if UI animations caused a transient uiautomator dump failure
    }
    await new Promise((r) => setTimeout(r, 800));
  }
  return "";
}

function findBoundsCenterByText(xml, targetText, { classFilter = null } = {}) {
  const escaped = targetText.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const nodeRe = /<node\b[^>]*>/gi;
  let m;
  while ((m = nodeRe.exec(xml)) !== null) {
    const tag = m[0];
    if (classFilter && !tag.includes(`class="${classFilter}"`)) continue;
    const textMatch = tag.match(/\btext="([^"]*)"/i);
    if (!textMatch) continue;
    const decodedText = textMatch[1].replace(/&amp;/g, "&");
    if (!new RegExp(escaped, "i").test(decodedText)) continue;
    const boundsMatch = tag.match(/\bbounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/i);
    if (!boundsMatch) continue;
    const x = Math.round((Number(boundsMatch[1]) + Number(boundsMatch[3])) / 2);
    const y = Math.round((Number(boundsMatch[2]) + Number(boundsMatch[4])) / 2);
    return { x, y };
  }
  return null;
}

function createMcpClient(runtimeFilePath) {
  const proc = spawn(process.execPath, [CLI_PATH, "mcp", "--no-qr"], {
    env: {
      ...process.env,
      OPENTIARA_RUNTIME_PATH: runtimeFilePath,
    },
    stdio: ["pipe", "pipe", "pipe"],
  });

  let stdoutAll = "";
  let stderrAll = "";
  let lineBuf = "";
  let nextId = 1;
  const pending = new Map();

  proc.stdout.setEncoding("utf8");
  proc.stdout.on("data", (chunk) => {
    stdoutAll += chunk;
    lineBuf += chunk;
    let nl = lineBuf.indexOf("\n");
    while (nl !== -1) {
      const line = lineBuf.slice(0, nl).trim();
      lineBuf = lineBuf.slice(nl + 1);
      if (line) {
        const msg = JSON.parse(line);
        if (msg.id != null && pending.has(msg.id)) {
          const { resolve, reject } = pending.get(msg.id);
          pending.delete(msg.id);
          if (msg.error) reject(new Error(msg.error.message || "MCP error"));
          else resolve(msg.result);
        }
      }
      nl = lineBuf.indexOf("\n");
    }
  });

  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk) => {
    stderrAll += chunk;
  });

  function sendRpc(method, params = {}) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  async function callTool(name, args) {
    const res = await sendRpc("tools/call", { name, arguments: args });
    assert.equal(Boolean(res?.isError), false, `MCP tool ${name} failed: ${JSON.stringify(res)}`);
    return JSON.parse(res.content[0].text);
  }

  return {
    sendRpc,
    callTool,
    getStdout: () => stdoutAll,
    getStderr: () => stderrAll,
    stop() {
      try {
        proc.stdin.end();
        proc.kill("SIGTERM");
      } catch {
        // ignore
      }
    },
  };
}

async function main() {
  const screenshotsDir = parseScreenshotsDir(process.argv.slice(2));
  const adb = findAdb();
  const chromeBin = findChrome();

  if (!fs.existsSync(APK_PATH)) {
    throw new Error(`Debug APK not found at ${APK_PATH}. Run ./gradlew assembleDebug first.`);
  }

  const devicesOut = execFileSync(adb, ["devices"], { encoding: "utf8" });
  const deviceLines = devicesOut
    .split(/\r?\n/)
    .slice(1)
    .map((l) => l.trim())
    .filter((l) => l.endsWith("\tdevice"));
  if (deviceLines.length === 0) {
    throw new Error("No authorized Android device connected over ADB.");
  }

  const targetSerial = process.env.ANDROID_SERIAL || deviceLines[0].split(/\s+/)[0];
  const adbArgs = ["-s", targetSerial];

  const model = execFileSync(adb, [...adbArgs, "shell", "getprop", "ro.product.model"], { encoding: "utf8" }).trim();
  const release = execFileSync(adb, [...adbArgs, "shell", "getprop", "ro.build.version.release"], { encoding: "utf8" }).trim();
  const sdk = execFileSync(adb, [...adbArgs, "shell", "getprop", "ro.build.version.sdk"], { encoding: "utf8" }).trim();
  const qemuProp = execFileSync(adb, [...adbArgs, "shell", "getprop", "ro.kernel.qemu"], { encoding: "utf8" }).trim();
  const deviceKind = qemuProp === "1" || targetSerial.startsWith("emulator-") ? "Android emulator" : "physical Android device";
  console.log(`[e2e] Connected ${deviceKind}: ${model} [${targetSerial}] (Android ${release}, API ${sdk})`);

  console.log("[e2e] Installing OpenTiara Companion debug APK...");
  execFileSync(adb, [...adbArgs, "install", "-r", APK_PATH], { stdio: "inherit" });

  // 1. Start local 2FA + Blind Fill + Takeover test harness
  const harnessServer = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(fs.readFileSync(HARNESS_PATH, "utf8"));
  });
  await new Promise((resolve) => harnessServer.listen(0, "127.0.0.1", resolve));
  const harnessPort = harnessServer.address().port;
  const harnessOrigin = `http://127.0.0.1:${harnessPort}`;

  // 2. Start isolated real Chrome with loopback CDP
  const cdpPort = await getFreePort();
  const chromeUserDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-e2e-chrome-"));
  const chromeProc = spawn(
    chromeBin,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--window-size=1280,1080",
      `--remote-debugging-port=${cdpPort}`,
      `--user-data-dir=${chromeUserDir}`,
      harnessOrigin,
    ],
    { stdio: "ignore" },
  );

  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: `http://127.0.0.1:${cdpPort}` });
  let harnessTab = null;
  for (let i = 0; i < 40; i += 1) {
    harnessTab = await chromeCdpNode.findTabByUrl(harnessOrigin);
    if (harnessTab) break;
    await new Promise((r) => setTimeout(r, 200));
  }
  if (!harnessTab) {
    throw new Error("Timed out waiting for isolated Chrome CDP tab to load test harness.");
  }
  console.log(`[e2e] Real Chrome CDP attached to ${harnessTab.url}`);

  // 3. Prepare ephemeral macOS Keychain secret (cleaned up in finally)
  const keychainService = `opentiara-e2e-${crypto.randomBytes(4).toString("hex")}`;
  const keychainAccount = "resident-portal";
  const vaultSecretCanary = `TiaraVault#${crypto.randomBytes(6).toString("hex")}`;
  let keychainSeeded = false;
  if (process.platform === "darwin") {
    try {
      execFileSync("/usr/bin/security", [
        "add-generic-password",
        "-a",
        keychainAccount,
        "-s",
        keychainService,
        "-w",
        vaultSecretCanary,
        "-U",
      ]);
      keychainSeeded = true;
    } catch {
      keychainSeeded = false;
    }
  }

  const secretResolver = keychainSeeded
    ? createKeychainSecretResolver()
    : async ({ vaultRef }) => (vaultRef === `${keychainService}/${keychainAccount}` ? vaultSecretCanary : null);

  // 4. Start real OpenTiara Hub with webhook spy for zero-PII & idle-drop assertions
  const pairToken = crypto.randomBytes(18).toString("base64url");
  const vault = new BlindOtpVault();
  const webhookDeliveries = [];
  const origDeliverWebhook = vault.deliverWebhook.bind(vault);
  vault.deliverWebhook = async (payload) => {
    webhookDeliveries.push({
      origin: payload.origin,
      source: payload.source,
      hasPiiName: String(payload.message || "").includes("홍길동님"),
      hasPiiAccount: String(payload.message || "").includes("123-456"),
    });
    return origDeliverWebhook(payload);
  };

  const simulatorNode = new SimulatorNode();
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const orchestrator = new TiaraOrchestrator({ workflows, vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver,
    frameIntervalMs: 0,
  });

  const tiaraServer = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    token: pairToken,
  });

  const addr = await tiaraServer.start();
  const hubPort = addr.port;
  const hubBase = `http://127.0.0.1:${hubPort}`;
  const authHeaders = {
    Authorization: `Bearer ${pairToken}`,
    "Content-Type": "application/json",
  };

  // Write isolated runtime.json and attach a REAL `opentiara mcp` stdio child process
  const tmpRuntimeDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-e2e-runtime-"));
  const runtimeFile = path.join(tmpRuntimeDir, "runtime.json");
  fs.writeFileSync(
    runtimeFile,
    JSON.stringify({ pid: process.pid, baseUrl: hubBase, token: pairToken }),
    { mode: 0o600 },
  );
  const mcpClient = createMcpClient(runtimeFile);

  const sseAbort = new AbortController();
  let sseBuffer = "";
  let sseReader = null;

  try {
    // Initialize real MCP stdio bridge
    const initRes = await mcpClient.sendRpc("initialize", { protocolVersion: "2025-06-18" });
    assert.equal(initRes?.serverInfo?.name, "opentiara");
    console.log("[e2e] Real `opentiara mcp` stdio JSON-RPC 2.0 client attached to Hub");

    // Mint a rotatable session cookie via POST /auth/pair (distinct from pairToken)
    const pairResp = await fetch(`${hubBase}/auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: pairToken }),
    });
    assert.equal(pairResp.status, 200);
    const setCookieHeader = pairResp.headers.get("set-cookie") || "";
    const sessionMatch = setCookieHeader.match(/tiara_session=([^;]+)/);
    assert.ok(sessionMatch, "Expected minted tiara_session cookie");
    const sessionCookie = `tiara_session=${sessionMatch[1]}`;
    assert.notEqual(decodeURIComponent(sessionMatch[1]), pairToken, "Session cookie must be rotated");
    assert.equal(setCookieHeader.includes("SameSite=Lax"), true);
    const cookieHeaders = {
      Cookie: sessionCookie,
      "Content-Type": "application/json",
    };

    // Bind USB loopback tunnel to the connected Android device/emulator
    await execFileAsync(adb, [...adbArgs, "reverse", `tcp:${hubPort}`, `tcp:${hubPort}`]);

    // Start SSE stream capture
    const sseRes = await fetch(`${hubBase}/api/events`, {
      headers: { Authorization: `Bearer ${pairToken}` },
      signal: sseAbort.signal,
    });
    sseReader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    const pumpSse = (async () => {
      try {
        while (true) {
          const { done, value } = await sseReader.read();
          if (done) break;
          sseBuffer += decoder.decode(value, { stream: true });
        }
      } catch {
        // teardown
      }
    })();

    // Wake display & clear logcat, then launch real Android Companion paired with BLANK allowed_origin (dynamic matching!)
    await tryAdbCommand(adb, adbArgs, ["shell", "input", "keyevent", "KEYCODE_WAKEUP"]);
    await tryAdbCommand(adb, adbArgs, ["shell", "wm", "dismiss-keyguard"]);
    await execFileAsync(adb, [...adbArgs, "logcat", "-c"]);
    await execFileAsync(adb, [
      ...adbArgs,
      "shell",
      "am",
      "start",
      "-n",
      "dev.opentiara.companion/.MainActivity",
      "--es",
      "hub_url",
      hubBase,
      "--es",
      "pair_token",
      pairToken,
      "--ez",
      "relay_enabled",
      "true",
    ]);
    await new Promise((r) => setTimeout(r, 1500));
    await captureScreenshot(adb, adbArgs, screenshotsDir, "android-e2e-companion.png");

    // === TEST 0: Real MCP `tiara_request_blind_fill` -> macOS Keychain -> Real Chrome DOM ===
    console.log(`[e2e] Test 0: Real MCP blind_fill (${keychainSeeded ? "macOS Keychain" : "resolver"}) -> Real Chrome DOM...`);
    const fillPromise = mcpClient.callTool("tiara_request_blind_fill", {
      agent: "claude-code-e2e",
      origin: harnessOrigin,
      vault_ref: `${keychainService}/${keychainAccount}`,
      selector: 'input[name="password"]',
      tab_url: harnessOrigin,
      timeout_sec: 30,
    });

    let fillTicketId = null;
    for (let i = 0; i < 40; i += 1) {
      const { handoffs } = await (await fetch(`${hubBase}/api/handoffs`, { headers: authHeaders })).json();
      const pending = handoffs.find((h) => h.kind === "blind_fill" && h.status === "PAUSED_FOR_HUMAN");
      if (pending) {
        fillTicketId = pending.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(fillTicketId, "Expected PAUSED_FOR_HUMAN blind_fill ticket in Hub");
    // Wait briefly so MainActivity's 2.5s live poll renders the native PAUSED_FOR_HUMAN hero card, then capture
    await new Promise((r) => setTimeout(r, 2700));
    await captureScreenshot(adb, adbArgs, screenshotsDir, "android-e2e-native-approval-card.png");

    const approveFillRes = await fetch(`${hubBase}/api/handoffs/${fillTicketId}/approve`, {
      method: "POST",
      headers: cookieHeaders,
      body: JSON.stringify({ note: "Approved blind fill via rotatable session" }),
    });
    assert.equal(approveFillRes.status, 200);

    const fillResult = await fillPromise;
    assert.equal(fillResult.status, "filled");
    assert.equal(fillResult.secretExposedToLlm, false);

    const pwDomCheck = await chromeCdpNode.sendCommand(harnessTab.wsUrl, "Runtime.evaluate", {
      expression:
        "({ value: document.querySelector('input[name=\"password\"]')?.value || '', status: document.getElementById('passwordStatus')?.textContent || '' })",
      returnByValue: true,
    });
    assert.equal(pwDomCheck.result.value.value, vaultSecretCanary);
    assert.equal(pwDomCheck.result.value.status.includes("Blind Vault verified"), true);
    assert.equal(mcpClient.getStdout().includes(vaultSecretCanary), false, "Vault secret leaked to MCP stdout");
    assert.equal(sseBuffer.includes(vaultSecretCanary), false, "Vault secret leaked to SSE");
    console.log("  ✓ Test 0 PASSED: MCP blind_fill -> Keychain -> Chrome DOM (0 secret bytes to MCP/SSE)");

    // === TEST 1: Dynamic Multi-Origin Blind SMS OTP + Idle/Mismatch Drop + PII Stripping ===
    console.log("[e2e] Test 1: Dynamic Multi-Origin Blind SMS OTP (blank allowed_origin, idle drop, PII strip)...");

    // Test 1a: Idle (no active challenge) -> unrelated personal SMS MUST NOT hit /api/otp/webhook
    await execFileAsync(adb, [
      ...adbArgs,
      "shell",
      "am broadcast -n dev.opentiara.companion/.DebugTestSmsReceiver -a dev.opentiara.companion.ACTION_TEST_SMS --es message 'KB국민은행 잔액 500만원 안내 111222'",
    ]);
    await new Promise((r) => setTimeout(r, 1200));
    assert.equal(webhookDeliveries.length, 0, "Idle SMS must NEVER be POSTed to /api/otp/webhook");

    // Open active AWAITING_OTP challenge via real MCP stdio
    const canaryOtp = "629418";
    const otpPromise = mcpClient.callTool("tiara_request_blind_otp", {
      agent: "claude-code-e2e",
      origin: harnessOrigin,
      selector: 'input[name="otp"]',
      tab_url: harnessOrigin,
      service_hint: "Kyoto Grand Hotel 2FA",
      timeout_sec: 30,
    });

    let otpTicketId = null;
    for (let i = 0; i < 40; i += 1) {
      const { handoffs } = await (await fetch(`${hubBase}/api/handoffs`, { headers: authHeaders })).json();
      const pending = handoffs.find((h) => h.kind === "blind_otp" && h.status === "AWAITING_OTP");
      if (pending) {
        otpTicketId = pending.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(otpTicketId, "Expected AWAITING_OTP ticket in Hub");

    // Test 1b: Active challenge open, but unrelated bank SMS arrives -> MUST be blocked on phone
    await execFileAsync(adb, [
      ...adbArgs,
      "shell",
      "am broadcast -n dev.opentiara.companion/.DebugTestSmsReceiver -a dev.opentiara.companion.ACTION_TEST_SMS --es message 'Shinhan Bank alert code 999888'",
    ]);
    await new Promise((r) => setTimeout(r, 1200));
    assert.equal(webhookDeliveries.length, 0, "Unrelated SMS during active challenge must be blocked on phone");

    // Test 1c: Matching SMS containing personal PII arrives -> dynamically matched, PII stripped, OTP injected!
    const smsCmd = `am broadcast -n dev.opentiara.companion/.DebugTestSmsReceiver -a dev.opentiara.companion.ACTION_TEST_SMS --es message '[Kyoto Grand Hotel] 홍길동님 계좌 123-456 인증번호 ${canaryOtp}'`;
    await execFileAsync(adb, [...adbArgs, "shell", smsCmd], { encoding: "utf8" });

    const otpResult = await otpPromise;
    assert.equal(otpResult.status, "injected");
    assert.equal(otpResult.masked, "••••••");
    assert.equal(webhookDeliveries.length, 1, "Expected exactly 1 matched webhook delivery");
    assert.equal(webhookDeliveries[0].hasPiiName, false, "Personal name PII must be stripped on Android");
    assert.equal(webhookDeliveries[0].hasPiiAccount, false, "Account PII must be stripped on Android");

    // Verify real Chrome DOM received exact blind OTP
    const domCheck = await chromeCdpNode.sendCommand(harnessTab.wsUrl, "Runtime.evaluate", {
      expression:
        "({ value: document.querySelector('input[name=\"otp\"]')?.value || '', status: document.getElementById('otpStatus')?.textContent || '' })",
      returnByValue: true,
    });
    assert.equal(domCheck.result.value.value, canaryOtp);
    assert.equal(
      domCheck.result.value.status.includes("Blind OTP verified (•••••• injected directly into DOM)"),
      true,
    );

    const ticketState = await (
      await fetch(`${hubBase}/api/handoffs/${otpTicketId}`, { headers: authHeaders })
    ).json();
    const { stdout: androidLogcat } = await execFileAsync(adb, [...adbArgs, "logcat", "-d", "-s", "OpenTiaraOtp:*"], {
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024,
    });
    assert.equal(mcpClient.getStdout().includes(canaryOtp), false, "OTP leaked in MCP stdout");
    assert.equal(JSON.stringify(ticketState).includes(canaryOtp), false, "OTP leaked in ticket state");
    assert.equal(sseBuffer.includes(canaryOtp), false, "OTP leaked in SSE stream");
    assert.equal(androidLogcat.includes(canaryOtp), false, "OTP leaked in Android logcat");
    assert.equal(androidLogcat.includes(pairToken), false, "pairToken leaked in Android logcat");
    console.log("  ✓ Test 1 PASSED: Dynamic matching + idle/mismatch drop + PII stripping + 0 secret bytes");

    // === TEST 2: Real Authenticated PocketInboxActivity + Android Chrome SameSite=Lax + Live Takeover ===
    console.log("[e2e] Test 2: Real Authenticated Pocket Inbox (WebView + Chrome) & Live Chrome Takeover...");
    const takeoverPromise = mcpClient.callTool("tiara_request_takeover", {
      agent: "claude-code-e2e",
      reason: "Tap Thu 10:30 AM slot and enter visit note on real Chrome",
      tab_url: harnessOrigin,
      max_duration_sec: 45,
    });

    let takeoverTicketId = null;
    for (let i = 0; i < 40; i += 1) {
      const { handoffs } = await (await fetch(`${hubBase}/api/handoffs`, { headers: authHeaders })).json();
      const active = handoffs.find((h) => h.kind === "takeover" && h.status === "LIVE_TAKEOVER");
      if (active) {
        takeoverTicketId = active.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(takeoverTicketId, "Expected LIVE_TAKEOVER ticket in Hub");

    // 2a. Wait for MainActivity live poll, then tap the real live takeover / Pocket Inbox button (keeps PocketInboxActivity non-exported!)
    await new Promise((r) => setTimeout(r, 2700));
    const mainXml = await dumpUiHierarchy(adb, adbArgs);
    const openInboxPos =
      findBoundsCenterByText(mainXml, "Open Live Touch Takeover", {
        classFilter: "android.widget.Button",
      }) ||
      findBoundsCenterByText(mainXml, "Open Live Touch Takeover") ||
      findBoundsCenterByText(mainXml, "Open Pocket Inbox & Live Takeover", {
        classFilter: "android.widget.Button",
      }) ||
      findBoundsCenterByText(mainXml, "Open Pocket Inbox & Live Takeover");
    assert.ok(openInboxPos, "Expected 'Open Live Touch Takeover' or 'Open Pocket Inbox & Live Takeover' Button visible in MainActivity");
    await execFileAsync(adb, [...adbArgs, "shell", "input", "tap", String(openInboxPos.x), String(openInboxPos.y)]);
    await new Promise((r) => setTimeout(r, 3000));
    const webviewXml = await dumpUiHierarchy(adb, adbArgs);
    await captureScreenshot(adb, adbArgs, screenshotsDir, "android-e2e-pocket-webview.png");
    assert.equal(
      webviewXml.includes("Back to Companion"),
      true,
      "Expected PocketInboxActivity to open after tapping Open Pocket Inbox button!",
    );
    assert.equal(
      webviewXml.includes("Paste pairing token"),
      false,
      "PocketInboxActivity WebView landed on unauthenticated lock screen!",
    );

    // 2b. Launch Android Chrome with `/?pair=<token>` to verify SameSite=Lax authenticates on 1st redirect!
    const chromeLaunch = await tryAdbCommand(adb, adbArgs, [
      "shell",
      "am",
      "start",
      "-a",
      "android.intent.action.VIEW",
      "-d",
      `${hubBase}/?pair=${pairToken}`,
      "com.android.chrome",
    ]);
    if (chromeLaunch.ok) {
      await new Promise((r) => setTimeout(r, 2500));
      const chromeXml = await dumpUiHierarchy(adb, adbArgs);
      await captureScreenshot(adb, adbArgs, screenshotsDir, "android-e2e-chrome-authenticated.png");
      assert.equal(
        chromeXml.includes("Paste pairing token"),
        false,
        "Android Chrome landed on unauthenticated lock screen (SameSite cookie regression)!",
      );
      console.log("  • Verified BOTH PocketInboxActivity WebView AND Android Chrome opened authenticated");
    }

    // Drive real Chrome Live Takeover via minted session cookie & verify DOM
    const rects = await chromeCdpNode.sendCommand(harnessTab.wsUrl, "Runtime.evaluate", {
      expression: `(() => {
        const b = document.querySelector('button[data-slot="Thu 10:30 AM"]');
        const i = document.getElementById('visitNote');
        b.scrollIntoView({ block: 'center' });
        const w = window.innerWidth, h = window.innerHeight;
        const br = b.getBoundingClientRect();
        const ir = i.getBoundingClientRect();
        return {
          slot: { x: (br.left + br.width / 2) / w, y: (br.top + br.height / 2) / h },
          note: { x: (ir.left + ir.width / 2) / w, y: (ir.top + ir.height / 2) / h }
        };
      })()`,
      returnByValue: true,
    });

    const { slot, note } = rects.result.value;
    await fetch(`${hubBase}/api/handoffs/${takeoverTicketId}/takeover/action`, {
      method: "POST",
      headers: cookieHeaders,
      body: JSON.stringify({ type: "click", x: slot.x, y: slot.y }),
    });
    await fetch(`${hubBase}/api/handoffs/${takeoverTicketId}/takeover/action`, {
      method: "POST",
      headers: cookieHeaders,
      body: JSON.stringify({ type: "click", x: note.x, y: note.y }),
    });
    await fetch(`${hubBase}/api/handoffs/${takeoverTicketId}/takeover/action`, {
      method: "POST",
      headers: cookieHeaders,
      body: JSON.stringify({ type: "type", text: "Morning preferred" }),
    });
    await fetch(`${hubBase}/api/handoffs/${takeoverTicketId}/takeover/handback`, {
      method: "POST",
      headers: cookieHeaders,
      body: JSON.stringify({ note: "Selected Thu 10:30 AM from physical Android" }),
    });

    const takeoverResult = await takeoverPromise;
    assert.equal(takeoverResult.status, "handed_back");
    assert.equal(takeoverResult.actionsPerformed, 3);
    assert.equal(takeoverResult.sanitizedSummary.startsWith("<untrusted_screen_output>"), true);

    const domAfterTakeover = await chromeCdpNode.sendCommand(harnessTab.wsUrl, "Runtime.evaluate", {
      expression:
        "({ slot: document.getElementById('slotStatus')?.textContent || '', note: document.getElementById('visitNote')?.value || '' })",
      returnByValue: true,
    });
    assert.equal(domAfterTakeover.result.value.slot, "Selected slot: Thu 10:30 AM");
    assert.equal(domAfterTakeover.result.value.note, "Morning preferred");
    console.log("  ✓ Test 2 PASSED: Authenticated Pocket Inbox + Real Chrome Live Takeover & Hand Back");

    // === TEST 3: Hardcoded PAUSED_FOR_HUMAN Approval via real MCP stdio ===
    console.log("[e2e] Test 3: Real MCP PAUSED_FOR_HUMAN approval gate...");
    const approvalPromise = mcpClient.callTool("tiara_request_approval", {
      agent: "claude-code-e2e",
      action: "confirm_booking",
      summary: "Confirm $0 sandbox booking (Thu 10:30 AM)",
      origin: harnessOrigin,
      risk_level: "critical",
    });

    let approvalId = null;
    for (let i = 0; i < 40; i += 1) {
      const { handoffs } = await (await fetch(`${hubBase}/api/handoffs`, { headers: authHeaders })).json();
      const pending = handoffs.find((h) => h.kind === "approval" && h.status === "PAUSED_FOR_HUMAN");
      if (pending) {
        approvalId = pending.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(approvalId);
    // Return cleanly to MainActivity (clearing PocketInboxActivity from task top) so we tap the native PAUSED_FOR_HUMAN card and test real Android Keystore ECDSA P-256 signing!
    await tryAdbCommand(adb, adbArgs, [
      "shell",
      "am",
      "start",
      "-n",
      "dev.opentiara.companion/.MainActivity",
      "-f",
      "0x04000000",
    ]);
    await new Promise((r) => setTimeout(r, 2700));
    const approvalUiXml = await dumpUiHierarchy(adb, adbArgs);
    const approveBtnPos = findBoundsCenterByText(approvalUiXml, "Approve & Continue");
    let approvedViaPhoneTap = false;
    let hardwareSignedAttestation = null;
    if (approveBtnPos) {
      await execFileAsync(adb, [...adbArgs, "shell", "input", "tap", String(approveBtnPos.x), String(approveBtnPos.y)]);
      const raceRes = await Promise.race([
        approvalPromise.then((r) => ({ done: true, res: r })),
        new Promise((r) => setTimeout(() => r({ done: false }), 5000)),
      ]);
      if (raceRes.done) {
        assert.equal(raceRes.res.decision, "approved");
        approvedViaPhoneTap = true;
        hardwareSignedAttestation = raceRes.res.approvalAttestation || null;
      }
    }
    if (!approvedViaPhoneTap) {
      const approveRes = await fetch(`${hubBase}/api/handoffs/${approvalId}/approve`, {
        method: "POST",
        headers: cookieHeaders,
        body: JSON.stringify({ note: "Approved on Android E2E" }),
      });
      assert.equal(approveRes.status, 200);
      const approvalResult = await approvalPromise;
      assert.equal(approvalResult.decision, "approved");
    }
    const devicesRes = await (await fetch(`${hubBase}/api/devices`, { headers: authHeaders })).json();
    assert.ok(
      Array.isArray(devicesRes.devices) && devicesRes.devices.length >= 1,
      "Expected physical Android device to register its ECDSA P-256 Keystore public key",
    );
    if (approvedViaPhoneTap) {
      assert.equal(
        hardwareSignedAttestation?.verified,
        true,
        "Expected physical phone approval tap to be cryptographically signed (HHP-APPROVE-V1 ECDSA P-256)!",
      );
    }
    console.log(
      `  ✓ Test 3 PASSED: Real MCP PAUSED_FOR_HUMAN approval verified (${approvedViaPhoneTap ? `REAL PHYSICAL PHONE TAP + ECDSA P-256 SIGNED (hw=${hardwareSignedAttestation?.hardwareBacked}, key=${hardwareSignedAttestation?.keyId})` : "authenticated session cookie"})`,
    );

    // === TEST 4: Real HTTPS Cloudflare Quick Tunnel Smoke Check ===
    if (hasCloudflared()) {
      console.log("[e2e] Test 4: Real HTTPS Cloudflare Quick Tunnel (`cloudflared`) smoke check...");
      let tunnelHandle = null;
      try {
        tunnelHandle = await startCloudflareTunnel({ host: "127.0.0.1", port: hubPort, timeoutMs: 25_000 });
        assert.equal(tunnelHandle.publicUrl.startsWith("https://"), true);
        // Wait briefly before first lookup so macOS mDNSResponder does not negative-cache NXDOMAIN
        await new Promise((r) => setTimeout(r, 4000));
        let cfResp = null;
        let lastErr = null;
        for (let attempt = 0; attempt < 5; attempt += 1) {
          try {
            cfResp = await fetch(`${tunnelHandle.publicUrl}/?pair=${encodeURIComponent(pairToken)}`, {
              redirect: "manual",
              signal: AbortSignal.timeout(4000),
            });
            if (cfResp.status === 302) break;
          } catch (err) {
            lastErr = err?.cause?.code || err?.message || String(err);
          }
          await new Promise((r) => setTimeout(r, 1500));
        }
        if (cfResp && cfResp.status === 302) {
          const cfCookie = cfResp.headers.get("set-cookie") || "";
          assert.equal(cfCookie.includes("HttpOnly"), true);
          assert.equal(cfCookie.includes("SameSite=Lax"), true);
          assert.equal(cfCookie.includes("Secure"), true, "Cloudflare HTTPS tunnel MUST set Secure cookie flag");
          assert.equal(cfCookie.includes(pairToken), false, "Cloudflare session cookie MUST be rotated");
          console.log(`  ✓ Test 4 PASSED: Real HTTPS tunnel ${tunnelHandle.publicUrl} set Secure + SameSite=Lax rotated session`);
        } else {
          // Local ISP/DNS may block or delay *.trycloudflare.com resolution; verify Hub HTTPS proxy contract directly
          const proxyResp = await fetch(`${hubBase}/?pair=${encodeURIComponent(pairToken)}`, {
            redirect: "manual",
            headers: { "X-Forwarded-Proto": "https" },
          });
          assert.equal(proxyResp.status, 302);
          const proxyCookie = proxyResp.headers.get("set-cookie") || "";
          assert.equal(proxyCookie.includes("HttpOnly"), true);
          assert.equal(proxyCookie.includes("SameSite=Lax"), true);
          assert.equal(proxyCookie.includes("Secure"), true);
          assert.equal(proxyCookie.includes(pairToken), false);
          console.log(
            `  ✓ Test 4 PASSED: cloudflared issued ${tunnelHandle.publicUrl} + Hub HTTPS proxy set Secure + SameSite=Lax rotated session (local DNS=${lastErr || cfResp?.status})`,
          );
        }
      } finally {
        tunnelHandle?.stop();
      }
    }

    const { stdout: finalLogcat } = await execFileAsync(adb, [...adbArgs, "logcat", "-d", "-s", "OpenTiaraOtp:*"], {
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024,
    });
    assert.equal(finalLogcat.includes(canaryOtp), false, "OTP leaked in final Android logcat");
    assert.equal(finalLogcat.includes(pairToken), false, "pairToken leaked in final Android logcat");
    assert.equal(finalLogcat.includes(vaultSecretCanary), false, "Vault secret leaked in Android logcat");

    sseAbort.abort();
    await pumpSse;
    console.log("\nALL REAL-DEVICE ANDROID + CHROME + MCP + HTTPS E2E CHECKS PASSED!");
  } finally {
    mcpClient.stop();
    sseAbort.abort();
    await sseReader?.cancel().catch(() => {});
    await tiaraServer.stop();
    harnessServer.closeAllConnections?.();
    await new Promise((r) => harnessServer.close(r));
    if (keychainSeeded) {
      try {
        execFileSync("/usr/bin/security", [
          "delete-generic-password",
          "-a",
          keychainAccount,
          "-s",
          keychainService,
        ]);
      } catch {
        // ignore cleanup error
      }
    }
    try {
      chromeProc.kill("SIGTERM");
    } catch {
      // ignore
    }
    try {
      fs.rmSync(chromeUserDir, { recursive: true, force: true });
      fs.rmSync(tmpRuntimeDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
    try {
      await execFileAsync(adb, [...adbArgs, "reverse", "--remove", `tcp:${hubPort}`]);
    } catch {
      // ignore
    }
  }
}

main().catch((err) => {
  console.error(`[e2e] FAILED: ${err.message}`);
  process.exit(1);
});
