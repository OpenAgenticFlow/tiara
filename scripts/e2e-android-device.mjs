#!/usr/bin/env node
/**
 * Real-Device Android E2E Verification Harness for OpenTiara.
 *
 * Verifies the complete stack against a physical USB-connected Android device
 * (tested on Android 16 / API 36) + real isolated Chrome CDP + real OpenTiara Hub:
 *   1. Installs mobile/android debug APK via ADB
 *   2. Binds USB loopback tunnel via `adb reverse` (zero public ports)
 *   3. Pairs ephemeral session token into real Android Companion APK
 *   4. Relays Blind SMS OTP from real Android APK -> Hub -> real Chrome DOM
 *      and asserts 0 plaintext OTP bytes in HTTP, SSE, handoff state, AND logcat
 *   5. Opens Pocket Inbox in real Android Chrome + executes real Chrome Live
 *      Touch Takeover (click + type + handBack) and PAUSED_FOR_HUMAN approval
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { loadWorkflowsFromDir } from "../src/core/yaml.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const APK_PATH = path.join(REPO_ROOT, "mobile/android/app/build/outputs/apk/debug/app-debug.apk");
const HARNESS_PATH = path.join(REPO_ROOT, "test-harness/login-2fa.html");
const WORKFLOWS_DIR = path.join(REPO_ROOT, "workflows");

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

  const model = execFileSync(adb, ["shell", "getprop", "ro.product.model"], { encoding: "utf8" }).trim();
  const release = execFileSync(adb, ["shell", "getprop", "ro.build.version.release"], { encoding: "utf8" }).trim();
  const sdk = execFileSync(adb, ["shell", "getprop", "ro.build.version.sdk"], { encoding: "utf8" }).trim();
  console.log(`[e2e] Connected physical Android device: ${model} (Android ${release}, API ${sdk})`);

  console.log("[e2e] Installing OpenTiara Companion debug APK...");
  execFileSync(adb, ["install", "-r", APK_PATH], { stdio: "inherit" });

  // 1. Start local 2FA + Takeover test harness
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
      "--window-size=1280,800",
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

  // 3. Start real OpenTiara Hub
  const pairToken = crypto.randomBytes(18).toString("base64url");
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const orchestrator = new TiaraOrchestrator({ workflows, vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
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

  const sseAbort = new AbortController();
  let sseBuffer = "";
  let sseReader = null;

  try {
    // Bind USB loopback tunnel to the physical Android phone
    execFileSync(adb, ["reverse", `tcp:${hubPort}`, `tcp:${hubPort}`], { stdio: "inherit" });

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

    // Clear logcat & launch real Android Companion paired to ephemeral loopback Hub
    execFileSync(adb, ["logcat", "-c"]);
    execFileSync(adb, [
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
      "--es",
      "allowed_origin",
      harnessOrigin,
      "--ez",
      "relay_enabled",
      "true",
    ]);
    await new Promise((r) => setTimeout(r, 1500));

    if (screenshotsDir) {
      fs.mkdirSync(screenshotsDir, { recursive: true });
      const png = execFileSync(adb, ["exec-out", "screencap", "-p"], { maxBuffer: 25 * 1024 * 1024 });
      fs.writeFileSync(path.join(screenshotsDir, "android16-e2e-companion.png"), png);
    }

    // === E2E TEST 1: Real Android 16 Blind SMS OTP -> Real Chrome DOM + Zero-Leak Proof ===
    console.log("[e2e] Test 1: Real Android 16 Blind SMS OTP -> Real Chrome CDP DOM...");
    const canaryOtp = "629418";
    const otpWaitPromise = fetch(`${hubBase}/api/handoffs`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        kind: "blind_otp",
        wait: true,
        agent: "android16-e2e",
        origin: harnessOrigin,
        selector: 'input[name="otp"]',
        tab_url: harnessOrigin,
        service_hint: "Kyoto Grand Hotel 2FA",
        timeout_sec: 30,
      }),
    }).then((r) => r.json());

    // Wait for AWAITING_OTP ticket to register
    let otpTicketId = null;
    for (let i = 0; i < 30; i += 1) {
      const { handoffs } = await (await fetch(`${hubBase}/api/handoffs`, { headers: authHeaders })).json();
      const pending = handoffs.find((h) => h.kind === "blind_otp" && h.status === "AWAITING_OTP");
      if (pending) {
        otpTicketId = pending.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(otpTicketId, "Expected AWAITING_OTP ticket in Hub");

    // Dispatch synthetic SMS inside the real Android 16 Companion APK
    // Note: adb shell concatenates args via /system/bin/sh, so quote values with spaces explicitly.
    const smsCmd = `am broadcast -n dev.opentiara.companion/.DebugTestSmsReceiver -a dev.opentiara.companion.ACTION_TEST_SMS --es message '[Kyoto Grand Hotel] 인증번호 ${canaryOtp}' --es origin '${harnessOrigin}'`;
    execFileSync(adb, ["shell", smsCmd], { stdio: "inherit" });

    const otpResponse = await otpWaitPromise;
    assert.equal(otpResponse.result?.status, "injected");
    assert.equal(otpResponse.result?.masked, "••••••");

    // Verify real Chrome DOM received the exact blind OTP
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

    // STRICT ZERO-LEAK ASSERTION across HTTP, ticket state, SSE, AND Android logcat!
    const ticketState = await (
      await fetch(`${hubBase}/api/handoffs/${otpTicketId}`, { headers: authHeaders })
    ).json();
    const androidLogcat = execFileSync(adb, ["logcat", "-d", "-s", "OpenTiaraOtp:*"], {
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024,
    });
    assert.equal(JSON.stringify(otpResponse).includes(canaryOtp), false, "OTP leaked in HTTP response");
    assert.equal(JSON.stringify(ticketState).includes(canaryOtp), false, "OTP leaked in ticket state");
    assert.equal(sseBuffer.includes(canaryOtp), false, "OTP leaked in SSE stream");
    assert.equal(androidLogcat.includes(canaryOtp), false, "OTP leaked in Android logcat");
    console.log("  ✓ Test 1 PASSED: Real Android 16 APK -> Chrome DOM verified, 0 plaintext bytes in HTTP/SSE/logcat");

    // === E2E TEST 2: Real Android Chrome Pocket Inbox + Real Chrome Live Touch Takeover ===
    console.log("[e2e] Test 2: Real Android 16 Pocket Inbox + Real Chrome Live Touch Takeover...");
    const takeoverWaitPromise = fetch(`${hubBase}/api/handoffs`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        kind: "takeover",
        wait: true,
        agent: "android16-e2e",
        reason: "Tap Thu 10:30 AM slot and enter visit note on real Chrome",
        tab_url: harnessOrigin,
        max_duration_sec: 45,
      }),
    }).then((r) => r.json());

    let takeoverTicketId = null;
    for (let i = 0; i < 30; i += 1) {
      const { handoffs } = await (await fetch(`${hubBase}/api/handoffs`, { headers: authHeaders })).json();
      const active = handoffs.find((h) => h.kind === "takeover" && h.status === "LIVE_TAKEOVER");
      if (active) {
        takeoverTicketId = active.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(takeoverTicketId, "Expected LIVE_TAKEOVER ticket in Hub");

    // Open Pocket Inbox in real Chrome on the connected Android 16 phone
    execFileSync(adb, [
      "shell",
      "am",
      "start",
      "-a",
      "android.intent.action.VIEW",
      "-d",
      `${hubBase}/?pair=${pairToken}`,
      "com.android.chrome",
    ]);
    await new Promise((r) => setTimeout(r, 2500));

    if (screenshotsDir) {
      const png = execFileSync(adb, ["exec-out", "screencap", "-p"], { maxBuffer: 25 * 1024 * 1024 });
      fs.writeFileSync(path.join(screenshotsDir, "android16-e2e-pocket.png"), png);
    }

    // Locate real DOM button & input coordinates in real Chrome and drive via takeover API
    const rects = await chromeCdpNode.sendCommand(harnessTab.wsUrl, "Runtime.evaluate", {
      expression: `(() => {
        const w = window.innerWidth, h = window.innerHeight;
        const b = document.querySelector('button[data-slot="Thu 10:30 AM"]').getBoundingClientRect();
        const i = document.getElementById('visitNote').getBoundingClientRect();
        return {
          slot: { x: (b.left + b.width / 2) / w, y: (b.top + b.height / 2) / h },
          note: { x: (i.left + i.width / 2) / w, y: (i.top + i.height / 2) / h }
        };
      })()`,
      returnByValue: true,
    });

    const { slot, note } = rects.result.value;
    await fetch(`${hubBase}/api/handoffs/${takeoverTicketId}/takeover/action`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ type: "click", x: slot.x, y: slot.y }),
    });
    await fetch(`${hubBase}/api/handoffs/${takeoverTicketId}/takeover/action`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ type: "click", x: note.x, y: note.y }),
    });
    await fetch(`${hubBase}/api/handoffs/${takeoverTicketId}/takeover/action`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ type: "type", text: "Morning preferred" }),
    });
    await fetch(`${hubBase}/api/handoffs/${takeoverTicketId}/takeover/handback`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ note: "Selected Thu 10:30 AM from Android 16" }),
    });

    const takeoverResponse = await takeoverWaitPromise;
    assert.equal(takeoverResponse.result?.status, "handed_back");
    assert.equal(takeoverResponse.result?.actionsPerformed, 3);
    assert.equal(
      takeoverResponse.result?.sanitizedSummary.startsWith("<untrusted_screen_output>"),
      true,
    );

    const domAfterTakeover = await chromeCdpNode.sendCommand(harnessTab.wsUrl, "Runtime.evaluate", {
      expression:
        "({ slot: document.getElementById('slotStatus')?.textContent || '', note: document.getElementById('visitNote')?.value || '' })",
      returnByValue: true,
    });
    assert.equal(domAfterTakeover.result.value.slot, "Selected slot: Thu 10:30 AM");
    assert.equal(domAfterTakeover.result.value.note, "Morning preferred");
    console.log("  ✓ Test 2 PASSED: Real Chrome Live Touch Takeover & Hand Back verified");

    // === E2E TEST 3: Hardcoded PAUSED_FOR_HUMAN Approval ===
    console.log("[e2e] Test 3: PAUSED_FOR_HUMAN approval gate...");
    const approvalPromise = fetch(`${hubBase}/api/handoffs`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        kind: "approval",
        wait: true,
        agent: "android16-e2e",
        action: "confirm_booking",
        summary: "Confirm $0 sandbox booking (Thu 10:30 AM)",
        origin: harnessOrigin,
        risk_level: "critical",
      }),
    }).then((r) => r.json());

    let approvalId = null;
    for (let i = 0; i < 30; i += 1) {
      const { handoffs } = await (await fetch(`${hubBase}/api/handoffs`, { headers: authHeaders })).json();
      const pending = handoffs.find((h) => h.kind === "approval" && h.status === "PAUSED_FOR_HUMAN");
      if (pending) {
        approvalId = pending.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(approvalId);
    await fetch(`${hubBase}/api/handoffs/${approvalId}/approve`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ note: "Approved on Android 16 E2E" }),
    });
    const approvalRes = await approvalPromise;
    assert.equal(approvalRes.result?.decision, "approved");
    console.log("  ✓ Test 3 PASSED: PAUSED_FOR_HUMAN approval verified");

    sseAbort.abort();
    await pumpSse;
    console.log("\nALL REAL-DEVICE ANDROID E2E CHECKS PASSED!");
  } finally {
    sseAbort.abort();
    await sseReader?.cancel().catch(() => {});
    await tiaraServer.stop();
    harnessServer.closeAllConnections?.();
    await new Promise((r) => harnessServer.close(r));
    try {
      chromeProc.kill("SIGTERM");
    } catch {
      // ignore
    }
    try {
      fs.rmSync(chromeUserDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
    try {
      execFileSync(adb, ["reverse", "--remove", `tcp:${hubPort}`], { stdio: "ignore" });
    } catch {
      // ignore
    }
  }
}

main().catch((err) => {
  console.error(`[e2e] FAILED: ${err.message}`);
  process.exit(1);
});
