import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLog } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import {
  ChromeCdpNode,
  ExtensionBridgeNode,
  SimulatorNode,
  createNativeHostBridge,
  decodeNativeMessages,
  encodeNativeMessage,
} from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const FAKE_JPEG_DATA_URI =
  "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=";

test("#74: Live opentiara native-host bridge drives Zero-CDP Blind Fill, Takeover Stream & DOM re-check with 0 secret bytes on SSE", async () => {
  const vault = new BlindOtpVault();
  const auditLog = new AuditLog({ filePath: null });
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" });
  const extensionBridge = new ExtensionBridgeNode();

  const canarySecret = "ZERO_CDP_CANARY_SECRET_9911!";
  const secretResolver = async ({ vaultRef }) => {
    if (vaultRef === "shop.example.com/alice") {
      return { ok: true, secret: canarySecret, provider: "test_vault" };
    }
    return { ok: false, secret: null, code: "KEYCHAIN_ITEM_NOT_FOUND" };
  };

  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    extensionBridge,
    secretResolver,
    auditLog,
    frameIntervalMs: 0,
  });

  const server = createTiaraServer({
    orchestrator: new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode }),
    handoffQueue,
    vault,
    chromeCdpNode,
    extensionBridge,
    host: "127.0.0.1",
    port: 0,
  });

  const addr = await server.start();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const auth = { Authorization: `Bearer ${server.token}` };

  // Record every single SSE byte emitted on /api/events and /api/extension/bridge/events
  let publicSseTranscript = "";
  const pubSseAbort = new AbortController();
  const pubSseDone = fetch(`${baseUrl}/api/events`, {
    headers: auth,
    signal: pubSseAbort.signal,
  })
    .then(async (res) => {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        publicSseTranscript += decoder.decode(value, { stream: true });
      }
    })
    .catch(() => {});

  // Wire mock Chrome extension over real 4-byte LE Native Messaging stdio streams
  const extToHost = new PassThrough();
  const hostToExt = new PassThrough();
  const recordedActions = [];
  const injectedSecrets = [];
  let capturedFrames = 0;
  let extRemainder = Buffer.alloc(0);

  hostToExt.on("data", (chunk) => {
    const { messages, remainder } = decodeNativeMessages(Buffer.concat([extRemainder, chunk]));
    extRemainder = remainder;
    for (const msg of messages) {
      if (msg.type === "list_tabs") {
        extToHost.write(
          encodeNativeMessage({
            type: "list_tabs_result",
            requestId: msg.requestId,
            tabs: [
              {
                id: 77,
                title: "Logged-In Main Chrome Shop",
                url: "https://shop.example.com/checkout",
                origin: "https://shop.example.com",
              },
            ],
          }),
        );
      } else if (msg.type === "blind_inject") {
        injectedSecrets.push({ origin: msg.origin, selector: msg.selector, secret: msg.secret });
        extToHost.write(
          encodeNativeMessage({
            type: "blind_inject_result",
            requestId: msg.requestId,
            injected: msg.origin === "https://shop.example.com",
            reason: msg.origin === "https://shop.example.com" ? null : "DOM_ORIGIN_MISMATCH",
          }),
        );
      } else if (msg.type === "capture_frame") {
        capturedFrames += 1;
        extToHost.write(
          encodeNativeMessage({
            type: "capture_frame_result",
            requestId: msg.requestId,
            dataUri: FAKE_JPEG_DATA_URI,
          }),
        );
      } else if (msg.type === "takeover_action") {
        recordedActions.push(msg.action);
        extToHost.write(
          encodeNativeMessage({
            type: "takeover_action_result",
            requestId: msg.requestId,
            ok: true,
            label: `Mock extension ${msg.action.type}`,
          }),
        );
      } else if (msg.type === "read_dom_text") {
        extToHost.write(
          encodeNativeMessage({
            type: "read_dom_text_result",
            requestId: msg.requestId,
            found: true,
            originMismatch: false,
            forbidden: false,
            text: "$42.00",
          }),
        );
      } else if (msg.type === "read_summary") {
        extToHost.write(
          encodeNativeMessage({
            type: "read_summary_result",
            requestId: msg.requestId,
            title: "Order Review",
            origin: "https://shop.example.com",
            snippet: "Turnstile cleared via Zero-CDP Chrome Extension",
          }),
        );
      }
    }
  });

  const nativeBridge = createNativeHostBridge({
    stdin: extToHost,
    stdout: hostToExt,
    stderr: new PassThrough(),
    hubUrl: baseUrl,
    token: server.token,
  });
  nativeBridge.start();

  try {
    // Wait for bridge SSE connection
    const deadline = Date.now() + 3000;
    while (!extensionBridge.isConnected() && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(extensionBridge.isConnected(), true);

    const statusRes = await fetch(`${baseUrl}/api/status`, { headers: auth });
    const statusJson = await statusRes.json();
    assert.equal(statusJson.extensionBridge.connected, true);

    // 1. Zero-CDP Blind Fill (secret claimed once, 0 canary bytes on SSE or AuditLog)
    const fillReq = await handoffQueue.requestBlindFill({
      agent: "ext-test",
      origin: "https://shop.example.com",
      vaultRef: "shop.example.com/alice",
      selector: 'input[type="password"]',
    });
    assert.equal(fillReq.ticket.transport, "chrome-extension");
    assert.equal(fillReq.ticket.extensionTabId, 77);
    await handoffQueue.approve(fillReq.ticket.id);
    const fillOutcome = await fillReq.wait();
    assert.equal(fillOutcome.status, "filled");
    assert.equal(injectedSecrets.length, 1);
    assert.equal(injectedSecrets[0].secret, canarySecret);

    // Re-claiming a bogus/consumed claim fails with 404
    const badClaim = await fetch(`${baseUrl}/api/extension/bridge/claim`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json", "X-Tiara-Native-Bridge": "1" },
      body: JSON.stringify({ claimId: "already-consumed" }),
    });
    assert.equal(badClaim.status, 404);

    // 2. Zero-CDP Live Takeover + Binary Stream + click/drag/type + handback
    const takeoverReq = await handoffQueue.requestTakeover({
      agent: "ext-test",
      reason: "Clear Turnstile in main Chrome",
      tabUrl: "https://shop.example.com/checkout",
    });
    assert.equal(takeoverReq.ticket.transport, "chrome-extension");
    assert.equal(takeoverReq.ticket.extensionTabId, 77);

    const streamRes = await fetch(
      `${baseUrl}/api/handoffs/${takeoverReq.ticket.id}/stream?fps=12&maxFrames=2`,
      { headers: auth },
    );
    assert.equal(streamRes.status, 200);
    const streamBuf = Buffer.from(await streamRes.arrayBuffer());
    assert.ok(streamBuf.length > 100);
    assert.ok(capturedFrames >= 2);

    await handoffQueue.handleTakeoverAction(takeoverReq.ticket.id, { type: "click", x: 0.4, y: 0.5 });
    await handoffQueue.handleTakeoverAction(takeoverReq.ticket.id, {
      type: "drag",
      x1: 0.2,
      y1: 0.5,
      x2: 0.8,
      y2: 0.5,
    });
    await handoffQueue.handleTakeoverAction(takeoverReq.ticket.id, { type: "type", text: "ok" });
    assert.deepEqual(
      recordedActions.map((a) => a.type),
      ["click", "drag", "type"],
    );

    await handoffQueue.handBack(takeoverReq.ticket.id, { note: "cleared" });
    const takeoverResult = await takeoverReq.wait();
    assert.equal(takeoverResult.status, "handed_back");
    assert.ok(takeoverResult.sanitizedSummary.includes("Turnstile cleared"));

    // 3. Zero-CDP Live DOM Total Re-Check (#73)
    const approvalReq = await handoffQueue.requestApproval({
      action: "checkout",
      summary: "Pay $42",
      origin: "https://shop.example.com",
      boundParams: { amount: 42 },
    });
    await handoffQueue.approve(approvalReq.ticket.id);
    const verifyRes = await handoffQueue.verifyApprovedExecution(approvalReq.ticket.id, {
      action: "checkout",
      origin: "https://shop.example.com",
      params: { amount: 42 },
      domTotalSelector: "#total",
    });
    assert.equal(verifyRes.verified, true);
    assert.equal(verifyRes.liveDomAmount, 42);

    // Confirm 0 canary secret bytes leaked across SSE or AuditLog
    assert.equal(publicSseTranscript.includes(canarySecret), false);
    assert.equal(JSON.stringify(auditLog.list()).includes(canarySecret), false);
  } finally {
    nativeBridge.stop();
    pubSseAbort.abort();
    await pubSseDone;
    await server.stop();
  }
});

test("#74: extensions/chrome/background.js keeps minimal permissions and zero console.log", () => {
  const manifest = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "extensions/chrome/manifest.json"), "utf8"),
  );
  const bg = fs.readFileSync(path.join(REPO_ROOT, "extensions/chrome/background.js"), "utf8");
  assert.deepEqual(manifest.permissions, ["activeTab", "nativeMessaging", "scripting"]);
  assert.ok(!bg.includes("console.log("));
  assert.ok(bg.includes("captureVisibleTab"));
  assert.ok(bg.includes("takeover_action"));
  assert.ok(bg.includes("read_dom_text"));
  assert.ok(bg.includes("DOM_ORIGIN_MISMATCH"));
});
