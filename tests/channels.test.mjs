import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  createChannelManager,
  createChannelsFromEnv,
  createNtfyChannel,
  createTelegramChannel,
} from "../channels/index.mjs";
import { bootHub } from "../src/cli.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { loadWorkflowsFromDir } from "../src/core/yaml.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKFLOWS_DIR = path.resolve(__dirname, "../workflows");

function makeTestQueue(secretResolver = null) {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver,
    frameIntervalMs: 0,
  });
  return { vault, simulatorNode, chromeCdpNode, handoffQueue };
}

test("ntfy channel validates URLs, publishes UTF-8 JSON (no ByteString header crash), deduplicates, and enforces zero-leak", async () => {
  assert.throws(
    () => createNtfyChannel({ serverUrl: "http://ntfy.sh", topic: "t1" }),
    (err) => err.code === "INSECURE_CHANNEL_URL",
  );

  // Spin up local HTTP mock ntfy server and use real Node global fetch()
  // to prove UTF-8/emoji strings in JSON body never trigger ByteString header errors.
  const receivedRequests = [];
  const mockNtfyServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      receivedRequests.push({
        method: req.method,
        url: req.url,
        headers: req.headers,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: "msg-1" }));
    });
  });

  await new Promise((resolve) => mockNtfyServer.listen(0, "127.0.0.1", resolve));
  const { port } = mockNtfyServer.address();

  try {
    const { handoffQueue, vault } = makeTestQueue();
    const ntfy = createNtfyChannel({
      serverUrl: `http://127.0.0.1:${port}`,
      topic: "opentiara-alerts",
      token: "ntfy-bearer-123",
      publicUrl: "https://hub.example.trycloudflare.com",
      callbackSecret: "ntfy-hmac-secret",
      handoffQueue,
    });

    const created = await handoffQueue.requestApproval({
      agent: "claude-code",
      action: "confirm_booking",
      summary: "Confirm Kyoto hotel • ¥42,000 ✅",
      origin: "https://booking.example.com",
      riskLevel: "critical",
    });

    const sendRes = await ntfy.notify(created.ticket);
    assert.equal(sendRes.sent, true);

    // Duplicate same-status notification is suppressed
    const dupRes = await ntfy.notify(created.ticket);
    assert.equal(dupRes.sent, false);
    assert.equal(dupRes.skipped, "duplicate");

    // Blind OTP alert must NEVER include OTP digits or pairToken
    const otpReq = await handoffQueue.requestBlindOtp({
      agent: "claude-code",
      origin: "https://booking.example.com",
      selector: "#otp",
    });
    await ntfy.notify(otpReq.ticket);
    await vault.deliverWebhook({
      runId: otpReq.ticket.id,
      origin: "https://booking.example.com",
      message: "Your code is 654321",
    });

    assert.equal(receivedRequests.length, 2);
    const first = receivedRequests[0];
    assert.equal(first.method, "POST");
    assert.equal(first.url, "/");
    assert.equal(first.headers.authorization, "Bearer ntfy-bearer-123");
    assert.equal(first.body.topic, "opentiara-alerts");
    assert.equal(first.body.click, `https://hub.example.trycloudflare.com/#ticket=${created.ticket.id}`);
    assert.equal(first.body.click.includes("pair="), false);
    assert.equal(first.body.actions.length, 2);
    assert.equal(first.body.actions[0].label, "✅ Approve");
    assert.equal(first.body.actions[1].label, "❌ Reject");
    assert.equal(
      first.body.actions[0].url,
      "https://hub.example.trycloudflare.com/api/channels/ntfy/action",
    );

    const allPayloads = JSON.stringify(receivedRequests);
    assert.equal(allPayloads.includes("654321"), false);
    assert.equal(allPayloads.includes("pair="), false);

    handoffQueue.killAll();
  } finally {
    await new Promise((resolve) => mockNtfyServer.close(resolve));
  }
});

test("server.mjs exempts POST /api/channels/ntfy/action from Bearer auth and enforces HMAC + replay + expiry", async () => {
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const { vault, simulatorNode, chromeCdpNode, handoffQueue } = makeTestQueue();
  const orchestrator = new TiaraOrchestrator({
    workflows,
    vault,
    simulatorNode,
    chromeCdpNode,
    stepDelayMs: 5,
  });

  // 1. Without ntfyChannel, /api/channels/ntfy/action returns 404 (not 401)
  const serverNoNtfy = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    token: "pair-token-secret",
  });
  const addrNo = await serverNoNtfy.start();
  try {
    const res404 = await fetch(`http://${addrNo.host}:${addrNo.port}/api/channels/ntfy/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(res404.status, 404);
  } finally {
    await serverNoNtfy.stop();
  }

  // 2. With ntfyChannel attached, signed callbacks succeed without Bearer token
  const ntfy = createNtfyChannel({
    topic: "opentiara-test",
    publicUrl: "https://hub.example.trycloudflare.com",
    callbackSecret: "super-hmac-secret",
    handoffQueue,
    maxSeenNonces: 3,
  });

  const serverObj = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    ntfyChannel: ntfy,
    host: "127.0.0.1",
    port: 0,
    token: "pair-token-secret",
  });
  const addr = await serverObj.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;

  try {
    // Generic /api/* remains protected
    const unauthStatus = await fetch(`${baseUrl}/api/status`);
    assert.equal(unauthStatus.status, 401);

    const approval = await handoffQueue.requestApproval({
      agent: "claude-code",
      action: "send_email",
      summary: "Send March budget report",
    });

    // Invalid signature -> 401
    const badSig = ntfy.signAction({ ticketId: approval.ticket.id, decision: "approve" });
    badSig.signature = "0".repeat(badSig.signature.length);
    const badSigRes = await fetch(`${baseUrl}/api/channels/ntfy/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(badSig),
    });
    assert.equal(badSigRes.status, 401);

    // Expired timestamp -> 403
    const expired = ntfy.signAction({
      ticketId: approval.ticket.id,
      decision: "approve",
      timestamp: Date.now() - 10 * 60_000,
    });
    const expRes = await fetch(`${baseUrl}/api/channels/ntfy/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(expired),
    });
    assert.equal(expRes.status, 403);

    // Valid signature -> 200 and settles wait()
    const valid = ntfy.signAction({ ticketId: approval.ticket.id, decision: "approve" });
    const okRes = await fetch(`${baseUrl}/api/channels/ntfy/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(valid),
    });
    assert.equal(okRes.status, 200);
    const waitResult = await approval.wait();
    assert.equal(waitResult.decision, "approved");

    // Replayed nonce -> 403
    const replayRes = await fetch(`${baseUrl}/api/channels/ntfy/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(valid),
    });
    assert.equal(replayRes.status, 403);
    const replayBody = await replayRes.json();
    assert.equal(replayBody.code, "NONCE_REPLAYED");
  } finally {
    await serverObj.stop();
  }
});

test("Telegram channel enforces allowedChatId, 64-byte callback_data cap, deterministic secret fallback, and AbortController stop()", async () => {
  const { handoffQueue } = makeTestQueue();
  const sentCalls = [];
  let abortedPollCount = 0;

  let resolvePollStarted;
  const pollStarted = new Promise((resolve) => {
    resolvePollStarted = resolve;
  });

  const mockFetch = async (url, opts) => {
    const method = url.split("/").pop();
    const body = JSON.parse(opts.body);
    sentCalls.push({ method, body });

    if (method === "getUpdates") {
      resolvePollStarted();
      return new Promise((_resolve, reject) => {
        if (opts.signal?.aborted) {
          abortedPollCount += 1;
          const err = new Error("Aborted");
          err.name = "AbortError";
          reject(err);
          return;
        }
        opts.signal?.addEventListener(
          "abort",
          () => {
            abortedPollCount += 1;
            const err = new Error("Aborted");
            err.name = "AbortError";
            reject(err);
          },
          { once: true },
        );
      });
    }

    return {
      ok: true,
      status: 200,
      json: async () => ({ ok: true, result: { message_id: 42 } }),
    };
  };

  // Omit callbackSecret to verify deterministic fallback from botToken
  const tg = createTelegramChannel({
    botToken: "123456:TEST_BOT_TOKEN",
    allowedChatId: "99887766",
    publicUrl: "https://hub.example.trycloudflare.com",
    fetchFn: mockFetch,
    handoffQueue,
  });

  const tgMirror = createTelegramChannel({
    botToken: "123456:TEST_BOT_TOKEN",
    allowedChatId: "99887766",
    fetchFn: mockFetch,
    handoffQueue,
  });

  // 1. 64-byte callback_data cap for both standard UUID and >100-char arbitrary ticket IDs
  const uuidCb = tg.buildCallbackData("a", "123e4567-e89b-12d3-a456-426614174000");
  assert.equal(Buffer.byteLength(uuidCb, "utf8") <= 64, true);

  const longId = `ticket-${"x".repeat(120)}`;
  const longCb = tg.buildCallbackData("r", longId);
  assert.equal(Buffer.byteLength(longCb, "utf8") <= 64, true);

  // Arbitrary <=45-byte ticketId containing ':' must verify cleanly without signature failure
  const colonTicket = await handoffQueue.requestApproval({
    agent: "claude-code",
    action: "checkout",
    summary: "Colon ID regression check",
  });
  const colonCb = tg.buildCallbackData("a", "urn:ticket:1");
  assert.equal(Buffer.byteLength(colonCb, "utf8") <= 64, true);
  const colonCheck = await tg.handleUpdate({
    update_id: 900,
    callback_query: {
      id: "cq-colon",
      from: { id: 99887766 },
      message: { chat: { id: 99887766 } },
      data: colonCb,
    },
  });
  assert.notEqual(colonCheck.reason, "INVALID_CALLBACK_SIGNATURE");
  handoffQueue.killTicket(colonTicket.ticket.id);

  // Deterministic fallback secret produces identical signature across instances for <=45-byte IDs
  assert.equal(tg.buildCallbackData("a", "short-id"), tgMirror.buildCallbackData("a", "short-id"));

  // 2. notify() sends inline buttons & deep link without pairToken or secrets
  const approval = await handoffQueue.requestApproval({
    agent: "claude-code",
    action: "checkout",
    summary: "Complete purchase",
    origin: "https://shop.example.com",
  });
  await tg.notify(approval.ticket);

  const sendMsgCall = sentCalls.find((c) => c.method === "sendMessage");
  assert.ok(sendMsgCall);
  assert.equal(sendMsgCall.body.chat_id, "99887766");
  const approveBtn = sendMsgCall.body.reply_markup.inline_keyboard[0][0];
  const rejectBtn = sendMsgCall.body.reply_markup.inline_keyboard[0][1];
  const linkBtn = sendMsgCall.body.reply_markup.inline_keyboard[1][0];
  assert.equal(Buffer.byteLength(approveBtn.callback_data, "utf8") <= 64, true);
  assert.equal(Buffer.byteLength(rejectBtn.callback_data, "utf8") <= 64, true);
  assert.equal(linkBtn.url, `https://hub.example.trycloudflare.com/#ticket=${approval.ticket.id}`);
  assert.equal(linkBtn.url.includes("pair="), false);

  // 3. Unauthorized chat ID is strictly rejected/ignored without modifying ticket
  const unauthRes = await tg.handleUpdate({
    update_id: 1,
    callback_query: {
      id: "cq-unauth",
      from: { id: 11111111 },
      message: { chat: { id: 11111111 } },
      data: approveBtn.callback_data,
    },
  });
  assert.equal(unauthRes.ok, false);
  assert.equal(unauthRes.reason, "UNAUTHORIZED_CHAT");
  assert.equal(handoffQueue.getTicket(approval.ticket.id).status, "PAUSED_FOR_HUMAN");

  const unauthMsg = await tg.handleUpdate({
    update_id: 2,
    message: {
      chat: { id: 11111111 },
      text: `/approve ${approval.ticket.id}`,
    },
  });
  assert.equal(unauthMsg.ok, false);
  assert.equal(unauthMsg.reason, "UNAUTHORIZED_CHAT");

  // 4. Authorized chat callback approves ticket cleanly
  const authRes = await tg.handleUpdate({
    update_id: 3,
    callback_query: {
      id: "cq-auth",
      from: { id: 99887766 },
      message: { chat: { id: 99887766 } },
      data: approveBtn.callback_data,
    },
  });
  assert.equal(authRes.ok, true);
  assert.equal(authRes.decision, "approve");
  const settled = await approval.wait();
  assert.equal(settled.decision, "approved");

  // 5. Long-poll start() and AbortController clean stop()
  tg.start();
  await pollStarted;
  await tg.stop();
  assert.equal(abortedPollCount, 1);
  assert.equal(tg.isRunning(), false);
});

test("ChannelManager dispatches HandoffQueue updates with zero secret leakage across channels", async () => {
  const { handoffQueue } = makeTestQueue(async () => "KeychainSecret_DoNotLeak_99");
  const alerts = [];

  const mockChannel = {
    name: "mock-push",
    start() {},
    stop() {},
    async notify(ticket) {
      alerts.push(ticket);
    },
  };

  const manager = createChannelManager({
    handoffQueue,
    channels: [mockChannel],
  });
  manager.start();

  const fill = await handoffQueue.requestBlindFill({
    origin: "https://portal.resident.example",
    vaultRef: "portal/alice",
    selector: "#pw",
  });
  await handoffQueue.approve(fill.ticket.id);
  const fillResult = await fill.wait();
  assert.equal(fillResult.status, "filled");

  // Let microtask notification flush
  await new Promise((r) => setTimeout(r, 20));
  await manager.stop();

  assert.equal(alerts.length >= 1, true);
  assert.equal(JSON.stringify(alerts).includes("KeychainSecret_DoNotLeak_99"), false);
});

test("createChannelsFromEnv, bootHub lifecycle, and web UI #ticket= hash focus work cleanly", async () => {
  const { handoffQueue } = makeTestQueue();
  const manager = createChannelsFromEnv({
    handoffQueue,
    publicUrl: "https://hub.example.trycloudflare.com",
    callbackSecret: "env-secret",
    env: {
      OPENTIARA_NTFY_TOPIC: "env-topic",
      OPENTIARA_NTFY_URL: "https://ntfy.sh",
      OPENTIARA_TELEGRAM_BOT_TOKEN: "999:TOKEN",
      OPENTIARA_TELEGRAM_CHAT_ID: "424242",
    },
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, result: [] }),
    }),
  });
  assert.equal(manager.listChannels().length, 2);
  assert.equal(manager.getChannel("ntfy")?.topic, "env-topic");
  assert.equal(manager.getChannel("telegram")?.allowedChatId, "424242");
  await manager.stop();

  // bootHub starts with Keychain default resolver + imessageOtp and shuts down cleanly
  const hub = await bootHub({
    host: "127.0.0.1",
    port: 0,
    persistRuntime: false,
    showQr: false,
    imessageOtp: true,
    log: () => {},
    env: {},
  });
  try {
    assert.equal(hub.imessageProvider?.isActive(), true);
    const statusRes = await fetch(`${hub.localBaseUrl}/api/status`, {
      headers: { Authorization: `Bearer ${hub.token}` },
    });
    assert.equal(statusRes.status, 200);
  } finally {
    await hub.stop();
  }
  assert.equal(hub.imessageProvider?.isActive(), false);

  // Verify web UI includes #ticket= hash deep-link highlighting
  const webHtml = fs.readFileSync(path.resolve(__dirname, "../src/web/index.html"), "utf8");
  assert.equal(webHtml.includes("#ticket="), true);
  assert.equal(webHtml.includes("focused-ticket"), true);
});
