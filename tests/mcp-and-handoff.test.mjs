import assert from "node:assert/strict";
import path from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { loadWorkflowsFromDir } from "../src/core/yaml.mjs";
import { MCP_TOOLS, createMcpBridge } from "../src/mcp/stdio.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { encodeQrMatrix, renderTerminalQr } from "../src/tunnel/qr.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKFLOWS_DIR = path.resolve(__dirname, "../workflows");

function createJsonRpcClient(input, output) {
  let buf = "";
  const pending = new Map();
  let rawStdout = "";

  output.on("data", (chunk) => {
    const str = chunk.toString("utf8");
    rawStdout += str;
    buf += str;
    let idx;
    while ((idx = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && pending.has(msg.id)) {
        const resolve = pending.get(msg.id);
        pending.delete(msg.id);
        resolve(msg);
      }
    }
  });

  return {
    send(msg) {
      return new Promise((resolve) => {
        if (msg.id !== undefined && msg.id !== null) {
          pending.set(msg.id, resolve);
        }
        input.write(`${JSON.stringify(msg)}\n`);
        if (msg.id === undefined || msg.id === null) {
          resolve(null);
        }
      });
    },
    getRawStdout() {
      return rawStdout;
    },
  };
}

test("QR encoder produces valid ISO-18004 matrices and terminal blocks for local and Cloudflare URLs", () => {
  const shortUrl = "http://127.0.0.1:7742/?pair=abc123";
  const shortQr = encodeQrMatrix(shortUrl);
  assert.equal(shortQr.size, 21 + 4 * (shortQr.version - 1));
  assert.equal(shortQr.modules[0][0], 1); // Top-left finder corner
  assert.equal(shortQr.modules[0][shortQr.size - 1], 1); // Top-right finder corner
  assert.equal(shortQr.modules[shortQr.size - 1][0], 1); // Bottom-left finder corner

  const cfUrl =
    "https://alpha-beta-gamma-delta.trycloudflare.com/?pair=1234567890abcdef1234567890abcdef";
  const cfQr = encodeQrMatrix(cfUrl);
  assert.equal(cfQr.version >= 4 && cfQr.version <= 10, true);
  assert.equal(cfQr.size, 21 + 4 * (cfQr.version - 1));
  assert.equal(cfQr.modules[3][3], 1); // Center of top-left finder

  const rendered = renderTerminalQr(cfUrl);
  assert.equal(rendered.length > 100, true);
  assert.equal(/[█▀▄ ]/.test(rendered), true);
});

test("ChromeCdpNode.injectBlindSecret atomically pins location.origin before modifying DOM", async () => {
  const node = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9222" });
  let capturedExpression = "";

  node.sendCommand = async (_wsUrl, method, params) => {
    assert.equal(method, "Runtime.evaluate");
    capturedExpression = params.expression;
    return {
      result: {
        value: { injected: false, reason: "DOM_ORIGIN_MISMATCH", selector: 'input[name="otp"]' },
      },
    };
  };

  const res = await node.injectBlindSecret(
    "ws://127.0.0.1:9222/devtools/page/1",
    'input[name="otp"]',
    "918273",
    "https://booking.example.com",
  );

  assert.equal(capturedExpression.includes("location.origin !== expectedOrigin"), true);
  assert.equal(res.injected, false);
  assert.equal(res.reason, "DOM_ORIGIN_MISMATCH");
  assert.equal(JSON.stringify(res).includes("918273"), false);
});

test("MCP stdio JSON-RPC 2.0 E2E enforces zero-leak blind OTP, takeover handback, approval, and pairing rate limit", async () => {
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const vault = new BlindOtpVault();
  let spySecret = null;
  const simulatorNode = new SimulatorNode({
    onBlindSecretForTest: async (payload) => {
      spySecret = payload;
    },
  });
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9222" });
  const orchestrator = new TiaraOrchestrator({
    workflows,
    vault,
    simulatorNode,
    chromeCdpNode,
    stepDelayMs: 5,
  });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    frameIntervalMs: 0,
  });

  const serverObj = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    token: "mcp-test-pair-token",
  });

  const addr = await serverObj.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;
  const authHeaders = {
    Authorization: `Bearer ${serverObj.token}`,
    "Content-Type": "application/json",
  };

  const input = new PassThrough();
  const output = new PassThrough();
  const rpc = createJsonRpcClient(input, output);

  const bridge = createMcpBridge({
    input,
    output,
    executeTool: async (name, args) => {
      if (name === "tiara_status") {
        const res = await fetch(`${baseUrl}/api/status`, { headers: authHeaders });
        return res.json();
      }
      const kindMap = {
        tiara_request_blind_otp: "blind_otp",
        tiara_request_blind_fill: "blind_fill",
        tiara_request_approval: "approval",
        tiara_request_takeover: "takeover",
      };
      const res = await fetch(`${baseUrl}/api/handoffs`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ kind: kindMap[name], wait: true, ...args }),
      });
      const data = await res.json();
      return data.result;
    },
  });
  bridge.start();

  const sseAbort = new AbortController();
  let sseBuffer = "";
  let sseReader = null;

  try {
    // Capture every SSE byte to prove zero canary OTP leakage
    const sseRes = await fetch(`${baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${serverObj.token}` },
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
        // closed on teardown
      }
    })();

    // 1. MCP initialize & tools/list
    const initRes = await rpc.send({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18" },
    });
    assert.equal(initRes.result.serverInfo.name, "opentiara");

    await rpc.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    const listRes = await rpc.send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    assert.equal(listRes.result.tools.length, MCP_TOOLS.length);
    const toolNames = listRes.result.tools.map((t) => t.name);
    assert.deepEqual(toolNames, [
      "tiara_request_blind_otp",
      "tiara_request_blind_fill",
      "tiara_request_blind_totp",
      "tiara_request_approval",
      "tiara_verify_execution",
      "tiara_record_outcome",
      "tiara_request_takeover",
      "tiara_status",
    ]);

    // Every tool declares explicit boolean MCP annotations (required by OpenAI directory / trust scanners)
    for (const tool of listRes.result.tools) {
      const ann = tool.annotations;
      assert.equal(typeof ann, "object", `${tool.name} must declare annotations`);
      for (const key of ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"]) {
        assert.equal(typeof ann[key], "boolean", `${tool.name} annotation ${key} must be boolean`);
      }
    }
    const toolByName = Object.fromEntries(listRes.result.tools.map((t) => [t.name, t]));
    assert.equal(toolByName.tiara_status.annotations.readOnlyHint, true);
    assert.equal(toolByName.tiara_request_blind_otp.annotations.readOnlyHint, false);
    assert.equal(toolByName.tiara_request_takeover.annotations.destructiveHint, true);
    assert.equal(toolByName.tiara_verify_execution.annotations.openWorldHint, false);

    // 2. MCP tiara_request_blind_otp + Zero-Leak Canary ("918273")
    const otpCallPromise = rpc.send({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "tiara_request_blind_otp",
        arguments: {
          agent: "claude-code",
          origin: "https://booking.example.com",
          selector: 'input[name="otp"]',
          service_hint: "Kyoto Hotel 2FA",
        },
      },
    });

    // Wait until ticket appears in /api/handoffs
    let otpTicket = null;
    for (let i = 0; i < 40; i += 1) {
      const res = await fetch(`${baseUrl}/api/handoffs`, { headers: authHeaders });
      const { handoffs } = await res.json();
      otpTicket = handoffs.find((h) => h.kind === "blind_otp" && h.status === "AWAITING_OTP");
      if (otpTicket) break;
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.ok(otpTicket, "Expected AWAITING_OTP ticket in handoff queue");

    const webhookRes = await fetch(`${baseUrl}/api/otp/webhook`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        runId: otpTicket.id,
        origin: "https://booking.example.com",
        message: "Kyoto Grand Hotel verification code is 918273",
        source: "ios_shortcut",
      }),
    });
    assert.equal(webhookRes.status, 200);
    const receipt = await webhookRes.json();
    assert.equal(receipt.masked, "••••••");
    assert.equal(JSON.stringify(receipt).includes("918273"), false);

    const otpRpcRes = await otpCallPromise;
    const otpToolPayload = JSON.parse(otpRpcRes.result.content[0].text);
    assert.equal(otpToolPayload.status, "injected");
    assert.equal(otpToolPayload.masked, "••••••");
    assert.deepEqual(spySecret, {
      selector: 'input[name="otp"]',
      origin: "https://booking.example.com",
      code: "918273",
    });

    // STRICT ZERO-LEAK PROOF: canary "918273" MUST appear 0 times everywhere
    const ticketAfter = await (
      await fetch(`${baseUrl}/api/handoffs/${otpTicket.id}`, { headers: authHeaders })
    ).json();
    assert.equal(JSON.stringify(ticketAfter).includes("918273"), false);
    assert.equal(rpc.getRawStdout().includes("918273"), false);
    assert.equal(sseBuffer.includes("918273"), false);

    // 3. MCP tiara_request_approval (PAUSED_FOR_HUMAN -> approve)
    const approvalPromise = rpc.send({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "tiara_request_approval",
        arguments: {
          agent: "claude-code",
          action: "confirm_booking",
          summary: "Confirm Kyoto stay Oct 20-23",
          risk_level: "critical",
        },
      },
    });

    let approvalTicket = null;
    for (let i = 0; i < 40; i += 1) {
      const { handoffs } = await (
        await fetch(`${baseUrl}/api/handoffs`, { headers: authHeaders })
      ).json();
      approvalTicket = handoffs.find(
        (h) => h.kind === "approval" && h.status === "PAUSED_FOR_HUMAN",
      );
      if (approvalTicket) break;
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.ok(approvalTicket);

    await fetch(`${baseUrl}/api/handoffs/${approvalTicket.id}/approve`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ note: "Looks good" }),
    });

    const approvalRpcRes = await approvalPromise;
    const approvalPayload = JSON.parse(approvalRpcRes.result.content[0].text);
    assert.equal(approvalPayload.decision, "approved");
    assert.equal(approvalPayload.note, "Looks good");

    // 4. MCP tiara_request_takeover (click, type, key, scroll -> handBack)
    const takeoverPromise = rpc.send({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "tiara_request_takeover",
        arguments: {
          agent: "browser-use",
          reason: "Select preferred clinic appointment slot",
        },
      },
    });

    let takeoverTicket = null;
    for (let i = 0; i < 40; i += 1) {
      const { handoffs } = await (
        await fetch(`${baseUrl}/api/handoffs`, { headers: authHeaders })
      ).json();
      takeoverTicket = handoffs.find(
        (h) => h.kind === "takeover" && h.status === "LIVE_TAKEOVER",
      );
      if (takeoverTicket) break;
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.ok(takeoverTicket);

    for (const action of [
      { type: "click", x: 0.35, y: 0.56 },
      { type: "type", text: "Morning preferred" },
      { type: "key", key: "Enter" },
      { type: "scroll", deltaY: 240 },
    ]) {
      const actRes = await fetch(`${baseUrl}/api/handoffs/${takeoverTicket.id}/takeover/action`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify(action),
      });
      assert.equal(actRes.status, 200);
    }

    const hbRes = await fetch(`${baseUrl}/api/handoffs/${takeoverTicket.id}/takeover/handback`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ note: "Picked Thu 10:30 AM" }),
    });
    assert.equal(hbRes.status, 200);

    const takeoverRpcRes = await takeoverPromise;
    const takeoverPayload = JSON.parse(takeoverRpcRes.result.content[0].text);
    assert.equal(takeoverPayload.status, "handed_back");
    assert.equal(takeoverPayload.actionsPerformed, 4);
    assert.equal(takeoverPayload.sanitizedSummary.startsWith("<untrusted_screen_output>"), true);

    // 5. Pairing brute-force rate limiter triggers 429 after 10 bad attempts
    let lastStatus = 0;
    for (let i = 0; i < 11; i += 1) {
      const badRes = await fetch(`${baseUrl}/auth/pair`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: "wrong-token" }),
      });
      lastStatus = badRes.status;
    }
    assert.equal(lastStatus, 429);

    sseAbort.abort();
    await pumpSse;
  } finally {
    bridge.stop();
    sseAbort.abort();
    await sseReader?.cancel().catch(() => {});
    await serverObj.stop();
  }
});
