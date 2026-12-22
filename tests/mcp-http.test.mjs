import assert from "node:assert/strict";
import test from "node:test";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { MCP_TOOLS } from "../src/mcp/stdio.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

test("Authenticated Streamable HTTP /mcp enforces Bearer auth, issues Mcp-Session-Id, lists 5 tools, and guarantees 0-byte OTP zero-leak", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
  const server = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
  });
  const addr = await server.start();
  const base = `http://${addr.host}:${addr.port}`;
  const authHeaders = {
    Authorization: `Bearer ${server.token}`,
    "Content-Type": "application/json",
  };

  try {
    // 1. Unauthenticated /mcp MUST be rejected (401)
    const unauth = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(unauth.status, 401);

    // 2. Authenticated initialize issues Mcp-Session-Id
    const initRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(initRes.status, 200);
    const sessionId = initRes.headers.get("mcp-session-id");
    assert.ok(sessionId, "Expected Mcp-Session-Id header on initialize");
    const initJson = await initRes.json();
    assert.equal(initJson.result.serverInfo.name, "opentiara");

    // 3. Notifications return 202 Accepted
    const notifRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { ...authHeaders, "Mcp-Session-Id": sessionId },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    assert.equal(notifRes.status, 202);

    // 4. tools/list returns all 5 HHP tools
    const listRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { ...authHeaders, "Mcp-Session-Id": sessionId },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    assert.equal(listRes.status, 200);
    const listJson = await listRes.json();
    assert.equal(listJson.result.tools.length, MCP_TOOLS.length);

    // 5. tools/call tiara_request_blind_otp over Streamable HTTP + zero-leak canary!
    const canaryOtp = "918273";
    const otpCallPromise = fetch(`${base}/mcp`, {
      method: "POST",
      headers: { ...authHeaders, "Mcp-Session-Id": sessionId },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "tiara_request_blind_otp",
          arguments: {
            agent: "docker-agent",
            origin: "https://docker.example.com",
            selector: 'input[name="otp"]',
          },
        },
      }),
    });

    // Wait for challenge to register, then deliver OTP webhook
    let challenge = null;
    for (let i = 0; i < 40; i += 1) {
      const list = vault.listActiveChallenges();
      if (list.length > 0) {
        challenge = list[0];
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(challenge);

    const whRes = await fetch(`${base}/api/otp/webhook`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        runId: challenge.runId,
        origin: "https://docker.example.com",
        message: `Your code is ${canaryOtp}`,
        source: "http_mcp_test",
      }),
    });
    assert.equal(whRes.status, 200);

    const otpRes = await otpCallPromise;
    assert.equal(otpRes.status, 200);
    const otpBodyText = await otpRes.text();
    assert.equal(otpBodyText.includes(canaryOtp), false, "Plaintext OTP leaked in Streamable HTTP /mcp response!");
    const otpPayload = JSON.parse(JSON.parse(otpBodyText).result.content[0].text);
    assert.equal(otpPayload.status, "injected");
    assert.equal(otpPayload.masked, "••••••");

    // 6. SSE framing when client sets Accept: text/event-stream
    const sseRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: {
        ...authHeaders,
        Accept: "text/event-stream",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "tiara_status", arguments: {} },
      }),
    });
    assert.equal(sseRes.status, 200);
    assert.equal((sseRes.headers.get("content-type") || "").includes("text/event-stream"), true);
    const sseText = await sseRes.text();
    assert.equal(sseText.includes("event: message"), true);
    const dataLine = sseText.split(/\r?\n/).find((l) => l.startsWith("data: "));
    assert.ok(dataLine, "Expected SSE data line");
    const sseRpc = JSON.parse(dataLine.slice(6));
    assert.equal(JSON.parse(sseRpc.result.content[0].text).ok, true);

    // 7. DELETE /mcp terminates session cleanly
    const delRes = await fetch(`${base}/mcp`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${server.token}`, "Mcp-Session-Id": sessionId },
    });
    assert.equal(delRes.status, 200);
  } finally {
    await server.stop();
  }
});
