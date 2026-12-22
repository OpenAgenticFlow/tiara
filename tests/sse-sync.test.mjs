import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

test("SSE /api/events sends proxy-safe no-buffering headers, retry directive, and snapshot; /api/status?light=1 syncs fast without CDP", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" });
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
  const baseUrl = `http://${addr.host}:${addr.port}`;
  const headers = {
    Authorization: `Bearer ${server.token}`,
    "Content-Type": "application/json",
  };

  const sseController = new AbortController();
  try {
    // 1. Verify SSE proxy-safe headers and initial retry + snapshot chunk
    const sseRes = await fetch(`${baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${server.token}` },
      signal: sseController.signal,
    });
    assert.equal(sseRes.status, 200);
    assert.equal(sseRes.headers.get("x-accel-buffering"), "no");
    const cc = String(sseRes.headers.get("cache-control") || "");
    assert.ok(cc.includes("no-cache"), `expected no-cache in Cache-Control, got: ${cc}`);
    assert.ok(cc.includes("no-transform"), `expected no-transform in Cache-Control, got: ${cc}`);

    const reader = sseRes.body.getReader();
    const firstChunk = await reader.read();
    const initialText = Buffer.from(firstChunk.value).toString("utf8");
    assert.ok(initialText.includes("retry: 2000"), "SSE stream should emit retry: 2000");
    assert.ok(initialText.includes("event: snapshot"), "SSE stream should emit initial snapshot");
    sseController.abort();

    // 2. Verify /api/status?light=1 returns fast lightweight state without CDP probe
    const lightBefore = await fetch(`${baseUrl}/api/status?light=1`, { headers });
    assert.equal(lightBefore.status, 200);
    const lightBeforeJson = await lightBefore.json();
    assert.equal(lightBeforeJson.ok, true);
    assert.deepEqual(lightBeforeJson.handoffs, []);
    assert.equal(lightBeforeJson.cdp, undefined);

    // 3. Create & approve ticket -> /api/status?light=1 reflects both states immediately
    const createRes = await fetch(`${baseUrl}/api/handoffs`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        kind: "approval",
        agent: "claude-code",
        action: "confirm_connection",
        summary: "SSE sync test approval",
      }),
    });
    assert.equal(createRes.status, 201);
    const { ticket } = await createRes.json();
    assert.equal(ticket.status, "PAUSED_FOR_HUMAN");

    const lightPending = await (await fetch(`${baseUrl}/api/status?light=1`, { headers })).json();
    assert.equal(lightPending.handoffs.length, 1);
    assert.equal(lightPending.handoffs[0].status, "PAUSED_FOR_HUMAN");

    const approveRes = await fetch(`${baseUrl}/api/handoffs/${ticket.id}/approve`, {
      method: "POST",
      headers,
      body: JSON.stringify({}),
    });
    assert.equal(approveRes.status, 200);
    const approveJson = await approveRes.json();
    assert.equal(approveJson.ticket.status, "APPROVED");

    const lightApproved = await (await fetch(`${baseUrl}/api/status?light=1`, { headers })).json();
    assert.equal(lightApproved.handoffs[0].status, "APPROVED");
  } finally {
    sseController.abort();
    await server.stop();
  }
});

test("Service Worker and Pocket Inbox UI wire instant tiara:sync, visibility resync, and mobile header suffix", () => {
  const swText = fs.readFileSync(path.join(REPO_ROOT, "src/web/sw.js"), "utf8");
  assert.ok(swText.includes('type: "tiara:sync"'), "sw.js should broadcast tiara:sync");
  assert.ok(swText.includes("client.postMessage"), "sw.js should postMessage open windows");

  const htmlText = fs.readFileSync(path.join(REPO_ROOT, "src/web/index.html"), "utf8");
  assert.ok(htmlText.includes("function applyTicketUpdate"), "index.html should define applyTicketUpdate");
  assert.ok(htmlText.includes("async function syncLightweight"), "index.html should define syncLightweight");
  assert.ok(htmlText.includes("visibilitychange"), "index.html should resync on visibilitychange");
  assert.ok(htmlText.includes('event.data?.type === "tiara:sync"'), "index.html should listen for SW tiara:sync");
  assert.ok(htmlText.includes("brand-suffix"), "index.html should wrap mobile collapsible brand suffix");
});
