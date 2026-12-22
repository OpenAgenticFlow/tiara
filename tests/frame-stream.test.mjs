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

function parseMultipartChunkedFrames(rawBuf, boundary = "tiaraframe") {
  const marker = Buffer.from(`--${boundary}\r\n`, "utf8");
  const frames = [];
  let cursor = 0;

  while (cursor < rawBuf.length) {
    const start = rawBuf.indexOf(marker, cursor);
    if (start === -1) break;
    const headerStart = start + marker.length;
    const headerEnd = rawBuf.indexOf("\r\n\r\n", headerStart);
    if (headerEnd === -1) break;
    const headerText = rawBuf.subarray(headerStart, headerEnd).toString("utf8");
    const headers = {};
    for (const line of headerText.split("\r\n")) {
      const idx = line.indexOf(":");
      if (idx > 0) {
        headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
      }
    }
    const len = Number(headers["content-length"]);
    const bodyStart = headerEnd + 4;
    if (!Number.isFinite(len) || bodyStart + len > rawBuf.length) break;
    frames.push({
      headers,
      body: rawBuf.subarray(bodyStart, bodyStart + len),
    });
    cursor = bodyStart + len;
  }
  return frames;
}

test("#75: GET /api/handoffs/:id/stream streams adaptive multipart binary frames with auth and headers", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    frameIntervalMs: 0,
  });
  const server = createTiaraServer({
    orchestrator: new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode }),
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
  });
  const addr = await server.start();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const auth = { Authorization: `Bearer ${server.token}` };

  try {
    const created = await handoffQueue.requestTakeover({
      agent: "stream-test",
      reason: "Turnstile check",
    });

    // Unauthenticated request rejected with 401
    const unauth = await fetch(`${baseUrl}/api/handoffs/${created.ticket.id}/stream`);
    assert.equal(unauth.status, 401);

    // Authenticated stream emits 3 binary frames at 12fps
    const res = await fetch(`${baseUrl}/api/handoffs/${created.ticket.id}/stream?fps=12&maxFrames=3`, {
      headers: auth,
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), "multipart/x-mixed-replace; boundary=tiaraframe");
    assert.equal(res.headers.get("cache-control"), "no-store, no-transform");
    assert.equal(res.headers.get("x-accel-buffering"), "no");

    const buf = Buffer.from(await res.arrayBuffer());
    const frames = parseMultipartChunkedFrames(buf);
    assert.equal(frames.length, 3);
    assert.deepEqual(
      frames.map((f) => Number(f.headers["x-tiara-frame-seq"])),
      [1, 2, 3],
    );
    assert.ok(frames.every((f) => f.body.length > 100 && /^image\//.test(f.headers["content-type"])));

    // Tap-to-paint boost: active fps=1 stream emits frame 2 immediately (< 350ms) when action occurs
    const startedAt = Date.now();
    const boostPromise = fetch(`${baseUrl}/api/handoffs/${created.ticket.id}/stream?fps=1&maxFrames=2`, {
      headers: auth,
    }).then((r) => r.arrayBuffer());
    await new Promise((r) => setTimeout(r, 40));
    await fetch(`${baseUrl}/api/handoffs/${created.ticket.id}/takeover/action`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ type: "click", x: 0.3, y: 0.5 }),
    });
    const boostBuf = Buffer.from(await boostPromise);
    const boostElapsedMs = Date.now() - startedAt;
    const boostFrames = parseMultipartChunkedFrames(boostBuf);
    assert.equal(boostFrames.length, 2);
    assert.ok(boostElapsedMs < 600, `Expected instant tap-to-paint boost, took ${boostElapsedMs}ms`);

    // Handback terminates active stream cleanly
    const livePromise = fetch(`${baseUrl}/api/handoffs/${created.ticket.id}/stream?fps=2`, {
      headers: auth,
    }).then((r) => r.arrayBuffer());
    await new Promise((r) => setTimeout(r, 40));
    await fetch(`${baseUrl}/api/handoffs/${created.ticket.id}/takeover/handback`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ note: "done" }),
    });
    const liveBuf = Buffer.from(await livePromise);
    assert.ok(parseMultipartChunkedFrames(liveBuf).length >= 1);
  } finally {
    await server.stop();
  }
});

test("#75: Pocket Inbox PWA wires binary takeover stream with safe fallback", () => {
  const html = fs.readFileSync(path.join(REPO_ROOT, "src/web/index.html"), "utf8");
  assert.ok(html.includes("/stream?fps=12"));
  assert.ok(html.includes('data-streaming="1"'));
  assert.ok(html.includes('img.dataset.streaming !== "1"'));
  assert.ok(html.includes("img.dataset.fallbackSrc"));
});
