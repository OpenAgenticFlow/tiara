import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { inspectClaudeToolCall } from "../integrations/claude-code/pre-tool-use-hook.mjs";
import { runPlaywrightOpenTiaraDemo } from "../integrations/playwright-mcp/demo-playwright-opentiara.mjs";
import { bootHub } from "../src/cli.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.resolve(REPO_ROOT, "src/cli.mjs");
const HOOK_PATH = path.resolve(__dirname, "../integrations/claude-code/pre-tool-use-hook.mjs");
const PY_CLIENT_DIR = path.resolve(__dirname, "../integrations/browser-use");

function runHook(eventObj, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [HOOK_PATH], {
      env: { ...process.env, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stderr = "";
    child.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    child.on("close", (code) => resolve({ code, stderr }));
    child.stdin.end(JSON.stringify(eventObj));
  });
}

test("Claude Code PreToolUse hook allows benign tools, fail-closes when Hub offline, and gates destructive commands on PAUSED_FOR_HUMAN", async () => {
  assert.equal(inspectClaudeToolCall({ tool_name: "Read", tool_input: { file_path: "README.md" } }).requiresApproval, false);
  assert.equal(inspectClaudeToolCall({ tool_name: "Bash", tool_input: { command: "rm -rf /tmp/prod" } }).requiresApproval, true);
  assert.equal(inspectClaudeToolCall({ tool_name: "Bash", tool_input: { command: "git push --force origin main" } }).requiresApproval, true);

  const isoHome = path.join(os.tmpdir(), "nonexistent-opentiara-home");
  // 1. Benign tool exits 0 immediately even without Hub
  const benign = await runHook(
    { tool_name: "Bash", tool_input: { command: "ls -la" } },
    { HOME: isoHome, OPENTIARA_HOME: path.join(isoHome, ".opentiara"), OPENTIARA_HUB_URL: "", OPENTIARA_TOKEN: "", OPENTIARA_RUNTIME_PATH: "/nonexistent/runtime.json" },
  );
  assert.equal(benign.code, 0);

  // 2. Destructive tool with no Hub fails closed (exit 2)
  const offline = await runHook(
    { tool_name: "Bash", tool_input: { command: "rm -rf ./dist" } },
    { HOME: isoHome, OPENTIARA_HOME: path.join(isoHome, ".opentiara"), OPENTIARA_HUB_URL: "", OPENTIARA_TOKEN: "", OPENTIARA_RUNTIME_PATH: "/nonexistent/runtime.json" },
  );
  assert.equal(offline.code, 2);
  assert.equal(offline.stderr.includes("fail-closed"), true);

  // 3. Real loopback Hub: approve -> exit 0; reject -> exit 2
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
  const server = createTiaraServer({ orchestrator, handoffQueue, vault, chromeCdpNode, host: "127.0.0.1", port: 0 });
  const addr = await server.start();
  const hubUrl = `http://${addr.host}:${addr.port}`;

  try {
    // 3a. Approved flow
    const approveHookPromise = runHook(
      { tool_name: "Bash", tool_input: { command: "git push --force origin feature" } },
      { HOME: isoHome, OPENTIARA_HOME: path.join(isoHome, ".opentiara"), OPENTIARA_HUB_URL: hubUrl, OPENTIARA_TOKEN: server.token },
    );
    let ticket = null;
    for (let i = 0; i < 40; i += 1) {
      ticket = handoffQueue.listTickets().find((t) => t.status === "PAUSED_FOR_HUMAN");
      if (ticket) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(ticket, "Expected hook to create PAUSED_FOR_HUMAN ticket");
    await handoffQueue.approve(ticket.id, { note: "Approved in test" });
    const approvedRes = await approveHookPromise;
    assert.equal(approvedRes.code, 0);

    // 3b. Rejected flow
    const rejectHookPromise = runHook(
      { tool_name: "Bash", tool_input: { command: "terraform destroy -auto-approve" } },
      { HOME: isoHome, OPENTIARA_HOME: path.join(isoHome, ".opentiara"), OPENTIARA_HUB_URL: hubUrl, OPENTIARA_TOKEN: server.token },
    );
    let ticket2 = null;
    for (let i = 0; i < 40; i += 1) {
      ticket2 = handoffQueue.listTickets().find((t) => t.status === "PAUSED_FOR_HUMAN");
      if (ticket2) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(ticket2);
    handoffQueue.reject(ticket2.id, { note: "Rejected in test" });
    const rejectedRes = await rejectHookPromise;
    assert.equal(rejectedRes.code, 2);
  } finally {
    await server.stop();
  }
});

test("browser-use Python OpenTiaraClient integrates cleanly with live OpenTiara Hub", async (t) => {
  const pyCheck = spawnSync("python3", ["--version"], { encoding: "utf8" });
  if (pyCheck.status !== 0) {
    t.skip("python3 not available in this environment");
    return;
  }

  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
  const server = createTiaraServer({ orchestrator, handoffQueue, vault, chromeCdpNode, host: "127.0.0.1", port: 0 });
  const addr = await server.start();
  const hubUrl = `http://${addr.host}:${addr.port}`;

  try {
    const pyScript = `
import sys, json
sys.path.insert(0, ${JSON.stringify(PY_CLIENT_DIR)})
from opentiara_client import OpenTiaraClient
c = OpenTiaraClient(hub_url=${JSON.stringify(hubUrl)}, token=${JSON.stringify(server.token)})
st = c.status()
assert st["ok"] is True
res = c.request_approval("confirm_booking", "Python test booking", origin="https://py.example.com", wait=False)
assert res["ticket"]["status"] == "PAUSED_FOR_HUMAN"
print("PY_OK")
`;
    const run = await new Promise((resolve) => {
      const child = spawn("python3", ["-c", pyScript], { stdio: ["ignore", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => {
        stdout += d.toString("utf8");
      });
      child.stderr.on("data", (d) => {
        stderr += d.toString("utf8");
      });
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    });
    assert.equal(run.status, 0, `Python client test failed: ${run.stderr}`);
    assert.equal(run.stdout.trim(), "PY_OK");
  } finally {
    await server.stop();
  }
});

function createMockPlaywrightCdpServer() {
  const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  const encodeText = (text) => {
    const payload = Buffer.from(text, "utf8");
    if (payload.length < 126) return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
    const header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(payload.length, 2);
    return Buffer.concat([header, payload]);
  };
  const decodeFrame = (buf) => {
    if (buf.length < 2) return null;
    const opcode = buf[0] & 0x0f;
    const masked = (buf[1] & 0x80) !== 0;
    let len = buf[1] & 0x7f;
    let offset = 2;
    if (len === 126) {
      if (buf.length < 4) return null;
      len = buf.readUInt16BE(2);
      offset = 4;
    }
    const maskOffset = offset;
    const dataOffset = masked ? maskOffset + 4 : maskOffset;
    const total = dataOffset + len;
    if (buf.length < total) return null;
    const out = Buffer.alloc(len);
    for (let i = 0; i < len; i += 1) {
      out[i] = masked ? buf[dataOffset + i] ^ buf[maskOffset + (i % 4)] : buf[dataOffset + i];
    }
    return { opcode, payload: out, consumed: total };
  };

  const server = http.createServer((req, res) => {
    const port = server.address().port;
    if (req.url === "/json/list" || req.url === "/json") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify([
          {
            id: "PW-TAB-1",
            type: "page",
            title: "OpenTiara Playwright Sandbox",
            url: "http://127.0.0.1:7743/",
            webSocketDebuggerUrl: `ws://127.0.0.1:${port}/devtools/page/PW-TAB-1`,
          },
        ]),
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket) => {
    const accept = crypto
      .createHash("sha1")
      .update(`${req.headers["sec-websocket-key"]}${WS_GUID}`)
      .digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const frame = decodeFrame(buf);
        if (!frame) break;
        buf = buf.subarray(frame.consumed);
        if (frame.opcode === 0x8) {
          socket.end();
          return;
        }
        if (frame.opcode !== 0x1) continue;
        const msg = JSON.parse(frame.payload.toString("utf8"));
        if (msg.method === "Page.captureScreenshot") {
          socket.write(encodeText(JSON.stringify({ id: msg.id, result: { data: "AAAA" } })));
        } else if (msg.method === "Runtime.evaluate") {
          const expr = String(msg.params?.expression || "");
          const value = expr.includes("location.origin")
            ? { injected: true }
            : "OpenTiara Playwright Sandbox";
          socket.write(encodeText(JSON.stringify({ id: msg.id, result: { result: { value } } })));
        }
      }
    });
  });

  return server;
}

async function getFreeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

test("Playwright MCP & Cursor mcp.example.json configs align with Blind CDP Proxy (9223) and pass zero-leak E2E smoke test", async () => {
  // 1. Validate both example mcp.json manifests
  for (const rel of [
    "integrations/playwright-mcp/mcp.example.json",
    "integrations/cursor/mcp.example.json",
  ]) {
    const cfg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, rel), "utf8"));
    assert.equal(cfg.mcpServers.opentiara.command, "npx");
    assert.deepEqual(cfg.mcpServers.opentiara.args, [
      "-y",
      "opentiara",
      "mcp",
      "--auto-connect",
      "--cdp-proxy-port",
      "9223",
    ]);
    assert.equal(cfg.mcpServers.playwright.command, "npx");
    assert.ok(cfg.mcpServers.playwright.args.includes("--cdp-endpoint"));
    assert.ok(cfg.mcpServers.playwright.args.includes("http://127.0.0.1:9223"));
  }

  // 2. Live E2E demo through BlindCdpProxy + OpenTiaraClient with 0 canary OTP bytes leaked
  const mockCdp = createMockPlaywrightCdpServer();
  await new Promise((resolve) => mockCdp.listen(0, "127.0.0.1", resolve));
  const mockCdpUrl = `http://127.0.0.1:${mockCdp.address().port}`;
  const hub = await bootHub({
    port: 0,
    cdpUrl: mockCdpUrl,
    cdpProxyPort: 0,
    persistRuntime: false,
    showQr: false,
    log: () => {},
  });

  const canaryOtp = "839104";
  const logs = [];
  try {
    const waitTicket = async (pred) => {
      for (let i = 0; i < 60; i += 1) {
        const found = hub.handoffQueue.listTickets().find(pred);
        if (found) return found;
        await new Promise((r) => setTimeout(r, 20));
      }
      throw new Error("Timed out waiting for ticket");
    };

    const result = await runPlaywrightOpenTiaraDemo({
      hubUrl: hub.localBaseUrl,
      token: hub.token,
      cdpProxyUrl: hub.cdpProxyUrl,
      origin: "http://127.0.0.1:7743",
      log: (line) => logs.push(String(line)),
      autoResolve: async (kind) => {
        if (kind === "takeover") {
          const t = await waitTicket((x) => x.kind === "takeover" && x.status === "LIVE_TAKEOVER");
          await hub.handoffQueue.handBack(t.id, { note: "Playwright smoke takeover done" });
        } else if (kind === "blind_otp") {
          const t = await waitTicket((x) => x.kind === "blind_otp" && x.status === "AWAITING_OTP");
          await fetch(`${hub.localBaseUrl}/api/otp/webhook`, {
            method: "POST",
            headers: {
              Authorization: `Bearer ${hub.token}`,
              "Content-Type": "application/json",
              "X-Tiara-Csrf": "1",
            },
            body: JSON.stringify({
              runId: t.id,
              origin: "http://127.0.0.1:7743",
              message: `Your code is ${canaryOtp}`,
              source: "playwright_smoke",
            }),
          });
        } else if (kind === "approval") {
          const t = await waitTicket((x) => x.kind === "approval" && x.status === "PAUSED_FOR_HUMAN");
          await hub.handoffQueue.approve(t.id, { note: "Playwright smoke approved" });
        }
      },
    });

    assert.equal(result.pageTitle, "OpenTiara Playwright Sandbox");
    assert.equal(result.cookiesBlocked, true);
    assert.equal(result.domCookieBlocked, true);
    assert.equal(result.takeover.result.status, "handed_back");
    assert.equal(result.otp.result.status, "injected");
    assert.equal(result.otp.result.masked, "••••••");
    assert.equal(result.approval.result.decision, "approved");

    const auditRes = await fetch(`${hub.localBaseUrl}/api/audit`, {
      headers: { Authorization: `Bearer ${hub.token}` },
    });
    const transcript = JSON.stringify({ result, logs, audit: await auditRes.text() });
    assert.equal(transcript.includes(canaryOtp), false, "Canary OTP leaked into agent/log/audit transcript!");
  } finally {
    await hub.stop();
    mockCdp.closeAllConnections?.();
    await new Promise((resolve) => mockCdp.close(resolve));
  }

  // 3. Verify `opentiara mcp --ephemeral --no-qr --cdp-proxy-port <port>` starts BlindCdpProxy & serves MCP stdio
  const mockCdp2 = createMockPlaywrightCdpServer();
  await new Promise((resolve) => mockCdp2.listen(0, "127.0.0.1", resolve));
  const proxyPort = await getFreeLoopbackPort();
  const child = spawn(
    process.execPath,
    [
      CLI_PATH,
      "mcp",
      "--ephemeral",
      "--no-qr",
      "--cdp-url",
      `http://127.0.0.1:${mockCdp2.address().port}`,
      "--cdp-proxy-port",
      String(proxyPort),
    ],
    {
      env: { ...process.env, OPENTIARA_RUNTIME_PATH: path.join(REPO_ROOT, ".nonexistent-runtime-test.json") },
      stdio: ["pipe", "pipe", "pipe"],
    },
  );

  try {
    let stdoutBuf = "";
    const responses = [];
    child.stdout.on("data", (d) => {
      stdoutBuf += d.toString("utf8");
      const lines = stdoutBuf.split("\n");
      stdoutBuf = lines.pop() ?? "";
      for (const line of lines) {
        if (line.trim()) responses.push(JSON.parse(line));
      }
    });

    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })}\n`);
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "tiara_status", arguments: {} } })}\n`,
    );

    for (let i = 0; i < 60 && responses.length < 2; i += 1) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.equal(responses.length >= 2, true, "Expected MCP initialize + tiara_status responses");
    assert.equal(responses[0].id, 1);
    assert.equal(responses[1].id, 2);

    const proxyTabsRes = await fetch(`http://127.0.0.1:${proxyPort}/json/list`, {
      signal: AbortSignal.timeout(3000),
    });
    assert.equal(proxyTabsRes.status, 200);
    const proxyTabs = await proxyTabsRes.json();
    assert.equal(proxyTabs.length, 1);
    assert.ok(proxyTabs[0].webSocketDebuggerUrl.startsWith(`ws://127.0.0.1:${proxyPort}/devtools/`));
  } finally {
    child.kill("SIGTERM");
    mockCdp2.closeAllConnections?.();
    await new Promise((resolve) => mockCdp2.close(resolve));
  }
});
