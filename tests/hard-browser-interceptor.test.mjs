import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { isOriginCritical, parsePolicyObject } from "../src/core/policy.mjs";
import { generateShellCompletion } from "../src/core/completions.mjs";
import {
  PROXY_ERROR_CODE,
  createMcpActionProxy,
  inspectMcpToolCall,
} from "../src/mcp/proxy.mjs";
import {
  BLIND_CDP_ERROR_CODE,
  BlindCdpFirewall,
  BlindCdpProxy,
} from "../src/nodes/cdp-proxy.mjs";
import { SimulatorNode } from "../src/nodes/simulator.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../src/cli.mjs");

function collectJsonLines(stream) {
  const lines = [];
  let buf = "";
  stream.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    const parts = buf.split("\n");
    buf = parts.pop() || "";
    for (const p of parts) {
      if (p.trim()) lines.push(JSON.parse(p));
    }
  });
  return lines;
}

async function waitFor(predicate, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error("Timed out waiting for condition");
}

function encodeClientWsTextFrame(text) {
  const payload = Buffer.from(text, "utf8");
  const mask = crypto.randomBytes(4);
  let header;
  if (payload.length < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x81;
    header[1] = 0x80 | payload.length;
  } else {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(payload.length, 2);
  }
  const masked = Buffer.from(payload);
  for (let i = 0; i < masked.length; i += 1) masked[i] ^= mask[i & 3];
  return Buffer.concat([header, mask, masked]);
}

function decodeServerWsFrames(buf) {
  const out = [];
  let off = 0;
  while (off + 2 <= buf.length) {
    const opcode = buf[off] & 0x0f;
    let len = buf[off + 1] & 0x7f;
    let cur = off + 2;
    if (len === 126) {
      if (cur + 2 > buf.length) break;
      len = buf.readUInt16BE(cur);
      cur += 2;
    }
    if (cur + len > buf.length) break;
    if (opcode === 0x1) {
      out.push(buf.subarray(cur, cur + len).toString("utf8"));
    }
    off = cur + len;
  }
  return { messages: out, remaining: buf.subarray(off) };
}

test("policy: hard_freeze_critical_origins & isOriginCritical", () => {
  const pDefault = parsePolicyObject({
    critical_origins: ["https://bank.example", "*.pay.example"],
    blocked_origins: ["https://evil.example"],
  });
  assert.equal(pDefault.hard_freeze_critical_origins, true);
  assert.equal(isOriginCritical(pDefault, "https://bank.example/transfer"), true);
  assert.equal(isOriginCritical(pDefault, "https://checkout.pay.example/confirm"), true);
  assert.equal(isOriginCritical(pDefault, "https://docs.example"), false);

  const pDisabled = parsePolicyObject({
    critical_origins: ["https://bank.example"],
    hard_freeze_critical_origins: false,
  });
  assert.equal(pDisabled.hard_freeze_critical_origins, false);
});

test("inspectMcpToolCall: blocked origin, homoglyph bypass, critical mutation, and benign allow", () => {
  const policy = parsePolicyObject({
    blocked_origins: ["https://evil.example"],
    critical_origins: ["https://bank.example"],
  });

  // 1. Blocked origin -> deny
  const blocked = inspectMcpToolCall({
    name: "navigate",
    args: { url: "https://evil.example/phish" },
    policy,
  });
  assert.equal(blocked.verdict, "deny");
  assert.equal(blocked.code, "TIARA_PROXY_POLICY_DENIED");

  // 2. Cyrillic homoglyph "pаy" (U+0430) -> require_approval
  const homoglyph = inspectMcpToolCall({
    name: "browser_click",
    args: { label: "p\u0430y now", url: "https://shop.example/cart" },
    policy,
  });
  assert.equal(homoglyph.verdict, "require_approval");
  assert.equal(homoglyph.riskLevel, "high");

  // 3. Critical origin interactive click -> require_approval (critical)
  const critClick = inspectMcpToolCall({
    name: "browser_click",
    args: { selector: "#confirm-btn", url: "https://bank.example/step2" },
    policy,
  });
  assert.equal(critClick.verdict, "require_approval");
  assert.equal(critClick.riskLevel, "critical");

  // 4. Critical origin press_key Enter -> require_approval; press_key ArrowDown -> allow
  const critEnter = inspectMcpToolCall({
    name: "press_key",
    args: { key: "Enter", url: "https://bank.example/step2" },
    policy,
  });
  assert.equal(critEnter.verdict, "require_approval");

  const critArrow = inspectMcpToolCall({
    name: "press_key",
    args: { key: "ArrowDown", url: "https://bank.example/step2" },
    policy,
  });
  assert.equal(critArrow.verdict, "allow");

  // 5. Benign read on normal origin -> allow
  const benign = inspectMcpToolCall({
    name: "read_page",
    args: { url: "https://docs.example/getting-started" },
    policy,
  });
  assert.equal(benign.verdict, "allow");
});

test("createMcpActionProxy: allow, approve, reject, deny, and hub-offline fail-closed", async () => {
  const policy = parsePolicyObject({
    blocked_origins: ["https://evil.example"],
    critical_origins: ["https://bank.example"],
  });

  const clientInput = new PassThrough();
  const clientOutput = new PassThrough();
  const upstreamInput = new PassThrough();
  const upstreamOutput = new PassThrough();
  const stderr = new PassThrough();

  const clientSeen = collectJsonLines(clientOutput);
  const upstreamSeen = collectJsonLines(upstreamOutput);

  let mode = "approve";
  const proxy = createMcpActionProxy({
    clientInput,
    clientOutput,
    upstreamInput,
    upstreamOutput,
    policy,
    stderr,
    requestApprovalFn: async () => {
      if (mode === "offline") throw new Error("Hub ECONNREFUSED");
      if (mode === "reject") return { decision: "rejected", ticketId: "t_rej" };
      return { decision: "approved", ticketId: "t_ok" };
    },
  });

  try {
    // Non-tools/call forwarded verbatim
    clientInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })}\n`);
    // Benign tool forwarded verbatim
    clientInput.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "snapshot", arguments: { url: "https://docs.example" } } })}\n`,
    );
    // Blocked origin denied locally
    clientInput.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "navigate", arguments: { url: "https://evil.example" } } })}\n`,
    );

    await waitFor(() => upstreamSeen.length >= 2 && clientSeen.length >= 1);
    assert.equal(clientSeen[0].id, 3);
    assert.equal(clientSeen[0].error.code, PROXY_ERROR_CODE);
    assert.match(clientSeen[0].error.message, /TIARA_PROXY_POLICY_DENIED/);

    // Approved call forwarded
    mode = "approve";
    clientInput.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "browser_click", arguments: { selector: "#ok", url: "https://bank.example/home" } } })}\n`,
    );
    await waitFor(() => upstreamSeen.some((m) => m.id === 4));

    // Rejected call blocked
    mode = "reject";
    clientInput.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "browser_click", arguments: { selector: "#ok", url: "https://bank.example/home" } } })}\n`,
    );
    await waitFor(() => clientSeen.some((m) => m.id === 5));
    assert.equal(upstreamSeen.some((m) => m.id === 5), false);
    assert.match(clientSeen.find((m) => m.id === 5).error.message, /TIARA_PROXY_APPROVAL_REJECTED/);

    // Hub offline fails closed
    mode = "offline";
    clientInput.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "browser_click", arguments: { selector: "#ok", url: "https://bank.example/home" } } })}\n`,
    );
    await waitFor(() => clientSeen.some((m) => m.id === 6));
    assert.equal(upstreamSeen.some((m) => m.id === 6), false);
    assert.match(clientSeen.find((m) => m.id === 6).error.message, /TIARA_PROXY_HUB_UNAVAILABLE/);

    // Upstream response passes through to client
    upstreamInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [] } })}\n`);
    await waitFor(() => clientSeen.some((m) => m.id === 1));
    assert.deepEqual(clientSeen.find((m) => m.id === 1).result, { tools: [] });
  } finally {
    proxy.stop();
  }
});

test("BlindCdpFirewall: freezes critical origins and allows only with execution pass", () => {
  const policy = parsePolicyObject({
    critical_origins: ["https://bank.example"],
  });
  const fw = new BlindCdpFirewall({ policy });

  // Normal origin unaffected
  assert.equal(
    fw.evaluateCommand(
      { method: "Input.dispatchMouseEvent", params: { type: "mousePressed" } },
      { targetOrigin: "https://docs.example" },
    ).allow,
    true,
  );

  // Critical origin: mouseMoved allowed, mousePressed/touchStart/Enter/JS click blocked
  assert.equal(
    fw.evaluateCommand(
      { method: "Input.dispatchMouseEvent", params: { type: "mouseMoved" } },
      { targetOrigin: "https://bank.example" },
    ).allow,
    true,
  );
  for (const cmd of [
    { method: "Input.dispatchMouseEvent", params: { type: "mousePressed" } },
    { method: "Input.dispatchMouseEvent", params: { type: "mouseReleased" } },
    { method: "Input.dispatchTouchEvent", params: { type: "touchStart" } },
    { method: "Input.dispatchKeyEvent", params: { type: "keyDown", key: "Enter" } },
    { method: "Input.dispatchKeyEvent", params: { type: "keyDown", windowsVirtualKeyCode: 32 } },
    { method: "Runtime.evaluate", params: { expression: "document.querySelector('#pay').click()" } },
    { method: "Runtime.callFunctionOn", params: { functionDeclaration: "function(){ this.submit(); }" } },
    { method: "Runtime.evaluate", params: { expression: "btn.dispatchEvent(new MouseEvent('click'))" } },
  ]) {
    const verdict = fw.evaluateCommand(cmd, { targetOrigin: "https://bank.example" });
    assert.equal(verdict.allow, false, `Expected ${cmd.method} to be frozen`);
    assert.equal(verdict.code, "TIARA_BLIND_CDP_FROZEN");
  }

  // Grant execution pass -> clicks allowed; revoke -> frozen again
  fw.grantExecutionPass("https://bank.example", 30_000);
  assert.equal(
    fw.evaluateCommand(
      { method: "Input.dispatchMouseEvent", params: { type: "mousePressed" } },
      { targetOrigin: "https://bank.example" },
    ).allow,
    true,
  );
  fw.revokeExecutionPass("https://bank.example");
  assert.equal(
    fw.evaluateCommand(
      { method: "Input.dispatchMouseEvent", params: { type: "mousePressed" } },
      { targetOrigin: "https://bank.example" },
    ).allow,
    false,
  );
});

test("BlindCdpProxy WS tracks target origin from /json/list & Page.navigate and integrates with HandoffQueue", async () => {
  const receivedUpstream = [];
  const upstreamServer = http.createServer((req, res) => {
    if (req.url === "/json/list") {
      const addr = upstreamServer.address();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify([
          {
            id: "TAB_1",
            url: "https://bank.example/checkout",
            webSocketDebuggerUrl: `ws://127.0.0.1:${addr.port}/devtools/page/TAB_1`,
          },
        ]),
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const upstreamSockets = new Set();
  upstreamServer.on("upgrade", (req, socket) => {
    upstreamSockets.add(socket);
    socket.on("error", () => {});
    socket.on("close", () => upstreamSockets.delete(socket));
    const key = req.headers["sec-websocket-key"];
    const accept = crypto
      .createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      // Masked client text frame decode
      while (buf.length >= 6) {
        const masked = Boolean(buf[1] & 0x80);
        const len = buf[1] & 0x7f;
        const headerLen = masked ? 6 : 2;
        if (buf.length < headerLen + len) break;
        const payload = Buffer.from(buf.subarray(headerLen, headerLen + len));
        if (masked) {
          const mask = buf.subarray(2, 6);
          for (let i = 0; i < payload.length; i += 1) payload[i] ^= mask[i & 3];
        }
        const msg = payload.toString("utf8");
        buf = buf.subarray(headerLen + len);
        try {
          const cmd = JSON.parse(msg);
          receivedUpstream.push(cmd);
          const reply = Buffer.from(JSON.stringify({ id: cmd.id, result: { ok: true } }));
          const hdr = Buffer.from([0x81, reply.length]);
          socket.write(Buffer.concat([hdr, reply]));
        } catch {
          // ignore
        }
      }
    });
  });

  await new Promise((r) => upstreamServer.listen(0, "127.0.0.1", r));
  const upstreamPort = upstreamServer.address().port;

  const policy = parsePolicyObject({ critical_origins: ["https://bank.example"] });
  const proxy = new BlindCdpProxy({
    upstreamCdpUrl: `http://127.0.0.1:${upstreamPort}`,
    port: 0,
    policy,
  });
  const proxyAddr = await proxy.start();

  const queue = new HandoffQueue({
    vault: new BlindOtpVault(),
    simulatorNode: new SimulatorNode(),
    chromeCdpNode: null,
    cdpProxy: proxy,
    policy,
  });

  let wsSock = null;
  try {
    // Prime #targetOrigins via /json/list
    const listRes = await fetch(`${proxyAddr.url}/json/list`);
    const list = await listRes.json();
    assert.equal(list.length, 1);

    // Connect raw WS to proxy
    const wsKey = crypto.randomBytes(16).toString("base64");
    wsSock = await new Promise((resolve, reject) => {
      const req = http.request({
        host: "127.0.0.1",
        port: proxyAddr.port,
        path: "/devtools/page/TAB_1",
        headers: {
          Connection: "Upgrade",
          Upgrade: "websocket",
          "Sec-WebSocket-Key": wsKey,
          "Sec-WebSocket-Version": "13",
        },
      });
      req.on("upgrade", (_res, socket) => resolve(socket));
      req.on("error", reject);
      req.end();
    });

    const responses = [];
    let rxBuf = Buffer.alloc(0);
    wsSock.on("data", (chunk) => {
      rxBuf = Buffer.concat([rxBuf, chunk]);
      const decoded = decodeServerWsFrames(rxBuf);
      rxBuf = Buffer.from(decoded.remaining);
      for (const m of decoded.messages) responses.push(JSON.parse(m));
    });

    // Frozen click blocked with TIARA_BLIND_CDP_FROZEN
    wsSock.write(
      encodeClientWsTextFrame(
        JSON.stringify({ id: 10, method: "Input.dispatchMouseEvent", params: { type: "mousePressed" } }),
      ),
    );
    await waitFor(() => responses.some((r) => r.id === 10));
    const blockedReply = responses.find((r) => r.id === 10);
    assert.equal(blockedReply.error.code, BLIND_CDP_ERROR_CODE);
    assert.match(blockedReply.error.message, /TIARA_BLIND_CDP_FROZEN/);
    assert.equal(receivedUpstream.length, 0);

    // Approval + verifyApprovedExecution grants execution pass -> click succeeds
    const { ticket, wait } = await queue.requestApproval({
      agent: "test-agent",
      action: "wire_transfer",
      summary: "Transfer $100 to test account",
      origin: "https://bank.example",
      riskLevel: "high",
      boundParams: { amount: 100 },
    });
    await queue.approve(ticket.id, { note: "looks good" });
    await wait();
    await queue.verifyApprovedExecution(ticket.id, {
      action: "wire_transfer",
      origin: "https://bank.example",
      params: { amount: 100 },
      leaseSec: 30,
    });

    wsSock.write(
      encodeClientWsTextFrame(
        JSON.stringify({ id: 11, method: "Input.dispatchMouseEvent", params: { type: "mousePressed" } }),
      ),
    );
    await waitFor(() => responses.some((r) => r.id === 11));
    assert.deepEqual(responses.find((r) => r.id === 11).result, { ok: true });
    assert.equal(receivedUpstream.length, 1);

    // After outcome committed, click is frozen again
    queue.recordExecutionOutcome(ticket.id, { status: "COMMITTED", externalRef: "tx_ws" });
    wsSock.write(
      encodeClientWsTextFrame(
        JSON.stringify({ id: 12, method: "Input.dispatchMouseEvent", params: { type: "mousePressed" } }),
      ),
    );
    await waitFor(() => responses.some((r) => r.id === 12));
    assert.match(responses.find((r) => r.id === 12).error.message, /TIARA_BLIND_CDP_FROZEN/);

    // Page.navigate to normal origin unfreezes interaction on that tab
    wsSock.write(
      encodeClientWsTextFrame(
        JSON.stringify({ id: 13, method: "Page.navigate", params: { url: "https://docs.example/help" } }),
      ),
    );
    await waitFor(() => responses.some((r) => r.id === 13));
    wsSock.write(
      encodeClientWsTextFrame(
        JSON.stringify({ id: 14, method: "Input.dispatchMouseEvent", params: { type: "mousePressed" } }),
      ),
    );
    await waitFor(() => responses.some((r) => r.id === 14));
    assert.deepEqual(responses.find((r) => r.id === 14).result, { ok: true });
  } finally {
    wsSock?.destroy();
    for (const s of upstreamSockets) s.destroy();
    await proxy.stop();
    upstreamServer.closeAllConnections?.();
    await new Promise((r) => upstreamServer.close(r));
  }
});

test("HandoffQueue lifecycle: grantExecutionPass on verify, revoke on outcome & killAll", async () => {
  const policy = parsePolicyObject({ critical_origins: ["https://bank.example"] });
  const fw = new BlindCdpFirewall({ policy });
  const proxy = new BlindCdpProxy({
    upstreamCdpUrl: "http://127.0.0.1:9222",
    port: 0,
    firewall: fw,
  });
  const queue = new HandoffQueue({
    vault: new BlindOtpVault(),
    simulatorNode: new SimulatorNode(),
    chromeCdpNode: null,
    cdpProxy: proxy,
    policy,
  });

  const { ticket, wait } = await queue.requestApproval({
    agent: "agent-a",
    action: "submit_transfer",
    summary: "Submit $42 transfer",
    origin: "https://bank.example",
    riskLevel: "high",
    boundParams: { amount: 42 },
  });
  assert.equal(proxy.hasActiveExecutionPass("https://bank.example"), false);

  await queue.approve(ticket.id, { note: "ok" });
  const result = await wait();
  assert.equal(result.decision, "approved");

  await queue.verifyApprovedExecution(ticket.id, {
    action: "submit_transfer",
    origin: "https://bank.example",
    params: { amount: 42 },
    leaseSec: 30,
  });
  assert.equal(proxy.hasActiveExecutionPass("https://bank.example"), true);

  queue.recordExecutionOutcome(ticket.id, { status: "COMMITTED", externalRef: "tx_1" });
  assert.equal(proxy.hasActiveExecutionPass("https://bank.example"), false);

  // killAll revokes all passes
  proxy.grantExecutionPass("https://bank.example", 60_000);
  assert.equal(proxy.hasActiveExecutionPass("https://bank.example"), true);
  queue.killAll();
  assert.equal(proxy.hasActiveExecutionPass("https://bank.example"), false);
});

test("CLI proxy fails cleanly without '--' and completion includes 'proxy'", async () => {
  await assert.rejects(
    execFileAsync(process.execPath, [CLI_PATH, "proxy"]),
    (err) => err.code === 1 && /Missing upstream MCP command/.test(err.stderr),
  );
  const zsh = generateShellCompletion("zsh");
  assert.match(zsh, /'proxy:/);

  // End-to-end spawn via CLI wrapping a tiny mock MCP server
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-proxy-cli-"));
  const mockServer = path.join(tmpDir, "mock-mcp.mjs");
  const policyFile = path.join(tmpDir, "policy.yaml");
  fs.writeFileSync(
    mockServer,
    `import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const msg = JSON.parse(line);
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { echo: msg.params?.name || msg.method } }) + "\\n");
});
`,
  );
  fs.writeFileSync(
    policyFile,
    JSON.stringify({ blocked_origins: ["https://evil.example"], critical_origins: ["https://bank.example"] }),
  );
  try {
    const child = execFile(process.execPath, [
      CLI_PATH,
      "proxy",
      "--policy",
      policyFile,
      "--",
      process.execPath,
      mockServer,
    ]);
    const out = collectJsonLines(child.stdout);
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "navigate", arguments: { url: "https://evil.example" } } })}\n`,
    );
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "snapshot", arguments: { url: "https://docs.example" } } })}\n`,
    );
    await waitFor(() => out.length >= 2);
    assert.equal(out.find((m) => m.id === 1).error.code, PROXY_ERROR_CODE);
    assert.equal(out.find((m) => m.id === 2).result.echo, "snapshot");
    child.stdin.end();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
