import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  createChannelManager,
  createNtfyChannel,
  createTelegramChannel,
} from "../channels/index.mjs";
import {
  createImessageOtpProvider,
  msToAppleNs,
} from "../providers/otp-imessage-macos/index.mjs";
import { createKeychainSecretResolver } from "../providers/vault-keychain-macos/index.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { loadWorkflowsFromDir } from "../src/core/yaml.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const WORKFLOWS_DIR = path.join(REPO_ROOT, "workflows");
const SQLITE3_BIN = "/usr/bin/sqlite3";

function createSpawnedMcpClient(child) {
  let stdoutBuf = "";
  let rawStdout = "";
  let rawStderr = "";
  const pending = new Map();

  child.stdout.on("data", (chunk) => {
    const str = chunk.toString("utf8");
    rawStdout += str;
    stdoutBuf += str;
    let nl;
    while ((nl = stdoutBuf.indexOf("\n")) !== -1) {
      const line = stdoutBuf.slice(0, nl).trim();
      stdoutBuf = stdoutBuf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && msg.id !== null && pending.has(msg.id)) {
        const { resolve } = pending.get(msg.id);
        pending.delete(msg.id);
        resolve(msg);
      }
    }
  });

  child.stderr.on("data", (chunk) => {
    rawStderr += chunk.toString("utf8");
  });

  return {
    send(msg, timeoutMs = 8000) {
      return new Promise((resolve, reject) => {
        const isReq = msg.id !== undefined && msg.id !== null;
        let timer = null;
        if (isReq) {
          timer = setTimeout(() => {
            pending.delete(msg.id);
            reject(new Error(`MCP request timed out for id=${msg.id} (${msg.method})`));
          }, timeoutMs);
          timer.unref?.();
          pending.set(msg.id, {
            resolve: (val) => {
              clearTimeout(timer);
              resolve(val);
            },
          });
        }
        child.stdin.write(`${JSON.stringify(msg)}\n`);
        if (!isReq) {
          resolve(null);
        }
      });
    },
    getRawStdout() {
      return rawStdout;
    },
    getRawStderr() {
      return rawStderr;
    },
  };
}

async function waitForTicket(baseUrl, token, predicate, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await fetch(`${baseUrl}/api/handoffs`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (res.ok) {
      const { handoffs } = await res.json();
      const found = handoffs.find(predicate);
      if (found) return found;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error("Timed out waiting for matching handoff ticket");
}

test("Acceptance 1: End-to-end spawned MCP stdout + SSE + HTTP zero-leak check for blind_otp and blind_fill", async () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-acc-mcp-"));
  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const vault = new BlindOtpVault();
  const injectedSecrets = [];
  const simulatorNode = new SimulatorNode({
    onBlindSecretForTest: async (payload) => {
      injectedSecrets.push(payload);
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

  const canaryOtp = "492817";
  const canarySms = `Kyoto Grand Hotel verification code is ${canaryOtp}`;
  const canaryVaultSecret = "Canary_Keychain_Secret_987!";

  // Use createKeychainSecretResolver with deterministic fallback for cross-platform acceptance testing
  const secretResolver = createKeychainSecretResolver({
    platform: "linux",
    fallbackResolver: async ({ vaultRef }) => {
      if (vaultRef === "booking.example.com/alice") {
        return { ok: true, secret: canaryVaultSecret, provider: "test_fallback" };
      }
      return { ok: false, secret: null, code: "KEYCHAIN_ITEM_NOT_FOUND" };
    },
  });

  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver,
    frameIntervalMs: 0,
  });

  const pairToken = "acc-test-pair-token-xyz";
  const tiaraServer = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    token: pairToken,
  });

  const sseAbort = new AbortController();
  let sseBuffer = "";
  let sseReader = null;
  let mcpChild = null;

  try {
    const addr = await tiaraServer.start();
    const baseUrl = `http://${addr.host}:${addr.port}`;
    const authHeaders = {
      Authorization: `Bearer ${pairToken}`,
      "Content-Type": "application/json",
    };

    // Write isolated runtime.json under tmpHome/.opentiara so `node src/cli.mjs mcp` attaches cleanly
    const runtimeDir = path.join(tmpHome, ".opentiara");
    fs.mkdirSync(runtimeDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      path.join(runtimeDir, "runtime.json"),
      JSON.stringify({ baseUrl, token: pairToken, pid: process.pid }),
      { mode: 0o600 },
    );

    // Connect SSE stream before driving MCP calls
    const sseRes = await fetch(`${baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${pairToken}` },
      signal: sseAbort.signal,
    });
    assert.equal(sseRes.status, 200);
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
        // Expected on abort/teardown
      }
    })();

    // Spawn real `node src/cli.mjs mcp` process over stdio pipes
    mcpChild = spawn(process.execPath, [path.join(REPO_ROOT, "src/cli.mjs"), "mcp", "--no-qr"], {
      cwd: REPO_ROOT,
      env: { ...process.env, HOME: tmpHome },
      stdio: ["pipe", "pipe", "pipe"],
    });
    const mcp = createSpawnedMcpClient(mcpChild);

    const initRes = await mcp.send({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18" },
    });
    assert.equal(initRes.result.serverInfo.name, "opentiara");
    await mcp.send({ jsonrpc: "2.0", method: "notifications/initialized" });

    const listRes = await mcp.send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const toolNames = listRes.result.tools.map((t) => t.name);
    assert.equal(toolNames.includes("tiara_request_blind_otp"), true);
    assert.equal(toolNames.includes("tiara_request_blind_fill"), true);

    // 1. Drive tiara_request_blind_otp over spawned MCP stdio
    const otpCallPromise = mcp.send({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "tiara_request_blind_otp",
        arguments: {
          agent: "acceptance-agent",
          origin: "https://booking.example.com",
          selector: 'input[name="otp"]',
          service_hint: "Kyoto Hotel 2FA",
        },
      },
    });

    const otpTicket = await waitForTicket(
      baseUrl,
      pairToken,
      (h) => h.kind === "blind_otp" && h.status === "AWAITING_OTP",
    );

    const webhookRes = await fetch(`${baseUrl}/api/otp/webhook`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        runId: otpTicket.id,
        origin: "https://booking.example.com",
        message: canarySms,
        source: "acceptance_test",
      }),
    });
    assert.equal(webhookRes.status, 200);
    const webhookBody = await webhookRes.json();
    assert.equal(webhookBody.masked, "••••••");

    const otpRpcRes = await otpCallPromise;
    const otpToolResult = JSON.parse(otpRpcRes.result.content[0].text);
    assert.equal(otpToolResult.status, "injected");
    assert.equal(otpToolResult.masked, "••••••");

    // 2. Drive tiara_request_blind_fill over spawned MCP stdio
    const fillCallPromise = mcp.send({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "tiara_request_blind_fill",
        arguments: {
          agent: "acceptance-agent",
          origin: "https://booking.example.com",
          vault_ref: "booking.example.com/alice",
          selector: 'input[type="password"]',
        },
      },
    });

    const fillTicket = await waitForTicket(
      baseUrl,
      pairToken,
      (h) => h.kind === "blind_fill" && h.status === "PAUSED_FOR_HUMAN",
    );

    const approveRes = await fetch(`${baseUrl}/api/handoffs/${fillTicket.id}/approve`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ note: "Approved in acceptance test" }),
    });
    assert.equal(approveRes.status, 200);
    const approveBody = await approveRes.json();

    const fillRpcRes = await fillCallPromise;
    const fillToolResult = JSON.parse(fillRpcRes.result.content[0].text);
    assert.equal(fillToolResult.status, "filled");
    assert.equal(fillToolResult.secretExposedToLlm, false);

    // Fetch final HTTP snapshots
    const statusRes = await fetch(`${baseUrl}/api/status`, { headers: authHeaders });
    const statusSnapshot = await statusRes.json();
    const handoffsRes = await fetch(`${baseUrl}/api/handoffs`, { headers: authHeaders });
    const handoffsSnapshot = await handoffsRes.json();

    // Confirm secrets actually reached SimulatorNode in-memory injection hook
    assert.deepEqual(injectedSecrets, [
      { selector: 'input[name="otp"]', origin: "https://booking.example.com", code: canaryOtp },
      { selector: 'input[type="password"]', origin: "https://booking.example.com", code: canaryVaultSecret },
    ]);

    // Verify every stdout line is valid JSON-RPC 2.0
    const stdoutLines = mcp
      .getRawStdout()
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    assert.equal(stdoutLines.length >= 4, true);
    for (const line of stdoutLines) {
      const parsed = JSON.parse(line);
      assert.equal(parsed.jsonrpc, "2.0");
    }

    // Zero-leak assertions across MCP stdout, stderr, SSE, HTTP responses, and state snapshots
    const auditSurfaces = {
      mcpStdout: mcp.getRawStdout(),
      mcpStderr: mcp.getRawStderr(),
      sseStream: sseBuffer,
      webhookBody: JSON.stringify(webhookBody),
      approveBody: JSON.stringify(approveBody),
      statusSnapshot: JSON.stringify(statusSnapshot),
      handoffsSnapshot: JSON.stringify(handoffsSnapshot),
    };

    for (const canary of [canaryOtp, canarySms, canaryVaultSecret]) {
      for (const [surface, content] of Object.entries(auditSurfaces)) {
        assert.equal(
          content.includes(canary),
          false,
          `Zero-leak violation: canary "${canary}" leaked into ${surface}`,
        );
      }
    }

    sseAbort.abort();
    await pumpSse;
  } finally {
    sseAbort.abort();
    await sseReader?.cancel().catch(() => {});
    if (mcpChild && mcpChild.exitCode === null) {
      mcpChild.stdin.end();
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          mcpChild.kill("SIGKILL");
          resolve();
        }, 1500);
        mcpChild.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    await tiaraServer.stop();
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test(
  "Acceptance 2: Real /usr/bin/sqlite3 chat.db fixture extracts only origin-scoped OTP with zero raw text/digit leakage",
  { skip: !fs.existsSync(SQLITE3_BIN) },
  async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-acc-sqlite-"));
    const dbPath = path.join(tmpDir, "chat.db");

    const staleOtp = "112233";
    const outgoingOtp = "445566";
    const unrelatedOtp = "839201";
    const targetOtp = "619482";

    try {
      const nowMs = Date.now();
      const staleNs = msToAppleNs(nowMs - 300_000);
      const freshNs = msToAppleNs(nowMs + 150);

      const schemaAndRows = [
        "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);",
        "CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT, date INTEGER, is_from_me INTEGER, handle_id INTEGER);",
        "INSERT INTO handle (ROWID, id) VALUES (1, '+15550199');",
        "INSERT INTO handle (ROWID, id) VALUES (2, 'AcmePortal');",
        `INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (1, 'AcmePortal verification code is ${staleOtp}', ${staleNs}, 0, 2);`,
        `INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (2, 'AcmePortal verification code is ${outgoingOtp}', ${freshNs}, 1, 2);`,
        `INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (3, 'OtherBank login code is ${unrelatedOtp}', ${freshNs}, 0, 1);`,
        `INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (4, 'AcmePortal welcome message with no code', ${freshNs}, 0, 2);`,
        `INSERT INTO message (ROWID, text, date, is_from_me, handle_id) VALUES (5, 'AcmePortal one-time security code: ${targetOtp}', ${freshNs}, 0, 2);`,
      ].join(" ");

      await execFileAsync(SQLITE3_BIN, [dbPath, schemaAndRows]);

      const vault = new BlindOtpVault();
      const injected = [];
      const simulatorNode = new SimulatorNode({
        onBlindSecretForTest: async (payload) => {
          injected.push(payload);
        },
      });
      const handoffQueue = new HandoffQueue({
        vault,
        simulatorNode,
        chromeCdpNode: new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9222" }),
        frameIntervalMs: 0,
      });

      const req = await handoffQueue.requestBlindOtp({
        agent: "acceptance-agent",
        origin: "https://acmeportal.example.com",
        selector: "#otp-code",
        serviceHint: "AcmePortal",
      });

      const logLines = [];
      const provider = createImessageOtpProvider({
        vault,
        handoffQueue,
        dbPath,
        platform: "darwin",
        logger: (msg) => logLines.push(String(msg)),
      });

      const pollResult = await provider.pollOnce();
      assert.equal(pollResult.active, true);
      assert.equal(pollResult.queried, true);
      assert.equal(pollResult.delivered.length, 1);
      assert.equal(pollResult.delivered[0].runId, req.ticket.id);
      assert.equal(pollResult.delivered[0].origin, "https://acmeportal.example.com");
      assert.equal(pollResult.delivered[0].masked, "••••••");

      const waitResult = await req.wait();
      assert.equal(waitResult.status, "injected");
      assert.equal(waitResult.masked, "••••••");
      assert.deepEqual(injected, [
        {
          selector: "#otp-code",
          origin: "https://acmeportal.example.com",
          code: targetOtp,
        },
      ]);

      // Subsequent poll skips when no active challenge remains
      const idlePoll = await provider.pollOnce();
      assert.deepEqual(idlePoll, { active: false, queried: false, delivered: [] });

      // Strictly verify raw SMS text, sender handle, and OTP digits never leak
      const serialized = JSON.stringify({
        pollResult,
        waitResult,
        status: provider.getStatus(),
        ticket: handoffQueue.getTicket(req.ticket.id),
        logLines,
      });
      for (const secretCanary of [
        staleOtp,
        outgoingOtp,
        unrelatedOtp,
        targetOtp,
        "one-time security code",
        "OtherBank",
        "+15550199",
      ]) {
        assert.equal(
          serialized.includes(secretCanary),
          false,
          `chat.db provider leaked "${secretCanary}"`,
        );
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  },
);

test("Acceptance 3: Channel auth (ntfy HMAC + replay) and zero-leak outbound ntfy & Telegram payloads", async () => {
  const ntfyRequests = [];
  const telegramRequests = [];

  const mockNtfy = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      ntfyRequests.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: "ntfy-msg-1" }));
    });
  });

  const mockTelegram = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      telegramRequests.push({
        url: req.url,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, result: { message_id: 101 } }));
    });
  });

  await Promise.all([
    new Promise((resolve) => mockNtfy.listen(0, "127.0.0.1", resolve)),
    new Promise((resolve) => mockTelegram.listen(0, "127.0.0.1", resolve)),
  ]);

  const ntfyPort = mockNtfy.address().port;
  const tgPort = mockTelegram.address().port;
  const pairToken = "channel-e2e-pair-token-secret";
  const callbackSecret = "acceptance-callback-hmac-secret";
  const publicUrl = "https://pocket.example.trycloudflare.com";

  const workflows = loadWorkflowsFromDir(WORKFLOWS_DIR);
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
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

  const ntfyChannel = createNtfyChannel({
    serverUrl: `http://127.0.0.1:${ntfyPort}`,
    topic: "opentiara-acceptance",
    publicUrl,
    callbackSecret,
    handoffQueue,
  });
  const telegramChannel = createTelegramChannel({
    botToken: "111222:TELEGRAM_TEST_TOKEN",
    allowedChatId: "77889900",
    apiBaseUrl: `http://127.0.0.1:${tgPort}`,
    publicUrl,
    callbackSecret,
    handoffQueue,
  });

  const channelManager = createChannelManager({
    handoffQueue,
    channels: [ntfyChannel, telegramChannel],
  });

  const serverObj = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    ntfyChannel,
    host: "127.0.0.1",
    port: 0,
    token: pairToken,
  });

  try {
    const addr = await serverObj.start();
    const baseUrl = `http://${addr.host}:${addr.port}`;
    channelManager.start();

    // 1. Enqueue PAUSED_FOR_HUMAN ticket -> triggers outbound ntfy & Telegram notifications
    const approvalReq = await handoffQueue.requestApproval({
      agent: "acceptance-agent",
      action: "confirm_booking",
      summary: "Confirm Kyoto Hotel modification ✅",
      origin: "https://booking.example.com",
      riskLevel: "critical",
    });

    // 2. Also enqueue an AWAITING_OTP ticket & deliver canary OTP "735194"
    const canaryOtp = "735194";
    const otpReq = await handoffQueue.requestBlindOtp({
      agent: "acceptance-agent",
      origin: "https://booking.example.com",
      selector: "#otp",
    });
    await vault.deliverWebhook({
      runId: otpReq.ticket.id,
      origin: "https://booking.example.com",
      message: `Your single-use verification code is ${canaryOtp}`,
    });

    // Allow async channel notifications to flush
    for (let i = 0; i < 40; i += 1) {
      if (ntfyRequests.length >= 2 && telegramRequests.length >= 2) break;
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(ntfyRequests.length >= 2, true);
    assert.equal(telegramRequests.length >= 2, true);

    // 3. Verify POST /api/channels/ntfy/action auth checks (no Bearer token needed; HMAC-protected)
    // Missing fields -> 400
    const missingRes = await fetch(`${baseUrl}/api/channels/ntfy/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticketId: approvalReq.ticket.id }),
    });
    assert.equal(missingRes.status, 400);

    // Invalid HMAC -> 401
    const badHmac = ntfyChannel.signAction({
      ticketId: approvalReq.ticket.id,
      decision: "approve",
    });
    badHmac.signature = "f".repeat(badHmac.signature.length);
    const badHmacRes = await fetch(`${baseUrl}/api/channels/ntfy/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(badHmac),
    });
    assert.equal(badHmacRes.status, 401);

    // Valid signed payload -> 200 and settles PAUSED_FOR_HUMAN ticket
    const validSigned = ntfyChannel.signAction({
      ticketId: approvalReq.ticket.id,
      decision: "approve",
    });
    const okRes = await fetch(`${baseUrl}/api/channels/ntfy/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(validSigned),
    });
    assert.equal(okRes.status, 200);
    const approvedWait = await approvalReq.wait();
    assert.equal(approvedWait.decision, "approved");

    // Replayed nonce -> 403
    const replayRes = await fetch(`${baseUrl}/api/channels/ntfy/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(validSigned),
    });
    assert.equal(replayRes.status, 403);

    // 4. Verify outbound ntfy & Telegram payloads NEVER leak OTP digits or pairToken
    const outboundDump = JSON.stringify({ ntfyRequests, telegramRequests });
    assert.equal(outboundDump.includes(canaryOtp), false);
    assert.equal(outboundDump.includes(pairToken), false);
    assert.equal(outboundDump.includes("pair="), false);
    assert.equal(outboundDump.includes(`#ticket=${approvalReq.ticket.id}`), true);
  } finally {
    await channelManager.stop();
    await serverObj.stop();
    await Promise.all([
      new Promise((resolve) => mockNtfy.close(resolve)),
      new Promise((resolve) => mockTelegram.close(resolve)),
    ]);
  }
});

test("Acceptance 4: Rust tiara-guard <100 LOC invariant and open-source Apache-2.0 / zero-dep hygiene", () => {
  const guardPath = path.join(REPO_ROOT, "tiara-rs/crates/tiara-guard/src/lib.rs");
  assert.equal(fs.existsSync(guardPath), true, "tiara-guard/src/lib.rs must exist");
  const guardSource = fs.readFileSync(guardPath, "utf8");
  const splitLineCount = guardSource.split("\n").length;
  const wcLineCount = guardSource.endsWith("\n")
    ? splitLineCount - 1
    : splitLineCount;
  assert.equal(splitLineCount < 100, true, `Expected split('\\n').length < 100, got ${splitLineCount}`);
  assert.equal(wcLineCount < 100, true, `Expected wc -l < 100, got ${wcLineCount}`);

  const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"));
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.license, "Apache-2.0");

  const licensePath = path.join(REPO_ROOT, "LICENSE");
  assert.equal(fs.existsSync(licensePath), true, "LICENSE file must exist");
  const licenseText = fs.readFileSync(licensePath, "utf8");
  assert.equal(licenseText.includes("Apache License"), true);
  assert.equal(licenseText.includes("Version 2.0, January 2004"), true);
});
