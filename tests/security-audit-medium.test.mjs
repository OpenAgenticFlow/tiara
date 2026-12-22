import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { createDiscordChannel } from "../channels/discord-hitl/index.mjs";
import { createTelegramChannel } from "../channels/telegram-hitl/index.mjs";
import { inspectClaudeToolCall } from "../integrations/claude-code/pre-tool-use-hook.mjs";
import { AuditLog } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { DeviceKeyRegistry } from "../src/crypto/device-signing.mjs";
import { createMcpBridge } from "../src/mcp/stdio.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

test("#65: Unified hardware-signature policy across channels + Discord replay/timestamp + Telegram actor checks", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9" });
  const registry = new DeviceKeyRegistry();
  const { publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  registry.register({
    publicKeySpki: publicKey.export({ format: "der", type: "spki" }).toString("base64url"),
    deviceLabel: "Hardware Key",
    hardwareBacked: true,
  });

  const queue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode });
  queue.setApprovalSecurity({
    deviceKeyRegistry: registry,
    requireDeviceSignature: false,
    enforceSignedCritical: true,
  });

  const { ticket } = await queue.requestApproval({
    action: "wire_transfer",
    summary: "Critical wire",
    origin: "https://bank.example",
    riskLevel: "critical",
  });

  // Direct unsigned HandoffQueue.approve() (e.g. from Slack/Discord/Telegram) MUST be rejected
  await assert.rejects(
    () => queue.approve(ticket.id, { note: "Approved via Slack" }),
    (err) => err.code === "DEVICE_SIGNATURE_REQUIRED" && err.statusCode === 403,
  );

  // Discord stale timestamp & replay rejection
  const { publicKey: edPub, privateKey: edPriv } = crypto.generateKeyPairSync("ed25519");
  const spki = edPub.export({ format: "der", type: "spki" });
  const rawPubHex = spki.subarray(spki.length - 32).toString("hex");
  const discord = createDiscordChannel({ publicKeyHex: rawPubHex, handoffQueue: queue });

  const staleTs = String(Math.floor(Date.now() / 1000) - 900);
  const body = JSON.stringify({ id: "int-123", type: 3, data: { custom_id: `tiara:reject:${ticket.id}` } });
  const staleSig = crypto.sign(null, Buffer.from(`${staleTs}${body}`, "utf8"), edPriv).toString("hex");
  const staleRes = await discord.handleInteraction({
    rawBody: body,
    headers: { "x-signature-ed25519": staleSig, "x-signature-timestamp": staleTs },
  });
  assert.equal(staleRes.statusCode, 401);
  assert.equal(staleRes.body.code, "STALE_DISCORD_TIMESTAMP");

  const freshTs = String(Math.floor(Date.now() / 1000));
  const freshSig = crypto.sign(null, Buffer.from(`${freshTs}${body}`, "utf8"), edPriv).toString("hex");
  const firstRes = await discord.handleInteraction({
    rawBody: body,
    headers: { "x-signature-ed25519": freshSig, "x-signature-timestamp": freshTs },
  });
  assert.equal(firstRes.statusCode, 200);
  const replayRes = await discord.handleInteraction({
    rawBody: body,
    headers: { "x-signature-ed25519": freshSig, "x-signature-timestamp": freshTs },
  });
  assert.equal(replayRes.statusCode, 409);
  assert.equal(replayRes.body.code, "REPLAYED_INTERACTION");

  // Telegram allowedUserIds blocks unauthorized user in group chat
  const tg = createTelegramChannel({
    botToken: "123456:TESTTOKEN",
    allowedChatId: "-10012345",
    allowedUserIds: ["999001"],
    handoffQueue: queue,
    fetchFn: async () => ({ ok: true, json: async () => ({ ok: true, result: {} }) }),
  });
  const unauthMsg = await tg.handleUpdate({
    message: { chat: { id: "-10012345" }, from: { id: "888888" }, text: "/status" },
  });
  assert.equal(unauthMsg.reason, "UNAUTHORIZED_USER");
});

test("#66 & #67: One-time fragment pairing codes, strict CSRF header, CSP header, stdio cap & fail-closed hook", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9" });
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

  try {
    // 1. One-time pairing code works once and cannot be reused
    const otc = server.mintOneTimePairingCode();
    const pair1 = await fetch(`${base}/auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tiara-Csrf": "1" },
      body: JSON.stringify({ token: otc }),
    });
    assert.equal(pair1.status, 200);
    assert.ok(pair1.headers.get("content-security-policy")?.includes("frame-ancestors 'none'"));
    const cookie = (pair1.headers.get("set-cookie") || "").split(";")[0];

    const pair2 = await fetch(`${base}/auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tiara-Csrf": "1" },
      body: JSON.stringify({ token: otc }),
    });
    assert.equal(pair2.status, 401);

    // 2. Cookie mutation without Origin AND without X-Tiara-Csrf MUST be blocked (403 CSRF_HEADER_REQUIRED)
    const noCsrf = await fetch(`${base}/api/kill-all`, {
      method: "POST",
      headers: { Cookie: cookie, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(noCsrf.status, 403);
    assert.equal((await noCsrf.json()).code, "CSRF_HEADER_REQUIRED");

    // With X-Tiara-Csrf: 1 it succeeds
    const withCsrf = await fetch(`${base}/api/kill-all`, {
      method: "POST",
      headers: { Cookie: cookie, "Content-Type": "application/json", "X-Tiara-Csrf": "1" },
      body: "{}",
    });
    assert.equal(withCsrf.status, 200);
  } finally {
    await server.stop();
  }

  // 3. MCP stdio 1 MB line buffer cap returns -32600 without crashing
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const chunks = [];
  stdout.on("data", (c) => chunks.push(c.toString("utf8")));
  const bridge = createMcpBridge({
    executeTool: async () => ({ ok: true }),
    input: stdin,
    output: stdout,
  });
  bridge.start();
  stdin.write("x".repeat(1024 * 1024 + 64));
  await new Promise((r) => setTimeout(r, 20));
  const out = chunks.join("");
  assert.ok(out.includes("-32600"));
  bridge.stop();

  // 4. Claude Code hook normalizes full paths/long flags and fail-closes (exit 2) on invalid JSON
  assert.equal(
    inspectClaudeToolCall({ tool_name: "Bash", tool_input: { command: "/bin/rm --recursive --force /tmp/foo" } })
      .requiresApproval,
    true,
  );
  const hookPath = path.join(REPO_ROOT, "integrations/claude-code/pre-tool-use-hook.mjs");
  const badJsonRes = spawnSync(process.execPath, [hookPath], {
    input: "{not-valid-json",
    encoding: "utf8",
  });
  assert.equal(badJsonRes.status, 2);
});

test("#68: AuditLog anchored rollover verification & sensitive note redaction", () => {
  const log = new AuditLog({ filePath: null, maxEntries: 5 });
  for (let i = 0; i < 12; i += 1) {
    log.record({
      event: "approval_decided",
      ticketId: `t-${i}`,
      note: `Approved with Bearer supersecret123456 and password=mySecret99`,
    });
  }
  const verify = log.verify();
  assert.equal(verify.valid, true, `Expected anchored rollover verify valid, got: ${verify.reason}`);
  assert.equal(verify.count, 5);
  const serialized = log.exportJsonl();
  assert.equal(serialized.includes("supersecret123456"), false);
  assert.equal(serialized.includes("mySecret99"), false);
  assert.equal(serialized.includes("[REDACTED]"), true);
});
