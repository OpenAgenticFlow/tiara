import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  createChannelManager,
  createDiscordChannel,
  createSlackChannel,
} from "../channels/index.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { parsePolicyObject } from "../src/core/policy.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

test("Slack & Discord team channels verify HMAC-SHA256 / Ed25519 signatures, approve tickets, reject forgeries, and leak 0 secrets", async () => {
  const receivedSlack = [];
  const receivedDiscord = [];

  const mockWebhookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (req.url === "/slack") receivedSlack.push(body);
      if (req.url === "/discord") receivedDiscord.push(body);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => mockWebhookServer.listen(0, "127.0.0.1", r));
  const hookPort = mockWebhookServer.address().port;

  // Generate real Ed25519 keypair for Discord Interaction verification
  const { publicKey: discordPubKey, privateKey: discordPrivKey } = crypto.generateKeyPairSync("ed25519");
  const spkiDer = discordPubKey.export({ type: "spki", format: "der" });
  const discordPubHex = spkiDer.subarray(spkiDer.length - 32).toString("hex");
  const slackSigningSecret = "slack-test-signing-secret-xyz";

  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19242" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });

  const slackChannel = createSlackChannel({
    webhookUrl: `http://127.0.0.1:${hookPort}/slack`,
    signingSecret: slackSigningSecret,
    publicUrl: "https://tiara.example.ts.net",
    handoffQueue,
    allowLoopbackForTest: true,
  });
  const discordChannel = createDiscordChannel({
    webhookUrl: `http://127.0.0.1:${hookPort}/discord`,
    publicKeyHex: discordPubHex,
    publicUrl: "https://tiara.example.ts.net",
    handoffQueue,
    allowLoopbackForTest: true,
  });

  const channelManager = createChannelManager({
    handoffQueue,
    channels: [slackChannel, discordChannel],
  });
  channelManager.start();

  const server = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    slackChannel,
    discordChannel,
    host: "127.0.0.1",
    port: 0,
  });
  const addr = await server.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;

  try {
    // 1. Trigger PAUSED_FOR_HUMAN ticket -> both Slack & Discord receive zero-leak outbound cards
    const created1 = await handoffQueue.requestApproval({
      agent: "claude-code",
      action: "terraform_apply",
      summary: "Apply prod VPC change",
      origin: "https://console.cloud.example",
      riskLevel: "critical",
    });

    for (let i = 0; i < 30 && (receivedSlack.length === 0 || receivedDiscord.length === 0); i += 1) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(receivedSlack.length, 1);
    assert.equal(receivedDiscord.length, 1);
    assert.equal(JSON.stringify(receivedSlack[0]).includes(server.token), false);
    assert.equal(JSON.stringify(receivedDiscord[0]).includes(server.token), false);

    // 2. Slack inbound: valid signature approves ticket; forged & stale rejected (403)
    const nowSec = Math.floor(Date.now() / 1000);
    const slackPayload = `payload=${encodeURIComponent(
      JSON.stringify({
        user: { username: "alice" },
        actions: [{ action_id: `tiara_approve:${created1.ticket.id}` }],
      }),
    )}`;
    const validSlackSig = `v0=${crypto
      .createHmac("sha256", slackSigningSecret)
      .update(`v0:${nowSec}:${slackPayload}`, "utf8")
      .digest("hex")}`;

    const forgedSlack = await fetch(`${baseUrl}/api/channels/slack/action`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Slack-Request-Timestamp": String(nowSec),
        "X-Slack-Signature": "v0=deadbeef",
      },
      body: slackPayload,
    });
    assert.equal(forgedSlack.status, 403);

    const staleSlack = await fetch(`${baseUrl}/api/channels/slack/action`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Slack-Request-Timestamp": String(nowSec - 600),
        "X-Slack-Signature": validSlackSig,
      },
      body: slackPayload,
    });
    assert.equal(staleSlack.status, 403);

    const okSlack = await fetch(`${baseUrl}/api/channels/slack/action`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Slack-Request-Timestamp": String(nowSec),
        "X-Slack-Signature": validSlackSig,
      },
      body: slackPayload,
    });
    assert.equal(okSlack.status, 200);
    assert.equal(handoffQueue.getTicket(created1.ticket.id).status, "APPROVED");

    // 3. Discord inbound: Ed25519 PING -> { type: 1 }, MESSAGE_COMPONENT -> APPROVED, forged -> 401
    const signDiscord = (ts, bodyStr) =>
      crypto.sign(null, Buffer.from(`${ts}${bodyStr}`, "utf8"), discordPrivKey).toString("hex");

    const pingBody = JSON.stringify({ type: 1 });
    const pingRes = await fetch(`${baseUrl}/api/channels/discord/interactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Signature-Timestamp": String(nowSec),
        "X-Signature-Ed25519": signDiscord(nowSec, pingBody),
      },
      body: pingBody,
    });
    assert.equal(pingRes.status, 200);
    assert.deepEqual(await pingRes.json(), { type: 1 });

    const created2 = await handoffQueue.requestApproval({
      agent: "codex",
      action: "kubectl_delete",
      summary: "Delete staging namespace",
      riskLevel: "high",
    });
    const compBody = JSON.stringify({
      type: 3,
      user: { username: "bob" },
      data: { custom_id: `tiara:approve:${created2.ticket.id}` },
    });

    const forgedDiscord = await fetch(`${baseUrl}/api/channels/discord/interactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Signature-Timestamp": String(nowSec),
        "X-Signature-Ed25519": "00".repeat(64),
      },
      body: compBody,
    });
    assert.equal(forgedDiscord.status, 401);

    const okDiscord = await fetch(`${baseUrl}/api/channels/discord/interactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Signature-Timestamp": String(nowSec),
        "X-Signature-Ed25519": signDiscord(nowSec, compBody),
      },
      body: compBody,
    });
    assert.equal(okDiscord.status, 200);
    const discordJson = await okDiscord.json();
    assert.equal(discordJson.type, 7);
    assert.equal(handoffQueue.getTicket(created2.ticket.id).status, "APPROVED");
  } finally {
    await channelManager.stop();
    await server.stop();
    mockWebhookServer.closeAllConnections?.();
    await new Promise((r) => mockWebhookServer.close(r));
  }
});

test("Zero-dependency PyPI opentiara Python SDK passes full E2E unittest suite against live Hub", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19243" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    policy: parsePolicyObject({
      vault_bindings: {
        "keychain:github-totp": ["https://github.com"],
      },
    }),
    frameIntervalMs: 0,
    secretResolver: async () => ({ ok: true, secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", provider: "mock-vault" }),
  });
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

  try {
    const pyRes = await new Promise((resolve, reject) => {
      const child = spawn(
        "python3",
        ["-m", "unittest", "discover", "-s", path.join(REPO_ROOT, "sdk/python/tests"), "-v"],
        {
          env: {
            ...process.env,
            OPENTIARA_TEST_HUB_URL: baseUrl,
            OPENTIARA_TEST_TOKEN: server.token,
          },
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (c) => {
        stdout += c.toString("utf8");
      });
      child.stderr.on("data", (c) => {
        stderr += c.toString("utf8");
      });
      child.on("error", reject);
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    });
    assert.equal(pyRes.status, 0, `Python SDK unittest failed:\n${pyRes.stdout}\n${pyRes.stderr}`);
  } finally {
    await server.stop();
  }
});
