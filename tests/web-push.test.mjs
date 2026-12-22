import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createChannelManager, createWebPushChannel } from "../channels/index.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import {
  buildVapidAuthorization,
  decryptWebPushPayload,
  encryptWebPushPayload,
  generateVapidKeypair,
  loadOrCreateVapidKeys,
  validatePushSubscription,
} from "../src/crypto/web-push.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

test("VAPID ES256 JWT signs & verifies and RFC 8291 aes128gcm encrypt/decrypt round-trips with zero plaintext leak", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-vapid-"));
  try {
    const vapidPath = path.join(tmpDir, "vapid.json");
    const keys1 = loadOrCreateVapidKeys({ filePath: vapidPath });
    const keys2 = loadOrCreateVapidKeys({ filePath: vapidPath });
    assert.equal(keys1.publicKeyBase64Url, keys2.publicKeyBase64Url);
    assert.equal(Buffer.from(keys1.publicKeyBase64Url, "base64url").length, 65);

    const endpoint = "https://fcm.googleapis.com/fcm/send/test-sub-123";
    const { authorization, jwt } = buildVapidAuthorization({ endpoint, vapidKeys: keys1 });
    assert.ok(authorization.startsWith("vapid t="));
    const [hdr, pay, sig] = jwt.split(".");
    const verified = crypto.verify(
      "sha256",
      Buffer.from(`${hdr}.${pay}`, "utf8"),
      { key: keys1.publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(sig, "base64url"),
    );
    assert.equal(verified, true);
    const claims = JSON.parse(Buffer.from(pay, "base64url").toString("utf8"));
    assert.equal(claims.aud, "https://fcm.googleapis.com");

    // RFC 8291 aes128gcm round-trip
    const uaEcdh = crypto.createECDH("prime256v1");
    uaEcdh.generateKeys();
    const p256dh = uaEcdh.getPublicKey().toString("base64url");
    const auth = crypto.randomBytes(16).toString("base64url");
    const plaintext = JSON.stringify({
      title: "OpenTiara · PAUSED_FOR_HUMAN",
      body: "Approve confirm_booking (0 B secret)",
    });

    const enc = encryptWebPushPayload(plaintext, { p256dh, auth });
    assert.equal(enc.contentEncoding, "aes128gcm");
    assert.equal(enc.body.toString("utf8").includes("confirm_booking"), false);

    const dec = decryptWebPushPayload(enc.body, { uaEcdh, auth });
    assert.equal(dec, plaintext);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("validatePushSubscription enforces HTTPS and valid P-256 / auth keys", () => {
  const uaEcdh = crypto.createECDH("prime256v1");
  uaEcdh.generateKeys();
  const validKeys = {
    p256dh: uaEcdh.getPublicKey().toString("base64url"),
    auth: crypto.randomBytes(16).toString("base64url"),
  };

  assert.throws(
    () => validatePushSubscription({ endpoint: "http://evil.example.com/push", keys: validKeys }),
    /MUST use HTTPS/,
  );
  assert.throws(
    () => validatePushSubscription({ endpoint: "https://user:pass@fcm.example.com/push", keys: validKeys }),
    /Embedded credentials/,
  );
  assert.throws(
    () => validatePushSubscription({ endpoint: "https://fcm.example.com/push", keys: { p256dh: "short", auth: validKeys.auth } }),
    /65-byte uncompressed P-256/,
  );
});

test("Web Push channel serves /sw.js, delivers encrypted RFC 8291 push on PAUSED_FOR_HUMAN with 0 secret leak, and prunes 410 subscriptions", async () => {
  const receivedPushes = [];
  let nextPushStatus = 201;

  const mockPushServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      receivedPushes.push({
        url: req.url,
        headers: req.headers,
        body: Buffer.concat(chunks),
      });
      res.writeHead(nextPushStatus);
      res.end();
    });
  });
  await new Promise((r) => mockPushServer.listen(0, "127.0.0.1", r));
  const pushPort = mockPushServer.address().port;

  const vapidKeys = generateVapidKeypair();
  const webPushChannel = createWebPushChannel({
    vapidKeys,
    allowLoopbackEndpointForTest: true,
  });

  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
  const channelManager = createChannelManager({ handoffQueue, channels: [webPushChannel] });
  channelManager.start();

  const server = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    webPushChannel,
    host: "127.0.0.1",
    port: 0,
  });
  const addr = await server.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;
  const authHeaders = {
    Authorization: `Bearer ${server.token}`,
    "Content-Type": "application/json",
  };

  try {
    // 1. /sw.js served cleanly with Service-Worker-Allowed: /
    const swRes = await fetch(`${baseUrl}/sw.js`);
    assert.equal(swRes.status, 200);
    assert.equal(swRes.headers.get("service-worker-allowed"), "/");
    const swText = await swRes.text();
    assert.ok(swText.includes("showNotification"));

    // 2. GET /api/push/vapid-key
    const keyRes = await fetch(`${baseUrl}/api/push/vapid-key`, { headers: authHeaders });
    assert.equal(keyRes.status, 200);
    const keyJson = await keyRes.json();
    assert.equal(keyJson.enabled, true);
    assert.equal(keyJson.publicKey, vapidKeys.publicKeyBase64Url);

    // 3. Subscribe mock browser push endpoint
    const uaEcdh = crypto.createECDH("prime256v1");
    uaEcdh.generateKeys();
    const p256dh = uaEcdh.getPublicKey().toString("base64url");
    const auth = crypto.randomBytes(16).toString("base64url");

    const subRes = await fetch(`${baseUrl}/api/push/subscribe`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        endpoint: `http://127.0.0.1:${pushPort}/push/device-1`,
        keys: { p256dh, auth },
      }),
    });
    assert.equal(subRes.status, 200);
    const subJson = await subRes.json();
    assert.equal(subJson.subscriptionCount, 1);

    // 4. Trigger PAUSED_FOR_HUMAN ticket -> encrypted push arrives
    const created = await handoffQueue.requestApproval({
      agent: "claude-code",
      action: "confirm_booking",
      summary: "Confirm Kyoto hotel rebooking",
      origin: "https://booking.example.com",
    });

    for (let i = 0; i < 30 && receivedPushes.length === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(receivedPushes.length, 1);
    const pushReq = receivedPushes[0];
    assert.equal(pushReq.headers["content-encoding"], "aes128gcm");
    assert.ok(String(pushReq.headers.authorization || "").startsWith("vapid t="));
    assert.equal(pushReq.body.toString("utf8").includes(server.token), false);

    const decrypted = JSON.parse(decryptWebPushPayload(pushReq.body, { uaEcdh, auth }));
    assert.equal(decrypted.status, "PAUSED_FOR_HUMAN");
    assert.equal(decrypted.ticketId, created.ticket.id);
    assert.equal(decrypted.url, `/#ticket=${created.ticket.id}`);
    assert.equal(JSON.stringify(decrypted).includes(server.token), false);

    // 5. 410 Gone prunes expired subscription automatically
    nextPushStatus = 410;
    const testRes = await fetch(`${baseUrl}/api/push/test`, {
      method: "POST",
      headers: authHeaders,
    });
    assert.equal(testRes.status, 200);
    const testJson = await testRes.json();
    assert.equal(testJson.pruned, 1);
    assert.equal(webPushChannel.count(), 0);
  } finally {
    await channelManager.stop();
    await server.stop();
    mockPushServer.closeAllConnections?.();
    await new Promise((r) => mockPushServer.close(r));
  }
});
