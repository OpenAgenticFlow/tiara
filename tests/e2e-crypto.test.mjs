import assert from "node:assert/strict";
import test from "node:test";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import {
  E2E_CONTENT_TYPE,
  E2eReplayCache,
  createE2eKeypair,
  decryptEnvelope,
  encryptEnvelope,
} from "../src/crypto/e2e.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

test("tiara-e2e-v1 encrypt/decrypt round-trips and rejects tampered AAD, GCM tag, stale ts, and replay", () => {
  const kp = createE2eKeypair();
  const cache = new E2eReplayCache();
  const now = Date.now();
  const payload = { origin: "https://bank.example.com", message: "Your code is 492817" };

  const env = encryptEnvelope({
    hubPub: kp.pub,
    hubKeyId: kp.keyId,
    method: "POST",
    pathname: "/api/otp/webhook",
    payload,
    ts: now,
  });

  // Zero plaintext OTP on the wire!
  assert.equal(JSON.stringify(env).includes("492817"), false);
  assert.equal(JSON.stringify(env).includes("bank.example.com"), false);

  const decrypted = decryptEnvelope({
    keypair: kp,
    method: "POST",
    pathname: "/api/otp/webhook",
    envelope: env,
    replayCache: cache,
    nowMs: now,
  });
  assert.deepEqual(decrypted, payload);

  // Replay MUST be rejected
  assert.throws(
    () =>
      decryptEnvelope({
        keypair: kp,
        method: "POST",
        pathname: "/api/otp/webhook",
        envelope: env,
        replayCache: cache,
        nowMs: now,
      }),
    (err) => err.code === "E2E_REPLAY_DETECTED",
  );

  // Wrong pathname AAD MUST fail GCM auth
  const env2 = encryptEnvelope({
    hubPub: kp.pub,
    hubKeyId: kp.keyId,
    method: "POST",
    pathname: "/api/otp/webhook",
    payload,
    ts: now,
  });
  assert.throws(
    () =>
      decryptEnvelope({
        keypair: kp,
        method: "POST",
        pathname: "/api/handoffs/123/approve",
        envelope: env2,
        nowMs: now,
      }),
    (err) => err.code === "E2E_DECRYPT_FAILED",
  );

  // Tampered GCM tag MUST fail
  const tampered = { ...env2, tag: Buffer.alloc(16, 0xaa).toString("base64url") };
  assert.throws(
    () =>
      decryptEnvelope({
        keypair: kp,
        method: "POST",
        pathname: "/api/otp/webhook",
        envelope: tampered,
        nowMs: now,
      }),
    (err) => err.code === "E2E_DECRYPT_FAILED",
  );

  // Stale timestamp (> 60s) MUST be rejected
  const stale = encryptEnvelope({
    hubPub: kp.pub,
    hubKeyId: kp.keyId,
    method: "POST",
    pathname: "/api/otp/webhook",
    payload,
    ts: now - 120_000,
  });
  assert.throws(
    () =>
      decryptEnvelope({
        keypair: kp,
        method: "POST",
        pathname: "/api/otp/webhook",
        envelope: stale,
        nowMs: now,
      }),
    (err) => err.code === "E2E_STALE_TIMESTAMP",
  );

  kp.zeroize();
});

test("Hub HTTP server enforces tiara-e2e-v1 decryption, anti-replay, requireE2e, and zero-knowledge wire payloads", async () => {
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
    requireE2e: true,
  });
  const addr = await server.start();
  const base = `http://${addr.host}:${addr.port}`;
  const auth = { Authorization: `Bearer ${server.token}` };

  try {
    // 1. Fetch Hub public key
    const pkRes = await fetch(`${base}/api/crypto/pubkey`, { headers: auth });
    assert.equal(pkRes.status, 200);
    const pk = await pkRes.json();
    assert.equal(pk.protocol, "tiara-e2e-v1");
    assert.equal(pk.curve, "P-256");
    assert.equal(pk.requireE2e, true);
    assert.equal(pk.keyId.length, 16);

    // 2. Register an OTP challenge via E2E-encrypted POST /api/handoffs
    const canaryOtp = "839204";
    const createPayload = {
      kind: "blind_otp",
      agent: "e2e-test-agent",
      origin: "https://secure.example.com",
      selector: 'input[name="otp"]',
    };
    // Plain JSON MUST be rejected with 426 when requireE2e=true
    const plainRes = await fetch(`${base}/api/handoffs`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify(createPayload),
    });
    assert.equal(plainRes.status, 426);

    const createEnv = encryptEnvelope({
      hubPub: pk.pub,
      hubKeyId: pk.keyId,
      method: "POST",
      pathname: "/api/handoffs",
      payload: createPayload,
    });
    const createdRes = await fetch(`${base}/api/handoffs`, {
      method: "POST",
      headers: { ...auth, "Content-Type": E2E_CONTENT_TYPE },
      body: JSON.stringify(createEnv),
    });
    assert.equal(createdRes.status, 201);
    const { ticket } = await createdRes.json();
    assert.equal(ticket.status, "AWAITING_OTP");

    // 3. Deliver OTP via E2E envelope — raw wire body has 0 bytes of canaryOtp
    const otpEnv = encryptEnvelope({
      hubPub: pk.pub,
      hubKeyId: pk.keyId,
      method: "POST",
      pathname: "/api/otp/webhook",
      payload: {
        runId: ticket.id,
        origin: "https://secure.example.com",
        message: `Verification code ${canaryOtp}`,
        source: "android_e2e_test",
      },
    });
    const rawWire = JSON.stringify(otpEnv);
    assert.equal(rawWire.includes(canaryOtp), false, "Plaintext OTP MUST NEVER appear on raw HTTP wire");

    const otpRes = await fetch(`${base}/api/otp/webhook`, {
      method: "POST",
      headers: { ...auth, "Content-Type": E2E_CONTENT_TYPE },
      body: rawWire,
    });
    assert.equal(otpRes.status, 200);
    const otpReceipt = await otpRes.json();
    assert.equal(otpReceipt.masked, "••••••");
    assert.equal(JSON.stringify(otpReceipt).includes(canaryOtp), false);

    // 4. Replaying the exact same E2E envelope MUST return 409 E2E_REPLAY_DETECTED
    const replayRes = await fetch(`${base}/api/otp/webhook`, {
      method: "POST",
      headers: { ...auth, "Content-Type": E2E_CONTENT_TYPE },
      body: rawWire,
    });
    assert.equal(replayRes.status, 409);
    const replayBody = await replayRes.json();
    assert.equal(replayBody.code, "E2E_REPLAY_DETECTED");
  } finally {
    await server.stop();
  }
});
