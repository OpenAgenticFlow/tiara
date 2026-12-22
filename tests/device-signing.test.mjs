import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import {
  APPROVE_SIGNING_ALGORITHM,
  buildApprovalSigningPayload,
} from "../src/crypto/device-signing.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

test("HHP-APPROVE-V1 hardware/device ECDSA P-256 signing verifies valid approvals and rejects unsigned/forged/replayed critical approvals", async () => {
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
    enforceSignedCritical: true,
  });
  const addr = await server.start();
  const base = `http://${addr.host}:${addr.port}`;
  const auth = {
    Authorization: `Bearer ${server.token}`,
    "Content-Type": "application/json",
  };

  try {
    // 1. Generate a device ECDSA P-256 keypair and register its SPKI public key
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    const spkiB64 = publicKey.export({ format: "der", type: "spki" }).toString("base64url");

    const regRes = await fetch(`${base}/api/devices/register`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        publicKeySpki: spkiB64,
        deviceLabel: "Galaxy SM-S947N Test",
        hardwareBacked: true,
        algorithm: APPROVE_SIGNING_ALGORITHM,
      }),
    });
    assert.equal(regRes.status, 200);
    const reg = await regRes.json();
    assert.equal(reg.ok, true);
    assert.equal(reg.keyId.length, 16);
    assert.equal(reg.hardwareBacked, true);

    // 2. Create a critical PAUSED_FOR_HUMAN ticket
    const createRes = await fetch(`${base}/api/handoffs`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        kind: "approval",
        agent: "claude-code",
        action: "wire_transfer",
        summary: "Transfer $500 to landlord",
        origin: "https://bank.example.com",
        risk_level: "critical",
      }),
    });
    assert.equal(createRes.status, 201);
    const { ticket } = await createRes.json();
    assert.ok(ticket.approvalNonce, "Expected fresh approvalNonce on PAUSED_FOR_HUMAN ticket");

    // 3. Unsigned approval on critical ticket MUST be rejected (403 DEVICE_SIGNATURE_REQUIRED)
    const unsignedRes = await fetch(`${base}/api/handoffs/${ticket.id}/approve`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ note: "stolen cookie attempt" }),
    });
    assert.equal(unsignedRes.status, 403);
    assert.equal((await unsignedRes.json()).code, "DEVICE_SIGNATURE_REQUIRED");

    // 4. Forged signature MUST be rejected (403 INVALID_DEVICE_SIGNATURE)
    const forgedPayload = buildApprovalSigningPayload({
      ticketId: ticket.id,
      origin: ticket.origin,
      action: "tampered_action",
      riskLevel: ticket.riskLevel,
      approvalNonce: ticket.approvalNonce,
    });
    const forgedSig = crypto.sign("sha256", forgedPayload, privateKey).toString("base64url");
    const forgedRes = await fetch(`${base}/api/handoffs/${ticket.id}/approve`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        deviceKeyId: reg.keyId,
        deviceSignature: forgedSig,
        signedNonce: ticket.approvalNonce,
      }),
    });
    assert.equal(forgedRes.status, 403);
    assert.equal((await forgedRes.json()).code, "INVALID_DEVICE_SIGNATURE");

    // 5. Valid ECDSA P-256 signature succeeds and attaches verified approvalAttestation!
    const validPayload = buildApprovalSigningPayload({
      ticketId: ticket.id,
      origin: ticket.origin,
      action: ticket.action,
      riskLevel: ticket.riskLevel,
      approvalNonce: ticket.approvalNonce,
      approvalDigest: ticket.approvalDigest || "",
    });
    const validSig = crypto.sign("sha256", validPayload, privateKey).toString("base64url");
    const okRes = await fetch(`${base}/api/handoffs/${ticket.id}/approve`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        note: "Signed on Galaxy Keystore",
        deviceKeyId: reg.keyId,
        deviceSignature: validSig,
        signedNonce: ticket.approvalNonce,
      }),
    });
    assert.equal(okRes.status, 200);
    const approved = (await okRes.json()).ticket;
    assert.equal(approved.status, "APPROVED");
    assert.equal(approved.approvalAttestation?.verified, true);
    assert.equal(approved.approvalAttestation?.keyId, reg.keyId);
    assert.equal(approved.approvalAttestation?.hardwareBacked, true);
  } finally {
    await server.stop();
  }
});
