import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLog } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { RECEIPT_SCHEMA_VERSION, buildExecutionReceipt } from "../src/core/receipt.mjs";
import { buildApprovalSigningPayload } from "../src/crypto/device-signing.mjs";
import { SimulatorNode } from "../src/nodes/simulator.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_PATH = path.resolve(__dirname, "../src/web/index.html");

function makeDeviceKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  return {
    privateKey,
    publicKeySpki: spkiDer.toString("base64url"),
    keyId: crypto.createHash("sha256").update(spkiDer).digest("hex").slice(0, 16),
  };
}

test("buildExecutionReceipt redacts secret keys and preserves Before/Approved/After + auditRefs", () => {
  const receipt = buildExecutionReceipt(
    {
      id: "t_1",
      kind: "approval",
      agent: "claude-code",
      status: "APPROVED",
      action: "wire_transfer",
      origin: "https://bank.example",
      summary: "Transfer $50",
      boundParams: { amount: 50, apiSecret: "CANARY_SECRET_99", otpCode: "123456" },
      approvalDigest: "sha256:abc",
      decision: "approved",
      signedBy: "Pixel 10",
      approvedAt: "2026-12-23T01:00:00.000Z",
      executionState: "COMMITTED",
      durationMs: 420,
    },
    [
      { seq: 2, event: "approved", ticketId: "t_1", at: "t2", status: "APPROVED", decision: "approved", hash: "h2" },
      { seq: 1, event: "approval_requested", ticketId: "t_1", at: "t1", status: "PAUSED_FOR_HUMAN", decision: "", hash: "h1" },
      { seq: 3, event: "other", ticketId: "t_other", at: "t3", status: "OK", decision: "", hash: "h3" },
    ],
  );
  assert.equal(receipt.schema, RECEIPT_SCHEMA_VERSION);
  assert.equal(receipt.before.boundParams.amount, 50);
  assert.equal(receipt.before.boundParams.apiSecret, "[REDACTED]");
  assert.equal(receipt.before.boundParams.otpCode, "[REDACTED]");
  assert.equal(JSON.stringify(receipt).includes("CANARY_SECRET_99"), false);
  assert.equal(receipt.approved.signedBy, "Pixel 10");
  assert.equal(receipt.after.executionState, "COMMITTED");
  assert.deepEqual(
    receipt.after.auditRefs.map((r) => r.seq),
    [1, 2],
  );
});

test("HTTP GET /api/handoffs/:id/receipt & /api/receipts: full P-256 approved flow, DRIFT_BLOCKED & zero-leak", async () => {
  const canaryPassword = "CANARY_PW_RECEIPT_8811";
  const canaryOtp = "593817";
  const dev = makeDeviceKey();
  const sim = new SimulatorNode();
  const vault = new BlindOtpVault();
  const auditLog = new AuditLog({ filePath: null });
  const queue = new HandoffQueue({
    vault,
    simulatorNode: sim,
    chromeCdpNode: null,
    auditLog,
    secretResolver: async ({ vaultRef }) =>
      vaultRef === "shop.example/pw"
        ? { ok: true, secret: canaryPassword, provider: "test" }
        : { ok: false, secret: null, code: "NOT_FOUND" },
  });
  const server = createTiaraServer({
    orchestrator: new TiaraOrchestrator({ workflows: [], vault, simulatorNode: sim, chromeCdpNode: null }),
    handoffQueue: queue,
    vault,
    chromeCdpNode: null,
    host: "127.0.0.1",
    port: 0,
  });

  const addr = await server.start();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const headers = { Authorization: `Bearer ${server.token}`, "Content-Type": "application/json" };

  try {
    // 404 for unknown receipt
    const missRes = await fetch(`${baseUrl}/api/handoffs/nonexistent/receipt`, { headers });
    assert.equal(missRes.status, 404);

    // Register P-256 device key
    const reg = await fetch(`${baseUrl}/api/devices/register`, {
      method: "POST",
      headers,
      body: JSON.stringify({ publicKeySpki: dev.publicKeySpki, deviceLabel: "Galaxy Test", hardwareBacked: true }),
    });
    assert.equal(reg.status, 200);

    // 1. Full approval -> P-256 sign -> verify -> COMMITTED receipt
    sim.setPageStateFixture("https://bank.example", {
      pathname: "/wire",
      title: "Wire Confirm",
      heading: "Confirm",
      visibleAmounts: ["$125.00"],
      primaryButtons: ["Send Wire"],
      formActions: ["https://bank.example/wire"],
    });
    const req1 = await queue.requestApproval({
      agent: "claude-code",
      action: "wire_transfer",
      summary: "Wire $125",
      origin: "https://bank.example",
      boundParams: { amount: 125 },
    });
    const payload1 = buildApprovalSigningPayload({
      ticketId: req1.ticket.id,
      origin: req1.ticket.origin,
      action: req1.ticket.action,
      riskLevel: req1.ticket.riskLevel,
      approvalNonce: req1.ticket.approvalNonce,
      approvalDigest: req1.ticket.approvalDigest,
    });
    const sig1 = crypto.sign("sha256", payload1, dev.privateKey).toString("base64url");
    const appRes = await fetch(`${baseUrl}/api/handoffs/${req1.ticket.id}/approve`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        deviceKeyId: dev.keyId,
        deviceSignature: sig1,
        signedNonce: req1.ticket.approvalNonce,
        note: "verified on phone",
      }),
    });
    assert.equal(appRes.status, 200);
    await req1.wait();

    await queue.verifyApprovedExecution(req1.ticket.id, {
      action: "wire_transfer",
      origin: "https://bank.example",
      params: { amount: 125 },
    });
    queue.recordExecutionOutcome(req1.ticket.id, { status: "COMMITTED", externalRef: "tx_99" });

    const r1Res = await fetch(`${baseUrl}/api/handoffs/${req1.ticket.id}/receipt`, { headers });
    assert.equal(r1Res.status, 200);
    const { receipt: r1 } = await r1Res.json();
    assert.equal(r1.schema, RECEIPT_SCHEMA_VERSION);
    assert.equal(r1.before.action, "wire_transfer");
    assert.ok(r1.before.pageStateDigest);
    assert.equal(r1.approved.decision, "approved");
    assert.equal(r1.approved.signedBy, "Galaxy Test");
    assert.equal(r1.approved.approvalAttestation.hardwareBacked, true);
    assert.ok(r1.approved.approvedAt);
    assert.equal(r1.after.executionState, "COMMITTED");
    assert.equal(r1.after.executionOutcome.externalRef, "tx_99");
    assert.equal(r1.after.livePageStateDigest, r1.before.pageStateDigest);
    assert.ok(r1.after.auditRefs.length >= 3);

    // 2. DRIFT_BLOCKED receipt captures both approved and drifted pageStateDigest
    const req2 = await queue.requestApproval({
      agent: "browser-use",
      action: "checkout",
      summary: "Checkout $125",
      origin: "https://bank.example",
      boundParams: { amount: 125 },
    });
    await queue.approve(req2.ticket.id);
    await req2.wait();
    sim.setPageStateFixture("https://bank.example", {
      pathname: "/wire",
      title: "Wire Confirm",
      heading: "Confirm",
      visibleAmounts: ["$999.00"],
      primaryButtons: ["Send Wire"],
      formActions: ["https://bank.example/wire"],
    });
    await assert.rejects(
      queue.verifyApprovedExecution(req2.ticket.id, {
        action: "checkout",
        origin: "https://bank.example",
        params: { amount: 125 },
      }),
      (err) => err.code === "DOM_STATE_DRIFT",
    );
    const r2Res = await fetch(`${baseUrl}/api/handoffs/${req2.ticket.id}/receipt`, { headers });
    const { receipt: r2 } = await r2Res.json();
    assert.equal(r2.status, "DRIFT_BLOCKED");
    assert.equal(r2.after.executionState, "DRIFT_BLOCKED");
    assert.ok(r2.before.pageStateDigest);
    assert.ok(r2.after.livePageStateDigest);
    assert.notEqual(r2.before.pageStateDigest, r2.after.livePageStateDigest);

    // 3. Blind OTP & Blind Fill zero-leak check across /api/receipts
    const otpReq = await queue.requestBlindOtp({
      agent: "agent-otp",
      origin: "https://shop.example",
      selector: 'input[name="otp"]',
      serviceHint: "Shop",
    });
    await vault.deliverWebhook({
      runId: otpReq.ticket.id,
      origin: "https://shop.example",
      message: `Code: ${canaryOtp}`,
      source: "test",
    });
    await otpReq.wait();

    const fillReq = await queue.requestBlindFill({
      agent: "agent-fill",
      origin: "https://shop.example",
      vaultRef: "shop.example/pw",
      selector: 'input[type="password"]',
      requireApproval: true,
    });
    await queue.approve(fillReq.ticket.id);
    await fillReq.wait();

    const listRes = await fetch(`${baseUrl}/api/receipts?limit=10`, { headers });
    assert.equal(listRes.status, 200);
    const listText = await listRes.text();
    const listJson = JSON.parse(listText);
    assert.equal(listJson.ok, true);
    assert.ok(listJson.receipts.length >= 4);
    assert.equal(listText.includes(canaryOtp), false);
    assert.equal(listText.includes(canaryPassword), false);
  } finally {
    await server.stop();
  }
});

test("Pocket Inbox & Audit UI include expandable receipt-drawer and /api/receipts view", () => {
  const html = fs.readFileSync(UI_PATH, "utf8");
  assert.ok(html.includes("receipt-drawer"));
  assert.ok(html.includes("/api/receipts"));
  assert.ok(html.includes('id="receiptsList"'));
  assert.ok(html.includes("Before → Approved → After"));
});
