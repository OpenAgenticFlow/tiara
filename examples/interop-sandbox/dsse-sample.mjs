#!/usr/bin/env node
/**
 * DSSE + in-toto receipt sample.
 *
 *   node examples/interop-sandbox/dsse-sample.mjs
 *
 * Takes a real OpenTiara `HHP-RECEIPT-V1` projection (buildExecutionReceipt),
 * wraps it in an in-toto Statement v1, signs it as a DSSE envelope with
 * Ed25519 (src/interop/receipt-dsse.mjs), verifies it offline, and shows that
 * tampering is detected.
 */

import { buildExecutionReceipt } from "../../src/core/receipt.mjs";
import {
  generateReceiptSigningKeypair,
  signReceiptDsse,
  verifyDsseReceipt,
} from "../../src/interop/receipt-dsse.mjs";
import { canonicalizeJcs } from "../../src/interop/jcs.mjs";
import crypto from "node:crypto";

const sampleTicket = {
  id: "0f6c5a1e-8a0f-4f0e-9d3a-2f5b6c7d8e9f",
  kind: "approval",
  agent: "claude-code",
  status: "APPROVED",
  action: "checkout.place_order",
  origin: "https://shop.northwind.example",
  summary: "Place order at Northwind Supply",
  riskLevel: "high",
  boundParams: { merchant: "Northwind Supply", amount: 129, currency: "USD" },
  approvalDigest: `sha256:${"a1".repeat(32)}`,
  pageState: {
    origin: "https://shop.northwind.example",
    pathname: "/checkout",
    title: "Northwind Supply — Checkout",
    heading: "Order Summary",
    visibleAmounts: ["$129.00"],
    primaryButtons: ["Place Order"],
    formActions: ["https://shop.northwind.example/orders/submit"],
    riskWarnings: ["RETURN_WINDOW"],
  },
  pageStateDigest: `sha256:${"b2".repeat(32)}`,
  decision: "approved",
  signedBy: "paired-phone",
  approvedAt: "2027-01-02T02:00:00.000Z",
  note: "Reviewed store, total and return terms",
  executionState: "DRIFT_BLOCKED",
  liveDomAmount: 199,
  livePageStateDigest: `sha256:${"c3".repeat(32)}`,
  executionConsumedAt: "2027-01-02T02:00:01.000Z",
  updatedAt: "2027-01-02T02:00:01.000Z",
  durationMs: 1000,
};

const receipt = buildExecutionReceipt(sampleTicket, [
  { seq: 1, ticketId: sampleTicket.id, event: "approval_requested", at: "2027-01-02T02:00:00.000Z", status: "PAUSED_FOR_HUMAN" },
  { seq: 2, ticketId: sampleTicket.id, event: "approval_decided", at: "2027-01-02T02:00:00.000Z", status: "APPROVED", decision: "approved" },
  { seq: 3, ticketId: sampleTicket.id, event: "dom_state_drift", at: "2027-01-02T02:00:01.000Z", status: "DRIFT_BLOCKED" },
]);

const keypair = generateReceiptSigningKeypair();
const envelope = signReceiptDsse(receipt, {
  privateKeyPem: keypair.privateKeyPem,
  publicKeyPem: keypair.publicKeyPem,
  ap2MandateRef: null, // optional AP2 reference stub; see src/interop/receipt-dsse.mjs
});

console.log("Signing key:", keypair.algorithm, keypair.keyId);
console.log("Envelope summary:", JSON.stringify({
  payloadType: envelope.payloadType,
  payloadBytes: Buffer.from(envelope.payload, "base64").length,
  signatures: envelope.signatures.map((s) => ({ keyid: s.keyid, sig: `${s.sig.slice(0, 24)}…` })),
}, null, 2));

const ok = verifyDsseReceipt(envelope, { publicKeyPem: keypair.publicKeyPem, keyId: keypair.keyId });
console.log("\nOffline verify (valid envelope):", JSON.stringify({
  valid: ok.valid,
  code: ok.code,
  signerKeyId: ok.signerKeyId,
  subjectDigestValid: ok.subjectDigestValid,
  statementType: ok.statement?._type,
  predicateType: ok.statement?.predicateType,
  receiptSchema: ok.receipt?.schema,
  executionState: ok.receipt?.after?.executionState,
  ap2MandateRef: ok.ap2MandateRef,
}, null, 2));

// Tamper 1: edit the signed payload without re-signing → signature check fails.
const tamperedEnvelope = {
  ...envelope,
  payload: Buffer.from(
    Buffer.from(envelope.payload, "base64").toString("utf8").replace("DRIFT_BLOCKED", "COMMITTED"),
    "utf8",
  ).toString("base64"),
};
const tampered = verifyDsseReceipt(tamperedEnvelope, { publicKeyPem: keypair.publicKeyPem, keyId: keypair.keyId });
console.log("\nTampered payload verify:", JSON.stringify({ valid: tampered.valid, code: tampered.code, reason: tampered.reason }));

// Tamper 2: receipt body changed inside a *validly signed* statement (subject digest left stale).
const statement = JSON.parse(Buffer.from(envelope.payload, "base64").toString("utf8"));
statement.predicate.receipt.after.status = "TAMPERED";
const bodyBytes = Buffer.from(canonicalizeJcs(statement), "utf8");
const pae = Buffer.concat([
  Buffer.from(`DSSEv1 ${Buffer.byteLength(envelope.payloadType)} `, "utf8"),
  Buffer.from(envelope.payloadType, "utf8"),
  Buffer.from(` ${bodyBytes.length} `, "utf8"),
  bodyBytes,
]);
const resignedSig = crypto.sign(null, pae, crypto.createPrivateKey(keypair.privateKeyPem)).toString("base64");
const staleDigestEnvelope = {
  payloadType: envelope.payloadType,
  payload: bodyBytes.toString("base64"),
  signatures: [{ keyid: keypair.keyId, sig: resignedSig }],
};
const stale = verifyDsseReceipt(staleDigestEnvelope, { publicKeyPem: keypair.publicKeyPem, keyId: keypair.keyId });
console.log("Receipt body vs subject digest tamper:", JSON.stringify({ valid: stale.valid, code: stale.code, reason: stale.reason }));

const allOk = ok.valid === true && tampered.valid === false && stale.valid === false && stale.code === "SUBJECT_DIGEST_MISMATCH";
console.log(`\nResult: ${allOk ? "PASS — signed receipt verifies offline; tampering is detected." : "FAIL"}`);
process.exitCode = allOk ? 0 : 1;
