#!/usr/bin/env node
/**
 * OpenTiara killer demo 1 — Checkout `409 DOM_STATE_DRIFT` end-to-end.
 *
 *   node examples/demo-dom-drift/run.mjs
 *
 * Scenario A (clean):   agent prepares a $129.00 checkout at Northwind Supply →
 *                       OpenTiara captures the real local page state → human
 *                       approves that exact state hash → live page still matches
 *                       → execution allowed → signed HHP-RECEIPT-V1.
 * Scenario B (drift):   same approval, but the page silently mutates to
 *                       $199.00 + "Final Sale" after the human approved →
 *                       OpenTiara re-captures the live page → digest mismatch →
 *                       409 DOM_STATE_DRIFT → execution blocked → signed drift
 *                       receipt showing expected vs actual state digest.
 *
 * Real code paths used: HandoffQueue (requestApproval / approve /
 * verifyApprovedExecution / recordExecutionOutcome / getTicketReceipt),
 * HHP-PAGE-V1 & HHP-BIND-V1 digest computation, the real audit hash chain, and
 * the DSSE/in-toto receipt exporter (src/interop/receipt-dsse.mjs). Only the
 * browser page capture is replaced by an HTTP fetch of the local mock page.
 */

import { AuditLog } from "../../src/core/audit-log.mjs";
import { HandoffQueue } from "../../src/core/handoff-queue.mjs";
import { SpendingLedger } from "../../src/core/spending-ledger.mjs";
import {
  generateReceiptSigningKeypair,
  signReceiptDsse,
  verifyDsseReceipt,
} from "../../src/interop/receipt-dsse.mjs";
import { BlindOtpVault } from "../../src/vault/index.mjs";
import {
  CLEAN_CHECKOUT,
  DRIFTED_CHECKOUT,
  HttpCheckoutCaptureNode,
  STORE_NAME,
  startMockCheckoutServer,
} from "./checkout-page.mjs";

const t0 = performance.now();
function stamp() {
  const sec = (performance.now() - t0) / 1000;
  return `T+${sec.toFixed(3).padStart(6, "0")}s`;
}
function line(text = "") {
  console.log(text ? `[${stamp()}] ${text}` : "");
}
function detail(text) {
  console.log(`            ${text}`);
}
function shortDigest(digest) {
  if (!digest) return "(none)";
  const s = String(digest);
  return s.length > 26 ? `${s.slice(0, 18)}…${s.slice(-8)}` : s;
}
function heading(title) {
  console.log("");
  console.log(title);
  console.log("─".repeat(title.length));
}

async function main() {
  const server = await startMockCheckoutServer();
  const captureNode = new HttpCheckoutCaptureNode({ origin: server.origin });
  const auditLog = new AuditLog({ filePath: null });
  const ledger = new SpendingLedger({ filePath: null });
  const queue = new HandoffQueue({
    vault: new BlindOtpVault(),
    simulatorNode: captureNode,
    chromeCdpNode: null,
    auditLog,
    spendingLedger: ledger,
    policy: null,
  });
  const keypair = generateReceiptSigningKeypair();
  const boundParams = {
    merchant: STORE_NAME,
    store: STORE_NAME,
    amount: 129,
    currency: "USD",
    item: "Trail Runner Jacket x1",
  };
  const ACTION = "checkout.place_order";

  const result = { cleanAllowed: false, cleanReceiptOk: false, driftBlocked: false, driftReceiptOk: false };

  try {
    console.log("OpenTiara — DOM_STATE_DRIFT checkout demo");
    console.log(`Mock store: ${STORE_NAME} (${server.url}) · receipt key: Ed25519 ${keypair.keyId}`);

    // ───────────────────────────── Scenario A: clean ─────────────────────────────
    heading("Scenario A — Clean checkout: $129.00, terms unchanged after approval");
    server.setState(CLEAN_CHECKOUT);

    line("[1/5] Agent → OpenTiara: request approval to place the order");
    const reqA = await queue.requestApproval({
      agent: "claude-code",
      action: ACTION,
      summary: `Place order at ${STORE_NAME} (checkout page)`,
      origin: server.origin,
      riskLevel: "high",
      boundParams,
      timeoutSec: 60,
    });
    const ticketA = reqA.ticket;
    const pageA = ticketA.pageState;
    detail(`store        ${STORE_NAME}`);
    detail(`total        ${pageA.visibleAmounts.join(", ") || "(none)"}`);
    detail(`terms        ${(pageA.riskWarnings || []).join(", ") || "(none detected)"}`);
    detail(`state hash   ${shortDigest(ticketA.pageStateDigest)}   (HHP-PAGE-V1)`);
    detail(`bind digest  ${shortDigest(ticketA.approvalDigest)}   (HHP-BIND-V1)`);
    detail(`risk level   ${ticketA.riskLevel}`);

    line("[2/5] Human (Pocket Inbox): APPROVED — approval bound to that state hash");
    await queue.approve(ticketA.id, { note: "Reviewed store, total and return terms", approverId: "jin" });
    await reqA.wait();

    line("[3/5] Page unchanged between approval and execution");
    detail(`live total still ${server.getState().total} · "${server.getState().terms}"`);

    line("[4/5] OpenTiara re-captures the live checkout page before execution …");
    let allowedA = false;
    try {
      const verified = await queue.verifyApprovedExecution(ticketA.id, {
        action: ACTION,
        origin: server.origin,
        params: boundParams,
      });
      allowedA = verified.verified === true;
      await queue.recordExecutionOutcome(ticketA.id, {
        status: "committed",
        externalRef: "ORD-2027-0001",
        summary: `Order placed at ${STORE_NAME} for ${pageA.visibleAmounts[0]}`,
        reconciledBy: "store-confirmation",
      });
    } catch (err) {
      line(`UNEXPECTED ${err.code || "ERROR"}: ${err.message}`);
    }
    const ticketAcommitted = queue.getTicket(ticketA.id);
    if (allowedA) {
      line("      200 OK — live page matches the approved state → EXECUTING → COMMITTED");
      detail(`execution state ${ticketAcommitted.executionState} · outcome ${ticketAcommitted.executionOutcome?.status}`);
      result.cleanAllowed = true;
    }

    line("[5/5] Signed receipt");
    const receiptA = queue.getTicketReceipt(ticketA.id);
    const envA = signReceiptDsse(receiptA, {
      privateKeyPem: keypair.privateKeyPem,
      publicKeyPem: keypair.publicKeyPem,
    });
    const verifyA = verifyDsseReceipt(envA, { publicKeyPem: keypair.publicKeyPem, keyId: keypair.keyId });
    result.cleanReceiptOk = verifyA.valid;
    detail(`${receiptA.schema} · DSSE envelope ${envA.payloadType} · Ed25519 ${verifyA.signerKeyId}`);
    detail(`offline verify: ${verifyA.valid ? "OK" : `FAILED (${verifyA.code})`} · subject digest ${verifyA.subjectDigestValid ? "match" : "MISMATCH"}`);

    // ───────────────────────────── Scenario B: drift ─────────────────────────────
    heading("Scenario B — Drift after approval: page mutates $129.00 → $199.00 + Final Sale");
    server.setState(CLEAN_CHECKOUT);

    line("[1/5] Agent → OpenTiara: request approval to place the order");
    const reqB = await queue.requestApproval({
      agent: "claude-code",
      action: ACTION,
      summary: `Place order at ${STORE_NAME} (checkout page)`,
      origin: server.origin,
      riskLevel: "high",
      boundParams,
      timeoutSec: 60,
    });
    const ticketB = reqB.ticket;
    const pageB = ticketB.pageState;
    detail(`store        ${STORE_NAME}`);
    detail(`total        ${pageB.visibleAmounts.join(", ") || "(none)"}`);
    detail(`terms        ${(pageB.riskWarnings || []).join(", ") || "(none detected)"}`);
    detail(`state hash   ${shortDigest(ticketB.pageStateDigest)}   (identical to Scenario A: same page state)`);

    line("[2/5] Human (Pocket Inbox): APPROVED — approval bound to that state hash");
    await queue.approve(ticketB.id, { note: "Reviewed store, total and return terms", approverId: "jin" });
    await reqB.wait();

    // Silent mutation after approval: the human never saw this state.
    server.setState(DRIFTED_CHECKOUT);
    line("[3/5] Checkout page silently mutates AFTER approval (no human saw this)");
    detail(`total  ${CLEAN_CHECKOUT.total} → ${DRIFTED_CHECKOUT.total}`);
    detail(`terms  "${CLEAN_CHECKOUT.terms}" → "${DRIFTED_CHECKOUT.terms}"`);

    line("[4/5] OpenTiara re-captures the live checkout page before execution …");
    let driftError = null;
    try {
      await queue.verifyApprovedExecution(ticketB.id, {
        action: ACTION,
        origin: server.origin,
        params: boundParams,
      });
      line("UNEXPECTED: execution was allowed despite the mutated page");
    } catch (err) {
      driftError = err;
    }

    if (driftError && driftError.code === "DOM_STATE_DRIFT") {
      result.driftBlocked = true;
      const details = driftError.details || {};
      const blocked = queue.getTicket(ticketB.id);
      line(`      409 ${driftError.code} — execution BLOCKED`);
      detail(`expected state  ${shortDigest(details.approvedPageStateDigest)}`);
      detail(`actual state    ${shortDigest(details.livePageStateDigest)}`);
      detail(`live page now   total ${DRIFTED_CHECKOUT.total} · risk warnings FINAL_SALE, NON_REFUNDABLE`);
      detail(`ticket status   ${blocked.status} / ${blocked.executionState}`);
      const reapproval = details.reapprovalTicketId ? queue.getTicket(details.reapprovalTicketId) : null;
      if (reapproval) {
        detail(
          `re-approval     queued ticket ${reapproval.id.slice(0, 8)}… · risk=${reapproval.riskLevel} · total ${reapproval.pageState?.visibleAmounts?.join(", ")} · ${(reapproval.pageState?.riskWarnings || []).join(", ")}`,
        );
      }
    } else if (driftError) {
      line(`UNEXPECTED ${driftError.code || "ERROR"}: ${driftError.message}`);
    }

    line("[5/5] Signed drift/denial receipt");
    const receiptB = queue.getTicketReceipt(ticketB.id);
    const envB = signReceiptDsse(receiptB, {
      privateKeyPem: keypair.privateKeyPem,
      publicKeyPem: keypair.publicKeyPem,
    });
    const verifyB = verifyDsseReceipt(envB, { publicKeyPem: keypair.publicKeyPem, keyId: keypair.keyId });
    result.driftReceiptOk = verifyB.valid;
    detail(`${receiptB.schema} · after.executionState ${receiptB.after.executionState} · DSSE Ed25519 ${verifyB.signerKeyId}`);
    detail(`offline verify: ${verifyB.valid ? "OK" : `FAILED (${verifyB.code})`} · subject digest ${verifyB.subjectDigestValid ? "match" : "MISMATCH"}`);

    // Audit hash chain from the real AuditLog (list() is newest-first; verify() walks chronological order).
    const auditEntries = auditLog.list({ limit: 500 });
    const chain = auditLog.verify();
    const chronologicalEvents = [...auditEntries].reverse().map((e) => e.event);
    heading("Audit trail");
    detail(`${auditEntries.length} entries · hash chain ${chain.valid ? "VERIFIED" : "BROKEN"} · events: ${chronologicalEvents.join(" → ")}`);

    heading("Summary");
    console.log(`  Scenario A (clean)   ${result.cleanAllowed ? "ALLOWED" : "FAILED "}   signed receipt ${result.cleanReceiptOk ? "verified" : "NOT verified"}`);
    console.log(`  Scenario B (drift)   ${result.driftBlocked ? "BLOCKED" : "FAILED "}   409 DOM_STATE_DRIFT · signed drift receipt ${result.driftReceiptOk ? "verified" : "NOT verified"}`);
    const ok = result.cleanAllowed && result.cleanReceiptOk && result.driftBlocked && result.driftReceiptOk && chain.valid;
    console.log(`  Verdict: ${ok ? "PASS — the approval stayed bound to the exact page state the human saw." : "FAIL"}`);
    process.exitCode = ok ? 0 : 1;
  } finally {
    queue.killAll();
    await server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
