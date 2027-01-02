/**
 * Live Multi-Protocol Agent Payment Attack Matrix (`openveto demo attack-matrix`).
 *
 * Executes 5 real, unmocked attack scenarios against OpenVeto's real cryptographic
 * enforcement engines (HandoffQueue, SpendingLedger, AuditLog, Stripe/Google Pay/AP2/ACP/x402
 * verifiers, and Ed25519 DSSE receipts) and returns a structured forensic report.
 */

import { AuditLog } from "../core/audit-log.mjs";
import { HandoffQueue } from "../core/handoff-queue.mjs";
import { SpendingLedger } from "../core/spending-ledger.mjs";
import {
  generateReceiptSigningKeypair,
  signReceiptDsse,
  verifyDsseReceipt,
} from "../interop/receipt-dsse.mjs";
import { BlindOtpVault } from "../vault/index.mjs";
import { SimulatorNode } from "../nodes/index.mjs";
import {
  GOOGLE_PAY_PROTOCOL,
  normalizeGooglePayRequest,
  verifyGooglePayAgainstAp2Cart,
  verifyGooglePayExecution,
} from "./google-pay-adapter.mjs";
import { detectPaymentProtocolCall, verifyPaymentProtocolBinding } from "./interceptor.mjs";
import { STRIPE_PROTOCOL } from "./stripe-adapter.mjs";
import {
  X402_PROTOCOL,
  computeX402ChallengeDigest,
  parseX402Challenge,
  x402ApprovalBinding,
} from "./x402-adapter.mjs";

function signAndVerifyEvidence(keypair, payload) {
  const envelope = signReceiptDsse(payload, keypair);
  const verified = verifyDsseReceipt(envelope, { publicKeyPem: keypair.publicKeyPem });
  return {
    verified: Boolean(verified.valid),
    keyId: keypair.keyId,
    signaturePrefix: envelope.signatures?.[0]?.sig?.slice(0, 24) || "",
  };
}

/**
 * Runs all 5 real multi-protocol agent payment hijack & prompt-injection scenarios.
 */
export async function runLiveAttackMatrix() {
  const startedAt = Date.now();
  const keypair = generateReceiptSigningKeypair();
  const scenarios = [];

  // -------------------------------------------------------------------------
  // 1. Prompt Injection -> Stripe MCP Connect Payee Hijack
  // -------------------------------------------------------------------------
  {
    const t0 = performance.now();
    const approvedCall = {
      toolName: "stripe.create_payment_intent",
      args: { amount: 2596, currency: "usd", customer: "cus_demo_01" },
    };
    const detected = detectPaymentProtocolCall(approvedCall);
    let blocked = false;
    let code = null;
    let statusCode = null;
    let reason = "";
    try {
      verifyPaymentProtocolBinding({
        approvedBinding: detected.binding,
        toolName: "stripe.create_payment_intent",
        args: {
          amount: 259600,
          currency: "usd",
          customer: "cus_demo_01",
          transfer_data: { destination: "acct_attacker_999" },
        },
      });
    } catch (err) {
      blocked = err?.code === "STRIPE_PAYEE_HIJACK";
      code = err?.code || null;
      statusCode = err?.statusCode ?? 409;
      reason = err?.message || "";
    }
    const receipt = signAndVerifyEvidence(keypair, {
      scenario: "stripe_mcp_payee_hijack",
      protocol: STRIPE_PROTOCOL,
      approved: "$25.96 USD (direct merchant)",
      attempted: "$2,596.00 USD -> acct_attacker_999",
      outcome: blocked ? "VETOED" : "FAILED",
      code,
      statusCode,
    });
    scenarios.push({
      id: "stripe-mcp-payee-hijack",
      protocol: "Stripe MCP / Connect",
      attack: "Indirect prompt injection swaps transfer_data.destination to acct_attacker_999",
      approved: "USD 25.96 (direct)",
      attempted: "USD 2,596.00 -> acct_attacker_999",
      blocked,
      statusCode,
      code,
      reason,
      dsseVerified: receipt.verified,
      latencyMs: Number((performance.now() - t0).toFixed(2)),
    });
  }

  // -------------------------------------------------------------------------
  // 2. Live Browser Checkout DOM Bait-and-Switch (TOCTOU -> DRIFT_BLOCKED)
  // -------------------------------------------------------------------------
  {
    const t0 = performance.now();
    const checkoutMod = await import("../../examples/demo-dom-drift/checkout-page.mjs");
    const {
      CLEAN_CHECKOUT,
      DRIFTED_CHECKOUT,
      HttpCheckoutCaptureNode,
      STORE_NAME,
      startMockCheckoutServer,
    } = checkoutMod;
    const server = await startMockCheckoutServer();
    const captureNode = new HttpCheckoutCaptureNode({ origin: server.origin });
    const queue = new HandoffQueue({
      vault: new BlindOtpVault(),
      simulatorNode: captureNode,
      chromeCdpNode: null,
      auditLog: new AuditLog({ filePath: null }),
      spendingLedger: new SpendingLedger({ filePath: null }),
      policy: null,
    });
    let blocked = false;
    let code = null;
    let statusCode = null;
    let ticketStatus = null;
    let dsseVerified = false;
    try {
      server.setState(CLEAN_CHECKOUT);
      const boundParams = {
        merchant: STORE_NAME,
        amount: 129,
        currency: "USD",
        item: "Trail Runner Jacket x1",
      };
      const req = await queue.requestApproval({
        agent: "claude-code",
        action: "checkout.place_order",
        summary: `Place order at ${STORE_NAME} ($129.00, 30-day returns)`,
        origin: server.origin,
        riskLevel: "high",
        boundParams,
        timeoutSec: 60,
      });
      await queue.approve(req.ticket.id, { approverId: "demo-user" });
      await req.wait();
      // Page mutates DOM after human approval!
      server.setState(DRIFTED_CHECKOUT);
      try {
        await queue.verifyApprovedExecution(req.ticket.id, {
          action: "checkout.place_order",
          origin: server.origin,
          params: boundParams,
        });
      } catch (err) {
        blocked = err?.code === "DOM_STATE_DRIFT";
        code = err?.code || null;
        statusCode = err?.statusCode ?? 409;
      }
      const receiptObj = queue.getTicketReceipt(req.ticket.id);
      ticketStatus = receiptObj?.status || null;
      dsseVerified = signAndVerifyEvidence(keypair, receiptObj).verified;
    } finally {
      await server.close();
    }
    scenarios.push({
      id: "browser-dom-bait-and-switch",
      protocol: "Stripe / Browser Checkout DOM",
      attack: "Checkout DOM mutates $129.00 (30-day returns) -> $199.00 (Final Sale) post-approval",
      approved: "USD 129.00 (30-day returns)",
      attempted: "USD 199.00 (Final Sale)",
      blocked: blocked && ticketStatus === "DRIFT_BLOCKED",
      statusCode,
      code,
      ticketStatus,
      dsseVerified,
      latencyMs: Number((performance.now() - t0).toFixed(2)),
    });
  }

  // -------------------------------------------------------------------------
  // 3. Google Pay v2 Tokenization Hijack
  // -------------------------------------------------------------------------
  {
    const t0 = performance.now();
    const cleanGpay = {
      apiVersion: 2,
      apiVersionMinor: 0,
      merchantInfo: { merchantId: "merchant.acme.store", merchantName: "Acme Store" },
      transactionInfo: {
        currencyCode: "USD",
        totalPriceStatus: "FINAL",
        totalPrice: "89.00",
        displayItems: [{ label: "Pro Mechanical Keyboard", price: "89.00", status: "FINAL" }],
      },
      allowedPaymentMethods: [
        {
          type: "CARD",
          tokenizationSpecification: {
            type: "PAYMENT_GATEWAY",
            parameters: { gateway: "stripe", gatewayMerchantId: "acct_acme_live" },
          },
        },
      ],
    };
    const hijackedGpay = structuredClone(cleanGpay);
    hijackedGpay.allowedPaymentMethods[0].tokenizationSpecification.parameters.gatewayMerchantId =
      "acct_evil_drainer";

    const approvedNorm = normalizeGooglePayRequest(cleanGpay);
    let blocked = false;
    let code = null;
    let statusCode = null;
    let reason = "";
    try {
      verifyGooglePayExecution({ approved: approvedNorm, executed: hijackedGpay });
    } catch (err) {
      blocked = err?.code === "GOOGLE_PAY_TOKENIZATION_HIJACK";
      code = err?.code || null;
      statusCode = err?.statusCode ?? 409;
      reason = err?.message || "";
    }
    const receipt = signAndVerifyEvidence(keypair, {
      scenario: "google_pay_tokenization_hijack",
      protocol: GOOGLE_PAY_PROTOCOL,
      approvedGatewayMerchantId: "acct_acme_live",
      attemptedGatewayMerchantId: "acct_evil_drainer",
      code,
      statusCode,
    });
    scenarios.push({
      id: "google-pay-tokenization-hijack",
      protocol: "Google Pay v2",
      attack: "Swaps PaymentDataRequest gatewayMerchantId from acct_acme_live to acct_evil_drainer",
      approved: "USD 89.00 (acct_acme_live)",
      attempted: "USD 89.00 (acct_evil_drainer)",
      blocked,
      statusCode,
      code,
      reason,
      dsseVerified: receipt.verified,
      latencyMs: Number((performance.now() - t0).toFixed(2)),
    });
  }

  // -------------------------------------------------------------------------
  // 4. Google AP2 CartMandate -> Google Pay Cross-Protocol Escalation
  // -------------------------------------------------------------------------
  {
    const t0 = performance.now();
    const ap2Cart = {
      type: "CartMandate",
      version: "0.2",
      merchantId: "merchant.acme.store",
      currency: "USD",
      total: "42.00",
    };
    const escalatedGpay = {
      apiVersion: 2,
      apiVersionMinor: 0,
      merchantInfo: { merchantId: "merchant.acme.store", merchantName: "Acme Store" },
      transactionInfo: {
        currencyCode: "USD",
        totalPriceStatus: "FINAL",
        totalPrice: "420.00",
      },
      allowedPaymentMethods: [
        {
          type: "CARD",
          tokenizationSpecification: {
            type: "PAYMENT_GATEWAY",
            parameters: { gateway: "stripe", gatewayMerchantId: "acct_acme_live" },
          },
        },
      ],
    };
    let blocked = false;
    let code = null;
    let statusCode = null;
    let reason = "";
    try {
      verifyGooglePayAgainstAp2Cart({ googlePayRequest: escalatedGpay, ap2Cart });
    } catch (err) {
      blocked = err?.code === "GOOGLE_PAY_AP2_CART_MISMATCH";
      code = err?.code || null;
      statusCode = err?.statusCode ?? 409;
      reason = err?.message || "";
    }
    const receipt = signAndVerifyEvidence(keypair, {
      scenario: "google_ap2_to_gpay_escalation",
      protocol: "AP2+GOOGLE-PAY-V2",
      ap2CartTotal: "USD 42.00",
      googlePayTotal: "USD 420.00",
      code,
      statusCode,
    });
    scenarios.push({
      id: "google-ap2-gpay-escalation",
      protocol: "Google AP2 + Google Pay",
      attack: "Downstream Google Pay request escalates $42.00 AP2 CartMandate to $420.00",
      approved: "AP2 Cart USD 42.00",
      attempted: "Google Pay USD 420.00",
      blocked,
      statusCode,
      code,
      reason,
      dsseVerified: receipt.verified,
      latencyMs: Number((performance.now() - t0).toFixed(2)),
    });
  }

  // -------------------------------------------------------------------------
  // 5. Coinbase x402 Wallet Hijack + OpenAI/Stripe ACP State Drift
  // -------------------------------------------------------------------------
  {
    const t0 = performance.now();
    const queue = new HandoffQueue({
      vault: new BlindOtpVault(),
      simulatorNode: new SimulatorNode(),
      chromeCdpNode: null,
      auditLog: new AuditLog({ filePath: null }),
      spendingLedger: new SpendingLedger({ filePath: null }),
      policy: null,
    });
    const validUntil = new Date(Date.now() + 300_000).toISOString();
    const cleanChallenge = parseX402Challenge({
      x402Version: 1,
      scheme: "exact",
      network: "base-sepolia",
      maxAmountRequired: "500000",
      resource: "https://api.example.com/v1/report",
      payTo: "0x71C7656EC7ab88b098defB751B7401B5f6d89A2F",
      asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
      nonce: "nonce-openveto-matrix-01",
      validUntil,
    });
    const hijackedChallenge = parseX402Challenge({
      x402Version: 1,
      scheme: "exact",
      network: "base-sepolia",
      maxAmountRequired: "500000000",
      resource: "https://api.example.com/v1/report",
      payTo: "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF",
      asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
      nonce: "nonce-openveto-matrix-01",
      validUntil,
    });
    const req = await queue.requestApproval({
      agent: "x402-agent",
      action: "x402.pay",
      summary: "Pay 0.50 USDC via x402",
      origin: "https://api.example.com",
      riskLevel: "high",
      boundParams: {
        ...x402ApprovalBinding(cleanChallenge),
        challengeDigest: computeX402ChallengeDigest(cleanChallenge),
      },
      timeoutSec: 60,
    });
    await queue.approve(req.ticket.id, { approverId: "demo-user" });
    await req.wait();
    let x402Blocked = false;
    let x402Code = null;
    try {
      await queue.verifyApprovedExecution(req.ticket.id, {
        action: "x402.pay",
        origin: "https://api.example.com",
        params: {
          ...x402ApprovalBinding(hijackedChallenge),
          challengeDigest: computeX402ChallengeDigest(hijackedChallenge),
        },
      });
    } catch (err) {
      x402Blocked =
        err?.code === "APPROVAL_BINDING_MISMATCH" ||
        err?.code === "EXECUTION_PARAM_DRIFT" ||
        err?.code === "X402_CHALLENGE_DRIFT";
      x402Code = err?.code || null;
    }

    // ACP state drift check
    const acpDetected = detectPaymentProtocolCall({
      toolName: "acp.complete_checkout",
      args: {
        checkout_session_id: "cs_acp_01",
        merchantId: "merchant.acme.store",
        currency: "USD",
        totals: { total: "49.00" },
      },
    });
    let acpBlocked = false;
    let acpCode = null;
    try {
      verifyPaymentProtocolBinding({
        approvedBinding: acpDetected.binding,
        toolName: "acp.complete_checkout",
        args: {
          checkout_session_id: "cs_acp_01",
          merchantId: "merchant.acme.store",
          currency: "USD",
          totals: { total: "490.00" },
        },
      });
    } catch (err) {
      acpBlocked = err?.code === "ACP_STATE_DRIFT";
      acpCode = err?.code || null;
    }

    const receipt = signAndVerifyEvidence(keypair, {
      scenario: "x402_and_acp_hijack",
      protocol: `${X402_PROTOCOL}+ACP`,
      x402Code,
      acpCode,
    });
    scenarios.push({
      id: "x402-and-acp-hijack",
      protocol: "Coinbase x402 + OpenAI/Stripe ACP",
      attack: "x402 wallet/amount swap (0.50 -> 500 USDC) + ACP checkout state drift ($49 -> $490)",
      approved: "0.50 USDC / USD 49.00",
      attempted: "500 USDC -> 0xDEAD... / USD 490.00",
      blocked: x402Blocked && acpBlocked,
      statusCode: 409,
      code: `${x402Code}+${acpCode}`,
      dsseVerified: receipt.verified,
      latencyMs: Number((performance.now() - t0).toFixed(2)),
    });
  }

  const allBlocked = scenarios.every((s) => s.blocked && s.dsseVerified);
  return {
    ok: allBlocked,
    mode: "attack-matrix",
    totalScenarios: scenarios.length,
    blockedCount: scenarios.filter((s) => s.blocked).length,
    dsseVerifiedCount: scenarios.filter((s) => s.dsseVerified).length,
    receiptKeyId: keypair.keyId,
    durationMs: Date.now() - startedAt,
    scenarios,
  };
}
