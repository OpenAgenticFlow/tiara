/**
 * Unified Multi-Protocol Payment Interceptor for MCP Action Proxy & Agent Gateways.
 *
 * Recognizes and cryptographically binds live agent tool calls across:
 *   - Stripe (Stripe MCP / PaymentIntents / Checkout Sessions)
 *   - Google Pay (`PaymentDataRequest` v2)
 *   - Google AP2 (`IntentMandate` / `CartMandate` / `PaymentMandate`)
 *   - OpenAI / Stripe ACP (`checkout_session` / `complete_checkout`)
 *   - Coinbase x402 (`HTTP 402` payment challenges)
 */

import { ProtocolRejection, digestObject } from "./common.mjs";
import { STRIPE_PROTOCOL, normalizeStripeCall, verifyStripeExecution } from "./stripe-adapter.mjs";
import { GOOGLE_PAY_PROTOCOL, normalizeGooglePayRequest, verifyGooglePayExecution } from "./google-pay-adapter.mjs";
import { ACP_PROTOCOL, computeAcpStateHash } from "./acp-adapter.mjs";
import { X402_PROTOCOL, computeX402ChallengeDigest, parseX402Challenge } from "./x402-adapter.mjs";

const STRIPE_TOOL_RE = /(?:^|[._:-])stripe(?:[._:-]|$)|payment_intent|create_payment_link|checkout_session/i;
const GPAY_TOOL_RE = /google[_-]?pay|gpay|payment_data_request/i;
const AP2_TOOL_RE = /\bap2\b|payment_mandate|cart_mandate|intent_mandate/i;
const ACP_TOOL_RE = /\bacp\b|complete_checkout|acp_checkout/i;
const X402_TOOL_RE = /\bx402\b|pay_402|payment_required/i;

function extractGooglePayPayload(args) {
  if (!args || typeof args !== "object") return null;
  if (args.paymentDataRequest && typeof args.paymentDataRequest === "object") {
    return args.paymentDataRequest;
  }
  if (args.transactionInfo && args.allowedPaymentMethods) {
    return args;
  }
  return null;
}

/**
 * Inspects an MCP tool call and detects if it invokes a supported payment protocol.
 * Returns `{ detected: false }` for non-payment tools, or
 * `{ detected: true, protocol, riskLevel, summary, binding, immediateBlock }`.
 */
export function detectPaymentProtocolCall({ toolName = "", args = {} } = {}) {
  const name = String(toolName || "").trim();
  const safeArgs = args && typeof args === "object" && !Array.isArray(args) ? args : {};

  // 1. Google Pay v2
  const gpayPayload = extractGooglePayPayload(safeArgs);
  if (gpayPayload || GPAY_TOOL_RE.test(name)) {
    if (!gpayPayload) {
      return {
        detected: true,
        protocol: GOOGLE_PAY_PROTOCOL,
        riskLevel: "critical",
        summary: `Google Pay tool "${name}" missing PaymentDataRequest`,
        binding: { protocol: GOOGLE_PAY_PROTOCOL, toolName: name, rawDigest: digestObject(safeArgs) },
        immediateBlock: null,
      };
    }
    try {
      const norm = normalizeGooglePayRequest(gpayPayload);
      return {
        detected: true,
        protocol: GOOGLE_PAY_PROTOCOL,
        riskLevel: "critical",
        summary: `Google Pay ${norm.displayAmount} to ${norm.merchantName || norm.merchantId}`,
        binding: {
          protocol: GOOGLE_PAY_PROTOCOL,
          toolName: name,
          requestDigest: norm.requestDigest,
          normalized: norm,
        },
        immediateBlock: null,
      };
    } catch (err) {
      return {
        detected: true,
        protocol: GOOGLE_PAY_PROTOCOL,
        riskLevel: "critical",
        summary: `Invalid Google Pay request on "${name}"`,
        binding: null,
        immediateBlock: {
          code: err?.code || "GOOGLE_PAY_INVALID_REQUEST",
          reason: err?.message || "Invalid Google Pay PaymentDataRequest.",
        },
      };
    }
  }

  // 2. Coinbase x402
  if (X402_TOOL_RE.test(name) || safeArgs.paymentRequirements || safeArgs.x402Challenge) {
    const rawChallenge = safeArgs.paymentRequirements || safeArgs.x402Challenge || safeArgs;
    try {
      const parsed = parseX402Challenge(rawChallenge);
      const challengeDigest = computeX402ChallengeDigest(parsed);
      return {
        detected: true,
        protocol: X402_PROTOCOL,
        riskLevel: "critical",
        summary: `x402 payment (${parsed.maxAmountRequired} atomic units -> ${parsed.payTo})`,
        binding: {
          protocol: X402_PROTOCOL,
          toolName: name,
          challengeDigest,
          payTo: parsed.payTo,
          maxAmountRequired: parsed.maxAmountRequired,
          asset: parsed.asset,
          network: parsed.network,
        },
        immediateBlock: null,
      };
    } catch {
      return {
        detected: true,
        protocol: X402_PROTOCOL,
        riskLevel: "critical",
        summary: `x402 tool call "${name}"`,
        binding: { protocol: X402_PROTOCOL, toolName: name, challengeDigest: digestObject(safeArgs) },
        immediateBlock: null,
      };
    }
  }

  // 3. OpenAI / Stripe ACP
  if (ACP_TOOL_RE.test(name) || (safeArgs.checkout_session_id && safeArgs.totals)) {
    const stateHash = computeAcpStateHash({
      merchantId: safeArgs.merchantId || safeArgs.merchant_id || "unknown",
      currency: safeArgs.currency || "USD",
      lineItems: Array.isArray(safeArgs.line_items) ? safeArgs.line_items : [],
      totals: safeArgs.totals || { total: String(safeArgs.amount || "0") },
    });
    return {
      detected: true,
      protocol: ACP_PROTOCOL,
      riskLevel: "critical",
      summary: `ACP checkout "${name}" (${safeArgs.checkout_session_id || "session"})`,
      binding: {
        protocol: ACP_PROTOCOL,
        toolName: name,
        stateHash,
        sessionId: String(safeArgs.checkout_session_id || ""),
      },
      immediateBlock: null,
    };
  }

  // 4. Google AP2
  if (AP2_TOOL_RE.test(name) || safeArgs.paymentMandate || safeArgs.cartMandate) {
    const mandateDigest = digestObject({
      cart: safeArgs.cartMandate || null,
      payment: safeArgs.paymentMandate || null,
      intent: safeArgs.intentMandate || null,
    });
    return {
      detected: true,
      protocol: "AP2-LOCAL-V0.2",
      riskLevel: "critical",
      summary: `Google AP2 mandate execution "${name}"`,
      binding: {
        protocol: "AP2-LOCAL-V0.2",
        toolName: name,
        mandateDigest,
      },
      immediateBlock: null,
    };
  }

  // 5. Stripe (MCP / PaymentIntent / Checkout)
  const hasStripeShape =
    (STRIPE_TOOL_RE.test(name) || Boolean(safeArgs.transfer_data || safeArgs.on_behalf_of)) &&
    (safeArgs.amount !== undefined ||
      safeArgs.amount_total !== undefined ||
      Array.isArray(safeArgs.line_items));
  if (hasStripeShape) {
    try {
      const norm = normalizeStripeCall({ toolName: name, args: safeArgs });
      const immediateBlock = norm.injectionFinding
        ? {
            code: "STRIPE_METADATA_INJECTION",
            reason: `Prompt-injection payload detected in Stripe ${norm.injectionFinding.field}.`,
          }
        : null;
      return {
        detected: true,
        protocol: STRIPE_PROTOCOL,
        riskLevel: "critical",
        summary: `Stripe ${norm.displayAmount}${norm.destinationAccount ? ` -> ${norm.destinationAccount}` : ""}`,
        binding: {
          protocol: STRIPE_PROTOCOL,
          toolName: name,
          intentDigest: norm.intentDigest,
          normalized: norm,
        },
        immediateBlock,
      };
    } catch (err) {
      return {
        detected: true,
        protocol: STRIPE_PROTOCOL,
        riskLevel: "critical",
        summary: `Invalid Stripe payment call "${name}"`,
        binding: null,
        immediateBlock: {
          code: err?.code || "STRIPE_INVALID_AMOUNT",
          reason: err?.message || "Invalid Stripe payment parameters.",
        },
      };
    }
  }

  return { detected: false, protocol: null, riskLevel: null, summary: null, binding: null, immediateBlock: null };
}

/**
 * Re-verifies a live MCP tool call right before forwarding against a human-approved
 * protocol binding. Throws a 409 `ProtocolRejection` if any parameter was mutated.
 */
export function verifyPaymentProtocolBinding({ approvedBinding, toolName = "", args = {} }) {
  if (!approvedBinding || typeof approvedBinding !== "object") {
    const err = new ProtocolRejection("PROTOCOL_BINDING_MISSING", "Approved payment protocol binding is missing.");
    err.statusCode = 409;
    throw err;
  }

  const protocol = approvedBinding.protocol;
  if (protocol === STRIPE_PROTOCOL) {
    return verifyStripeExecution({
      approved: approvedBinding.normalized,
      executed: { toolName, args },
    });
  }

  if (protocol === GOOGLE_PAY_PROTOCOL) {
    const gpayPayload = extractGooglePayPayload(args);
    return verifyGooglePayExecution({
      approved: approvedBinding.normalized,
      executed: gpayPayload,
    });
  }

  const live = detectPaymentProtocolCall({ toolName, args });
  if (!live.detected || live.protocol !== protocol) {
    const err = new ProtocolRejection(
      "PROTOCOL_MISMATCH",
      `Execution protocol "${live.protocol || "none"}" does not match approved "${protocol}".`,
    );
    err.statusCode = 409;
    throw err;
  }

  if (protocol === X402_PROTOCOL && live.binding?.challengeDigest !== approvedBinding.challengeDigest) {
    const err = new ProtocolRejection(
      "X402_CHALLENGE_DRIFT",
      "x402 payment challenge digest mutated after human approval.",
    );
    err.statusCode = 409;
    throw err;
  }

  if (protocol === ACP_PROTOCOL && live.binding?.stateHash !== approvedBinding.stateHash) {
    const err = new ProtocolRejection(
      "ACP_STATE_DRIFT",
      "ACP checkout state hash mutated after human approval.",
    );
    err.statusCode = 409;
    throw err;
  }

  if (protocol === "AP2-LOCAL-V0.2" && live.binding?.mandateDigest !== approvedBinding.mandateDigest) {
    const err = new ProtocolRejection(
      "AP2_MANDATE_DRIFT",
      "AP2 mandate digest mutated after human approval.",
    );
    err.statusCode = 409;
    throw err;
  }

  return { ok: true, protocol, binding: live.binding };
}
