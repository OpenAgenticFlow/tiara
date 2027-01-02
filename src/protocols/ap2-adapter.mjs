/**
 * Local AP2 (Agent Payments Protocol) v0.2 mandate-flow adapter.
 *
 * IMPLEMENTATION SCOPE (honest):
 * - This is a LOCAL verification & approval-gate adapter implementing the core
 *   verification contract of Google's AP2 v0.2 mandate chain
 *   (IntentMandate -> CartMandate -> PaymentMandate):
 *     * canonical JSON + SHA-256 reference binding between mandates
 *     * Ed25519 signature verification with role/subject-pinned keys
 *     * AmountRange (min / max / exact currency), merchantId pinning
 *     * exp / iat freshness, single-use nonce replay rejection
 *     * Cart <-> Payment digest binding (TOCTOU protection)
 *     * human-approval gate + signed HumanApproval receipt + execution receipt
 * - It is NOT an official AP2 SDK and does NOT settle real payments. Google AP2
 *   uses W3C Verifiable Credentials / ECDSA P-256 (and JWS) in production; this
 *   adapter uses a local Ed25519 signing convention (`TIARA-AP2-LOCAL-V0.2`) and
 *   Ed25519 test keys to demonstrate the same verification & binding contract.
 * - Upstream reference: https://github.com/google-agentic-commerce/AP2
 *   (see `src/protocols/README.md` for the full scope matrix).
 */

import { extractCheckoutRiskWarnings } from "../core/binding.mjs";
import {
  PAY_RECEIPT_SCHEMA,
  assertBindingFields,
  assertIatNotInFuture,
  assertNonce,
  assertNotExpired,
  canonicalJson,
  digestObject,
  formatMinor,
  parseDecimalMinor,
  parseTimestamp,
  receiptIdFor,
  reject,
  resolveNow,
  verifyApprovalEnvelope,
  verifySignedObject,
} from "./common.mjs";

export const AP2_PROTOCOL = "AP2-LOCAL-V0.2";
export const AP2_DOMAIN = "TIARA-AP2-LOCAL-V0.2";
export const AP2_VERSION = "0.2";

const DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024;
const DEFAULT_MAX_SKEW_MS = 300_000;
const RISKY_TERM_CODES = new Set(["FINAL_SALE", "NON_REFUNDABLE", "AUTO_RENEWAL"]);

function assertPayloadSize(obj, label, maxBytes) {
  if (Buffer.byteLength(canonicalJson(obj), "utf8") > maxBytes) {
    reject("PAYLOAD_TOO_LARGE", `${label} exceeds the ${maxBytes} byte payload limit.`);
  }
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function requireString(value, field, { maxLen = 256 } = {}) {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > maxLen) {
    reject("INVALID_MANDATE", `${field} must be a non-empty string (<= ${maxLen} chars).`);
  }
  return value;
}

function assertMandateHeader(mandate, expectedType, label) {
  if (!isPlainObject(mandate)) {
    reject("CHAIN_INCOMPLETE", `${label} mandate is missing.`);
  }
  if (mandate.type !== expectedType) {
    reject("INVALID_MANDATE_TYPE", `${label}.type must be ${expectedType}.`);
  }
  if (mandate.version !== AP2_VERSION) {
    reject("UNSUPPORTED_VERSION", `${label}.version must be ${AP2_VERSION}.`);
  }
}

export class Ap2Adapter {
  #trustedKeys;
  #policy;
  #usedIntentNonces = new Set();
  #usedPaymentNonces = new Set();
  #executedReceipts = [];

  constructor({ trustedKeys = {}, policy = {} } = {}) {
    this.#trustedKeys = trustedKeys;
    this.#policy = {
      merchantId: policy.merchantId ?? null,
      agentId: policy.agentId ?? null,
      allowedCurrencies: Array.isArray(policy.allowedCurrencies) ? policy.allowedCurrencies : ["USD"],
      autoApproveBelow: policy.autoApproveBelow ?? "0.00",
      maxAmount: policy.maxAmount ?? null,
      maxSkewMs: Number.isFinite(policy.maxSkewMs) ? policy.maxSkewMs : DEFAULT_MAX_SKEW_MS,
      maxPayloadBytes: Number.isFinite(policy.maxPayloadBytes)
        ? policy.maxPayloadBytes
        : DEFAULT_MAX_PAYLOAD_BYTES,
      requireExplicitApproval: Boolean(policy.requireExplicitApproval),
    };
  }

  /** Number of receipts issued by this adapter instance (for tests / observability). */
  get executedCount() {
    return this.#executedReceipts.length;
  }

  /**
   * Evaluates an AP2 mandate chain. Never throws for protocol/policy
   * violations: returns `{ outcome: "REJECTED", code, message }`,
   * `{ outcome: "APPROVAL_REQUIRED", code: "HUMAN_APPROVAL_REQUIRED", approvalRequest }`,
   * or `{ outcome: "EXECUTED", receipt }`.
   */
  process(chain, { now, approval } = {}) {
    try {
      const resolvedApproval = approval !== undefined
        ? approval
        : isPlainObject(chain)
          ? chain.approval ?? null
          : null;
      return this.#process(chain, resolveNow(now), resolvedApproval);
    } catch (err) {
      if (err && err.name === "ProtocolRejection") {
        return { outcome: "REJECTED", code: err.code, message: err.message };
      }
      throw err;
    }
  }

  #process(chain, now, approval) {
    const { intent, cart, payment } = isPlainObject(chain) ? chain : {};
    const policy = this.#policy;

    // ---- 1. Structural validation ----------------------------------------
    this.#validateShapes({ intent, cart, payment });

    // ---- 2. Signatures (role + subject pinned keys) -----------------------
    verifySignedObject(intent, {
      domain: AP2_DOMAIN,
      trustedKeys: this.#trustedKeys,
      role: "user",
      subject: intent.issuer,
    });
    verifySignedObject(cart, {
      domain: AP2_DOMAIN,
      trustedKeys: this.#trustedKeys,
      role: "merchant",
      subject: cart.merchantId,
    });
    verifySignedObject(payment, {
      domain: AP2_DOMAIN,
      trustedKeys: this.#trustedKeys,
      role: "agent",
      subject: payment.agentId,
    });

    // ---- 3. Freshness / expiry -------------------------------------------
    assertIatNotInFuture({ iat: intent.iat, now, maxSkewMs: policy.maxSkewMs, label: "intent.iat" });
    assertNotExpired({ exp: intent.exp, now, code: "MANDATE_EXPIRED", label: "intent.exp" });
    assertIatNotInFuture({ iat: cart.iat, now, maxSkewMs: policy.maxSkewMs, label: "cart.iat" });
    assertNotExpired({ exp: cart.exp, now, code: "MANDATE_EXPIRED", label: "cart.exp" });
    assertIatNotInFuture({ iat: payment.iat, now, maxSkewMs: policy.maxSkewMs, label: "payment.iat" });
    assertNotExpired({ exp: payment.exp, now, code: "MANDATE_EXPIRED", label: "payment.exp" });

    // ---- 4. Merchant / agent pinning --------------------------------------
    if (policy.merchantId) {
      if (intent.merchantId !== policy.merchantId || cart.merchantId !== policy.merchantId) {
        reject("MERCHANT_MISMATCH", "Mandate merchant does not match the pinned merchantId.");
      }
      if (payment.merchantId !== policy.merchantId) {
        reject("MERCHANT_MISMATCH", "PaymentMandate merchant does not match the pinned merchantId.");
      }
    }
    if (policy.agentId && payment.agentId !== policy.agentId) {
      reject("AGENT_MISMATCH", "PaymentMandate agent is not the pinned agent.");
    }

    // ---- 5. Single-use nonces --------------------------------------------
    assertNonce(intent.nonce, "intent.nonce");
    assertNonce(payment.nonce, "payment.nonce");
    if (this.#usedIntentNonces.has(intent.nonce)) {
      reject("INTENT_REPLAY", "IntentMandate nonce was already consumed.");
    }
    if (this.#usedPaymentNonces.has(payment.nonce)) {
      reject("PAYMENT_REPLAY", "PaymentMandate nonce was already consumed.");
    }

    // ---- 6. Currency + amount validation ---------------------------------
    const intentCurrency = intent.amountRange?.currency;
    if (cart.currency !== intentCurrency || payment.currency !== intentCurrency) {
      reject("CURRENCY_MISMATCH", "Currency must match across Intent, Cart and Payment mandates.");
    }
    if (!policy.allowedCurrencies.includes(intentCurrency)) {
      reject("CURRENCY_NOT_ALLOWED", `Currency ${String(intentCurrency)} is not allowed by policy.`);
    }
    const currency = intentCurrency;

    const rangeMin = parseDecimalMinor(intent.amountRange.min, currency, {
      field: "intent.amountRange.min",
    });
    const rangeMax = parseDecimalMinor(intent.amountRange.max, currency, {
      field: "intent.amountRange.max",
    });
    if (rangeMin > rangeMax) {
      reject("INVALID_AMOUNT_RANGE", "amountRange.min exceeds amountRange.max.");
    }

    const computedTotalMinor = this.#computeCartTotal(cart, currency);
    const declaredTotalMinor = parseDecimalMinor(cart.total, currency, { field: "cart.total" });
    if (declaredTotalMinor !== computedTotalMinor) {
      reject("CART_TOTAL_MISMATCH", "Declared cart total does not equal the sum of line items, fees and shipping.");
    }
    const paymentAmountMinor = parseDecimalMinor(payment.amount, currency, { field: "payment.amount" });
    if (paymentAmountMinor !== computedTotalMinor) {
      reject("PAYMENT_AMOUNT_MISMATCH", "PaymentMandate amount does not equal the cart total.");
    }
    if (computedTotalMinor < rangeMin) {
      reject("AMOUNT_BELOW_MIN", "Cart total is below the IntentMandate amountRange.min.");
    }
    if (computedTotalMinor > rangeMax) {
      reject("AMOUNT_EXCEEDS_RANGE", "Cart total exceeds the IntentMandate amountRange.max.");
    }
    if (policy.maxAmount !== null) {
      const policyCap = parseDecimalMinor(policy.maxAmount, currency, { field: "policy.maxAmount" });
      if (computedTotalMinor > policyCap) {
        reject("POLICY_CAP_EXCEEDED", "Cart total exceeds the adapter policy maxAmount.");
      }
    }
    const canonicalTotal = formatMinor(computedTotalMinor, currency);

    // ---- 7. Reference binding across the mandate chain --------------------
    const intentDigest = digestObject(intent);
    const cartDigest = digestObject(cart);
    if (
      !isPlainObject(cart.intentRef) ||
      cart.intentRef.intentId !== intent.intentId ||
      cart.intentRef.digest !== intentDigest
    ) {
      reject("INTENT_REF_MISMATCH", "CartMandate intentRef does not bind the presented IntentMandate.");
    }
    if (
      !isPlainObject(payment.cartRef) ||
      payment.cartRef.cartId !== cart.cartId ||
      payment.cartRef.cartDigest !== cartDigest
    ) {
      reject("CART_DIGEST_MISMATCH", "PaymentMandate cartRef does not bind the presented CartMandate digest.");
    }
    if (
      !isPlainObject(payment.intentRef) ||
      payment.intentRef.intentId !== intent.intentId ||
      payment.intentRef.digest !== intentDigest
    ) {
      reject("INTENT_REF_MISMATCH", "PaymentMandate intentRef does not bind the presented IntentMandate.");
    }
    if (payment.payer !== intent.issuer) {
      reject("PAYER_MISMATCH", "PaymentMandate payer does not match the IntentMandate issuer.");
    }

    // ---- 8. Risk warnings extracted from cart terms/memo (display only) ---
    const riskWarnings = extractCheckoutRiskWarnings({
      summary: [...(Array.isArray(cart.terms) ? cart.terms : []), cart.memo || ""].join(" "),
    });

    // ---- 9. Human approval gate ------------------------------------------
    const thresholdMinor = parseDecimalMinor(policy.autoApproveBelow, currency, {
      field: "policy.autoApproveBelow",
      allowZero: true,
    });
    const aboveThreshold = computedTotalMinor > thresholdMinor;
    const riskyTerms = riskWarnings.some((code) => RISKY_TERM_CODES.has(code));
    const requiresApproval = policy.requireExplicitApproval || aboveThreshold || riskyTerms;

    let approvalEnvelope = null;
    if (approval) {
      approvalEnvelope = verifyApprovalEnvelope(approval, {
        trustedKeys: this.#trustedKeys,
        domain: AP2_DOMAIN,
        protocol: AP2_PROTOCOL,
        now,
        maxSkewMs: policy.maxSkewMs,
      });
      assertBindingFields(approval.binding, {
        cartDigest,
        intentDigest,
        amount: canonicalTotal,
        currency,
        merchantId: cart.merchantId,
      });
    }

    if (requiresApproval && !approval) {
      return {
        outcome: "APPROVAL_REQUIRED",
        code: "HUMAN_APPROVAL_REQUIRED",
        approvalRequest: {
          protocol: AP2_PROTOCOL,
          approvalId: `appr_req_${digestObject({ cartDigest, intentDigest }).slice(7, 23)}`,
          intentId: intent.intentId,
          cartId: cart.cartId,
          merchantId: cart.merchantId,
          amount: canonicalTotal,
          currency,
          cartDigest,
          intentDigest,
          riskWarnings,
          reason: riskyTerms ? "risk_warning_present" : "above_auto_approve_threshold",
        },
      };
    }

    // ---- 10. Commit (single-use) + receipt issuance -----------------------
    this.#usedIntentNonces.add(intent.nonce);
    this.#usedPaymentNonces.add(payment.nonce);

    const issuedAt = new Date(now).toISOString();
    let humanApproval = { required: false };
    if (approval && approvalEnvelope) {
      humanApproval = {
        required: requiresApproval,
        approverId: approvalEnvelope.approverId,
        approvalDigest: approvalEnvelope.approvalDigest,
        approvedAt: approvalEnvelope.approvedAt,
      };
    }
    const receipt = {
      schema: PAY_RECEIPT_SCHEMA,
      protocol: AP2_PROTOCOL,
      receiptId: receiptIdFor(AP2_PROTOCOL, cartDigest, payment.nonce, issuedAt),
      issuedAt,
      status: "EXECUTED",
      merchantId: cart.merchantId,
      intentId: intent.intentId,
      cartId: cart.cartId,
      paymentId: payment.paymentId,
      amount: canonicalTotal,
      currency,
      intentDigest,
      cartDigest,
      nonces: { intent: intent.nonce, payment: payment.nonce },
      riskWarnings,
      humanApproval,
    };
    this.#executedReceipts.push(receipt.receiptId);
    return { outcome: "EXECUTED", receipt };
  }

  #validateShapes({ intent, cart, payment }) {
    const maxBytes = this.#policy.maxPayloadBytes;
    assertMandateHeader(intent, "IntentMandate", "intent");
    assertMandateHeader(cart, "CartMandate", "cart");
    assertMandateHeader(payment, "PaymentMandate", "payment");
    assertPayloadSize(intent, "IntentMandate", maxBytes);
    assertPayloadSize(cart, "CartMandate", maxBytes);
    assertPayloadSize(payment, "PaymentMandate", maxBytes);

    requireString(intent.intentId, "intent.intentId", { maxLen: 128 });
    requireString(intent.issuer, "intent.issuer", { maxLen: 128 });
    requireString(intent.merchantId, "intent.merchantId", { maxLen: 128 });
    if (!isPlainObject(intent.amountRange)) {
      reject("INVALID_MANDATE", "intent.amountRange must be an object.");
    }
    requireString(intent.amountRange.min, "intent.amountRange.min", { maxLen: 64 });
    requireString(intent.amountRange.max, "intent.amountRange.max", { maxLen: 64 });
    requireString(intent.amountRange.currency, "intent.amountRange.currency", { maxLen: 16 });

    requireString(cart.cartId, "cart.cartId", { maxLen: 128 });
    requireString(cart.merchantId, "cart.merchantId", { maxLen: 128 });
    requireString(cart.currency, "cart.currency", { maxLen: 16 });
    requireString(cart.total, "cart.total", { maxLen: 64 });
    if (!Array.isArray(cart.lineItems) || cart.lineItems.length === 0 || cart.lineItems.length > 100) {
      reject("INVALID_CART", "cart.lineItems must contain 1-100 items.");
    }
    if (cart.fees !== undefined && !Array.isArray(cart.fees)) {
      reject("INVALID_CART", "cart.fees must be an array.");
    }
    if (cart.terms !== undefined && !Array.isArray(cart.terms)) {
      reject("INVALID_CART", "cart.terms must be an array.");
    }

    requireString(payment.paymentId, "payment.paymentId", { maxLen: 128 });
    requireString(payment.agentId, "payment.agentId", { maxLen: 128 });
    requireString(payment.payer, "payment.payer", { maxLen: 128 });
    requireString(payment.issuer, "payment.issuer", { maxLen: 128 });
    requireString(payment.merchantId, "payment.merchantId", { maxLen: 128 });
    requireString(payment.currency, "payment.currency", { maxLen: 16 });
    if (typeof payment.amount !== "string") {
      reject("INVALID_AMOUNT", "payment.amount must be a decimal string.");
    }
  }

  #computeCartTotal(cart, currency) {
    let total = 0n;
    for (let i = 0; i < cart.lineItems.length; i += 1) {
      const item = cart.lineItems[i];
      if (!isPlainObject(item)) {
        reject("INVALID_CART", `cart.lineItems[${i}] must be an object.`);
      }
      requireString(item.sku, `cart.lineItems[${i}].sku`, { maxLen: 128 });
      requireString(item.name, `cart.lineItems[${i}].name`, { maxLen: 200 });
      if (!Number.isSafeInteger(item.quantity) || item.quantity < 1 || item.quantity > 1000) {
        reject("INVALID_QUANTITY", `cart.lineItems[${i}].quantity must be an integer in 1..1000.`);
      }
      const unitMinor = parseDecimalMinor(item.unitAmount, currency, {
        field: `cart.lineItems[${i}].unitAmount`,
      });
      total += unitMinor * BigInt(item.quantity);
    }
    for (const [index, fee] of (cart.fees || []).entries()) {
      if (!isPlainObject(fee)) reject("INVALID_CART", `cart.fees[${index}] must be an object.`);
      if (typeof fee.label !== "string" || fee.label.length > 200) {
        reject("INVALID_CART", `cart.fees[${index}].label is invalid.`);
      }
      total += parseDecimalMinor(fee.amount, currency, {
        field: `cart.fees[${index}].amount`,
        allowZero: true,
      });
    }
    if (cart.shipping !== undefined && cart.shipping !== null) {
      if (!isPlainObject(cart.shipping)) {
        reject("INVALID_CART", "cart.shipping must be an object or null.");
      }
      total += parseDecimalMinor(cart.shipping.amount, currency, {
        field: "cart.shipping.amount",
        allowZero: true,
      });
    }
    if (total <= 0n) {
      reject("AMOUNT_NOT_POSITIVE", "Cart total must be greater than zero.");
    }
    return total;
  }
}

export function createAp2Adapter(options = {}) {
  return new Ap2Adapter(options);
}

// Exported for tests / fixtures that need to compare exact timestamps.
export { parseTimestamp };
