/**
 * Local ACP (Agentic Commerce Protocol) checkout-flow adapter.
 *
 * IMPLEMENTATION SCOPE (honest):
 * - This is a LOCAL verification & approval-gate adapter modeling the ACP
 *   checkout-session + delegated payment token flow:
 *     * checkout session validation (status, merchant, currency, totals)
 *     * scoped delegated payment token (`amount_limit`, `currency`,
 *       `merchant_id`, `expires_at`, `single_use`, `idempotency_key`, `scopes`)
 *     * exact-state hash binding of the approved checkout state
 *       (`ACP-CHECKOUT-STATE-V1`) so silent total / line-item / fee / shipping /
 *       terms changes after human approval are rejected as
 *       `CHECKOUT_STATE_DRIFT`
 *     * single-use token + idempotent replay handling (no double charge)
 *     * human-approval gate above an auto-approve threshold + signed
 *       HumanApproval receipt + execution receipt
 * - It is NOT the official OpenAI/Stripe ACP SDK, does NOT create real payment
 *   intents, and does NOT move money. `card_ref` is a simulated reference.
 * - Upstream references: https://github.com/agentic-commerce-protocol/agentic-commerce-protocol
 *   (see `src/protocols/README.md` for the full scope matrix).
 */

import { normalizeIdempotencyKey } from "../core/binding.mjs";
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
  receiptIdFor,
  reject,
  resolveNow,
  verifyApprovalEnvelope,
  verifySignedObject,
} from "./common.mjs";

export const ACP_PROTOCOL = "ACP-LOCAL-V1";
export const ACP_DOMAIN = "TIARA-ACP-LOCAL-V1";
export const ACP_STATE_PROTOCOL = "ACP-CHECKOUT-STATE-V1";
export const ACP_TOKEN_VERSION = "1";
export const ACP_REQUIRED_SCOPE = "checkout:complete";

const DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024;
const DEFAULT_MAX_SKEW_MS = 300_000;

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function requireString(value, field, { maxLen = 256, allowEmpty = false } = {}) {
  if (typeof value !== "string" || value.length > maxLen || (!allowEmpty && value.trim().length === 0)) {
    reject("INVALID_CHECKOUT", `${field} must be a ${allowEmpty ? "" : "non-empty "}string (<= ${maxLen} chars).`);
  }
  return value;
}

function assertPayloadSize(obj, label, maxBytes) {
  if (Buffer.byteLength(canonicalJson(obj), "utf8") > maxBytes) {
    reject("PAYLOAD_TOO_LARGE", `${label} exceeds the ${maxBytes} byte payload limit.`);
  }
}

/**
 * Exact-state hash for an ACP checkout session. Covers every field shown to /
 * approved by the human (line items, fees, shipping, total, terms, notes,
 * expiry, ids). Any post-approval mutation changes this hash.
 */
export function computeAcpStateHash(session) {
  return digestObject({ protocol: ACP_STATE_PROTOCOL, session });
}

export class AcpAdapter {
  #trustedKeys;
  #policy;
  #usedTokens = new Map();
  #idempotency = new Map();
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
      requireSingleUseToken: policy.requireSingleUseToken !== false,
    };
  }

  get executedCount() {
    return this.#executedReceipts.length;
  }

  /**
   * Attempts to complete an ACP checkout. Never throws for protocol/policy
   * violations; returns one of:
   *   { outcome: "EXECUTED", receipt }
   *   { outcome: "APPROVAL_REQUIRED", code: "HUMAN_APPROVAL_REQUIRED", approvalRequest }
   *   { outcome: "IDEMPOTENT_REPLAY", executed: false, code: "IDEMPOTENT_REPLAY", receipt }
   *   { outcome: "REJECTED", code, message }
   */
  completeCheckout({
    session,
    token,
    approval = null,
    idempotencyKey = null,
    stateHash = null,
    requestedScopes = [],
    now,
  } = {}) {
    try {
      return this.#completeCheckout({
        session,
        token,
        approval,
        idempotencyKey,
        stateHash,
        requestedScopes,
        now: resolveNow(now),
      });
    } catch (err) {
      if (err && err.name === "ProtocolRejection") {
        return { outcome: "REJECTED", code: err.code, message: err.message };
      }
      throw err;
    }
  }

  #completeCheckout({ session, token, approval, idempotencyKey, stateHash, requestedScopes, now }) {
    const policy = this.#policy;

    // ---- 1. Structural validation ----------------------------------------
    this.#validateShapes(session, token);

    // ---- 2. Token signature (delegated grantor: user role, token issuer) ---
    verifySignedObject(token, {
      domain: ACP_DOMAIN,
      trustedKeys: this.#trustedKeys,
      role: "user",
      subject: token.issuer,
    });

    // ---- 3. Policy pins: agent, status -----------------------------------
    if (policy.agentId && token.agent_id !== policy.agentId) {
      reject("AGENT_MISMATCH", "Delegated token agent is not the pinned agent.");
    }
    if (session.status !== "open") {
      reject("SESSION_NOT_OPEN", `Checkout session status is "${String(session.status)}", not "open".`);
    }

    // ---- 4. Identity (token issuer must own the checkout account) --------
    if (token.issuer !== session.account_id) {
      reject("ACCOUNT_MISMATCH", "Delegated token issuer does not own the checkout session account.");
    }

    // ---- 5. Merchant binding --------------------------------------------
    if (token.merchant_id !== session.merchant_id) {
      reject("TOKEN_MERCHANT_MISMATCH", "Delegated token merchant_id does not match the checkout session merchant.");
    }
    if (policy.merchantId && session.merchant_id !== policy.merchantId) {
      reject("MERCHANT_MISMATCH", "Checkout merchant does not match the pinned merchantId.");
    }

    // ---- 6. Currency -----------------------------------------------------
    if (token.currency !== session.currency) {
      reject("CURRENCY_MISMATCH", "Token currency does not match the checkout session currency.");
    }
    if (!policy.allowedCurrencies.includes(session.currency)) {
      reject("CURRENCY_NOT_ALLOWED", `Currency ${String(session.currency)} is not allowed by policy.`);
    }
    const currency = session.currency;

    // ---- 7. Freshness / expiry -------------------------------------------
    assertIatNotInFuture({ iat: token.created_at, now, maxSkewMs: policy.maxSkewMs, label: "token.created_at" });
    assertIatNotInFuture({ iat: session.created_at, now, maxSkewMs: policy.maxSkewMs, label: "session.created_at" });
    assertNotExpired({ exp: token.expires_at, now, code: "TOKEN_EXPIRED", label: "token.expires_at" });
    assertNotExpired({ exp: session.expires_at, now, code: "SESSION_EXPIRED", label: "session.expires_at" });

    // ---- 8. Scoped delegation --------------------------------------------
    if (!token.scopes.includes(ACP_REQUIRED_SCOPE)) {
      reject("SCOPE_NOT_GRANTED", `Delegated token does not grant the required "${ACP_REQUIRED_SCOPE}" scope.`);
    }
    if (!Array.isArray(requestedScopes)) {
      reject("INVALID_REQUEST", "requestedScopes must be an array.");
    }
    for (const scope of requestedScopes) {
      if (typeof scope !== "string" || !token.scopes.includes(scope)) {
        reject("SCOPE_INFLATION", `Requested scope "${String(scope)}" was not granted by the delegated token.`);
      }
    }

    // ---- 9. Single-use + idempotency key ---------------------------------
    if (policy.requireSingleUseToken && token.single_use !== true) {
      reject("TOKEN_NOT_SINGLE_USE", "Delegated token must be single_use for checkout completion.");
    }
    const tokenKeyRaw = typeof token.idempotency_key === "string" ? token.idempotency_key : "";
    const rawKey = idempotencyKey === null || idempotencyKey === undefined ? tokenKeyRaw : idempotencyKey;
    let key;
    try {
      key = normalizeIdempotencyKey(rawKey);
    } catch {
      reject("INVALID_IDEMPOTENCY_KEY", "idempotency_key is missing or malformed.");
    }
    if (!key) reject("INVALID_IDEMPOTENCY_KEY", "idempotency_key is required.");
    if (tokenKeyRaw && tokenKeyRaw.trim() !== key) {
      reject("IDEMPOTENCY_KEY_MISMATCH", "Provided idempotency key does not match the delegated token.");
    }

    // ---- 10. Exact-state hash binding (TOCTOU guard) ----------------------
    const currentStateHash = computeAcpStateHash(session);
    if (stateHash !== null && stateHash !== undefined && stateHash !== currentStateHash) {
      reject("CHECKOUT_STATE_DRIFT", "Presented checkout stateHash does not match the current checkout state.");
    }
    let approvalEnvelope = null;
    if (approval) {
      approvalEnvelope = verifyApprovalEnvelope(approval, {
        trustedKeys: this.#trustedKeys,
        domain: ACP_DOMAIN,
        protocol: ACP_PROTOCOL,
        now,
        maxSkewMs: policy.maxSkewMs,
      });
      if (approval.binding.stateHash !== currentStateHash) {
        reject("CHECKOUT_STATE_DRIFT", "Checkout state changed after human approval (state hash mismatch).");
      }
    }

    // ---- 11. Idempotent replay / single-use token -------------------------
    const prior = this.#idempotency.get(key);
    if (prior) {
      if (prior.tokenId === token.token_id && prior.stateHash === currentStateHash) {
        return {
          outcome: "IDEMPOTENT_REPLAY",
          executed: false,
          code: "IDEMPOTENT_REPLAY",
          message: "Duplicate checkout completion replayed with the same idempotency key; returning original receipt without executing again.",
          receipt: prior.receipt,
        };
      }
      reject("IDEMPOTENCY_CONFLICT", "idempotency_key was already used for a different checkout state or token.");
    }
    if (this.#usedTokens.has(token.token_id)) {
      reject("TOKEN_ALREADY_USED", "Delegated single-use token was already consumed.");
    }

    // ---- 12. Money validation --------------------------------------------
    const computedTotalMinor = this.#computeSessionTotal(session, currency);
    const declaredTotalMinor = parseDecimalMinor(session.total, currency, { field: "session.total" });
    if (declaredTotalMinor !== computedTotalMinor) {
      reject("CHECKOUT_TOTAL_MISMATCH", "Declared checkout total does not equal the sum of line items, fees and shipping.");
    }
    const tokenLimitMinor = parseDecimalMinor(token.amount_limit, currency, {
      field: "token.amount_limit",
    });
    if (computedTotalMinor > tokenLimitMinor) {
      reject("TOKEN_AMOUNT_LIMIT_EXCEEDED", "Checkout total exceeds the delegated token amount_limit.");
    }
    if (policy.maxAmount !== null) {
      const policyCap = parseDecimalMinor(policy.maxAmount, currency, { field: "policy.maxAmount" });
      if (computedTotalMinor > policyCap) {
        reject("POLICY_CAP_EXCEEDED", "Checkout total exceeds the adapter policy maxAmount.");
      }
    }
    const canonicalTotal = formatMinor(computedTotalMinor, currency);

    if (approval) {
      assertBindingFields(approval.binding, {
        tokenId: token.token_id,
        idempotencyKey: key,
        amount: canonicalTotal,
        currency,
        merchantId: session.merchant_id,
      });
    }

    // ---- 13. Human approval gate -----------------------------------------
    const thresholdMinor = parseDecimalMinor(policy.autoApproveBelow, currency, {
      field: "policy.autoApproveBelow",
      allowZero: true,
    });
    const requiresApproval = policy.requireExplicitApproval || computedTotalMinor > thresholdMinor;
    if (requiresApproval && !approval) {
      return {
        outcome: "APPROVAL_REQUIRED",
        code: "HUMAN_APPROVAL_REQUIRED",
        approvalRequest: {
          protocol: ACP_PROTOCOL,
          approvalId: `appr_req_${currentStateHash.slice(7, 23)}`,
          checkoutSessionId: session.checkout_session_id,
          tokenId: token.token_id,
          merchantId: session.merchant_id,
          amount: canonicalTotal,
          currency,
          stateHash: currentStateHash,
          idempotencyKey: key,
        },
      };
    }

    // ---- 14. Commit + receipt --------------------------------------------
    this.#usedTokens.set(token.token_id, { stateHash: currentStateHash, idempotencyKey: key });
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
      protocol: ACP_PROTOCOL,
      receiptId: receiptIdFor(ACP_PROTOCOL, currentStateHash, key, issuedAt),
      issuedAt,
      status: "EXECUTED",
      checkoutSessionId: session.checkout_session_id,
      merchantId: session.merchant_id,
      tokenId: token.token_id,
      amount: canonicalTotal,
      currency,
      stateHash: currentStateHash,
      idempotencyKey: key,
      humanApproval,
    };
    this.#idempotency.set(key, {
      tokenId: token.token_id,
      stateHash: currentStateHash,
      receipt,
    });
    this.#executedReceipts.push(receipt.receiptId);
    return { outcome: "EXECUTED", receipt };
  }

  #validateShapes(session, token) {
    const maxBytes = this.#policy.maxPayloadBytes;
    if (!isPlainObject(session)) reject("INVALID_CHECKOUT", "Checkout session is missing.");
    if (!isPlainObject(token)) reject("INVALID_TOKEN", "Delegated payment token is missing.");
    assertPayloadSize(session, "Checkout session", maxBytes);
    assertPayloadSize(token, "Delegated token", maxBytes);

    if (token.type !== "DelegatedPaymentToken") {
      reject("INVALID_TOKEN_TYPE", "token.type must be DelegatedPaymentToken.");
    }
    if (token.version !== ACP_TOKEN_VERSION) {
      reject("UNSUPPORTED_VERSION", `token.version must be ${ACP_TOKEN_VERSION}.`);
    }
    requireString(token.token_id, "token.token_id", { maxLen: 128 });
    requireString(token.issuer, "token.issuer", { maxLen: 128 });
    requireString(token.agent_id, "token.agent_id", { maxLen: 128 });
    requireString(token.merchant_id, "token.merchant_id", { maxLen: 128 });
    requireString(token.currency, "token.currency", { maxLen: 16 });
    requireString(token.amount_limit, "token.amount_limit", { maxLen: 64 });
    requireString(token.expires_at, "token.expires_at", { maxLen: 64 });
    requireString(token.created_at, "token.created_at", { maxLen: 64 });
    if (typeof token.single_use !== "boolean") {
      reject("INVALID_TOKEN", "token.single_use must be a boolean.");
    }
    if (!Array.isArray(token.scopes)) {
      reject("INVALID_TOKEN", "token.scopes must be an array.");
    }
    if (typeof token.idempotency_key !== "string") {
      reject("INVALID_IDEMPOTENCY_KEY", "token.idempotency_key must be a string.");
    }

    requireString(session.checkout_session_id, "session.checkout_session_id", { maxLen: 128 });
    requireString(session.merchant_id, "session.merchant_id", { maxLen: 128 });
    requireString(session.account_id, "session.account_id", { maxLen: 128 });
    requireString(session.status, "session.status", { maxLen: 32 });
    requireString(session.currency, "session.currency", { maxLen: 16 });
    requireString(session.total, "session.total", { maxLen: 64 });
    requireString(session.expires_at, "session.expires_at", { maxLen: 64 });
    requireString(session.created_at, "session.created_at", { maxLen: 64 });
    requireString(session.terms, "session.terms", { maxLen: 4000, allowEmpty: true });
    requireString(session.notes, "session.notes", { maxLen: 4000, allowEmpty: true });
    if (!Array.isArray(session.line_items) || session.line_items.length === 0 || session.line_items.length > 100) {
      reject("INVALID_CHECKOUT", "session.line_items must contain 1-100 items.");
    }
    if (session.fees !== undefined && !Array.isArray(session.fees)) {
      reject("INVALID_CHECKOUT", "session.fees must be an array.");
    }
  }

  #computeSessionTotal(session, currency) {
    let total = 0n;
    for (let i = 0; i < session.line_items.length; i += 1) {
      const item = session.line_items[i];
      if (!isPlainObject(item)) reject("INVALID_CHECKOUT", `session.line_items[${i}] must be an object.`);
      requireString(item.id, `session.line_items[${i}].id`, { maxLen: 128 });
      requireString(item.sku, `session.line_items[${i}].sku`, { maxLen: 128 });
      requireString(item.name, `session.line_items[${i}].name`, { maxLen: 200 });
      if (!Number.isSafeInteger(item.quantity) || item.quantity < 1 || item.quantity > 1000) {
        reject("INVALID_QUANTITY", `session.line_items[${i}].quantity must be an integer in 1..1000.`);
      }
      if (typeof item.unit_amount !== "string") {
        reject("INVALID_AMOUNT", `session.line_items[${i}].unit_amount must be a decimal string.`);
      }
      const unitMinor = parseDecimalMinor(item.unit_amount, currency, {
        field: `session.line_items[${i}].unit_amount`,
      });
      total += unitMinor * BigInt(item.quantity);
    }
    for (const [index, fee] of (session.fees || []).entries()) {
      if (!isPlainObject(fee)) reject("INVALID_CHECKOUT", `session.fees[${index}] must be an object.`);
      if (typeof fee.label !== "string" || fee.label.length > 200) {
        reject("INVALID_CHECKOUT", `session.fees[${index}].label is invalid.`);
      }
      total += parseDecimalMinor(fee.amount, currency, {
        field: `session.fees[${index}].amount`,
        allowZero: true,
      });
    }
    if (session.shipping !== undefined && session.shipping !== null) {
      if (!isPlainObject(session.shipping)) {
        reject("INVALID_CHECKOUT", "session.shipping must be an object or null.");
      }
      total += parseDecimalMinor(session.shipping.amount, currency, {
        field: "session.shipping.amount",
        allowZero: true,
      });
    }
    if (total <= 0n) {
      reject("AMOUNT_NOT_POSITIVE", "Checkout total must be greater than zero.");
    }
    return total;
  }
}

export function createAcpAdapter(options = {}) {
  return new AcpAdapter(options);
}

// Re-exported for callers that only import this adapter module.
export { assertNonce };
