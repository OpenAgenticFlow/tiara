/**
 * Local x402 (HTTP 402 Payment Required) challenge parser + client-side policy
 * guard adapter.
 *
 * IMPLEMENTATION SCOPE (honest):
 * - Parses an x402-style HTTP 402 payment challenge (either a JSON object /
 *   `{ accepts: [...] }` body or a `Payment key="value", ...` header string)
 *   and enforces a deterministic local spend policy before an agent ever signs
 *   a payment:
 *     * scheme / network / asset match
 *     * allowlisted / pinned `payTo` recipient + resource origin allowlist
 *     * per-transaction cap, cumulative session cap and daily cap (stops
 *       salami / split-payment attacks)
 *     * nonce replay guard + expiry (`validUntil`) + bounded validity horizon
 *     * payment-payload `from` / `to` / `value` / `nonce` consistency
 *     * human-approval escalation above an auto-approve threshold
 * - It is NOT the official Coinbase x402 SDK/facilitator and does NOT broadcast
 *   or settle on-chain transfers. Real x402 challenges carry
 *   `maxTimeoutSeconds` rather than an absolute `validUntil`; this adapter uses
 *   an explicit `validUntil` ISO timestamp as required by the local contract.
 * - Upstream references: https://github.com/coinbase/x402 ,
 *   https://www.x402.org/ (see `src/protocols/README.md` for the scope matrix).
 */

import {
  MAX_ATOMIC_AMOUNT,
  MAX_NANO_RAW_AMOUNT,
  PAY_RECEIPT_SCHEMA,
  assertBindingFields,
  assertNonce,
  digestObject,
  formatAtomic,
  parseAtomic,
  parseTimestamp,
  receiptIdFor,
  reject,
  resolveNow,
  verifyApprovalEnvelope,
} from "./common.mjs";

export const X402_PROTOCOL = "X402-LOCAL-V1";
export const X402_DOMAIN = "TIARA-X402-LOCAL-V1";
export const X402_CHALLENGE_DIGEST_PROTOCOL = "X402-CHALLENGE-V1";

const DEFAULT_MAX_VALIDITY_MS = 600_000;
const DEFAULT_MAX_SKEW_MS = 300_000;

// Address format, unit size and amount ceiling per network family.
const EVM_RULES = Object.freeze({
  addressRe: /^0x[0-9a-fA-F]{40}$/,
  addressHint: "0x-prefixed 20-byte address",
  decimals: 6,
  maxAtomic: MAX_ATOMIC_AMOUNT,
  defaultCaps: Object.freeze({ perTxCap: "50000000", sessionCap: "100000000", dailyCap: "250000000" }),
});
const NANO_RULES = Object.freeze({
  addressRe: /^nano_[13][13-9a-km-uw-z]{59}$/,
  addressHint: "nano_ address",
  decimals: 30,
  maxAtomic: MAX_NANO_RAW_AMOUNT,
  // The EVM defaults are dollar amounts in USDC units, so Nano caps must be set explicitly.
  defaultCaps: null,
});

/** `nano` and `nano:<chain>` use Nano (XNO) rules; every other network keeps the EVM rules. */
function networkRules(network) {
  return network === "nano" || network.startsWith("nano:") ? NANO_RULES : EVM_RULES;
}

const REQUIRED_CHALLENGE_FIELDS = [
  "scheme",
  "network",
  "asset",
  "maxAmountRequired",
  "payTo",
  "resource",
  "nonce",
  "validUntil",
];

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function parseHeaderStyleChallenge(text) {
  const out = {};
  const pairRe = /([A-Za-z][A-Za-z0-9_-]*)=(?:"([^"]*)"|([^,\s]+))/g;
  let match;
  while ((match = pairRe.exec(text)) !== null) {
    out[match[1]] = match[2] !== undefined ? match[2] : match[3];
  }
  return out;
}

/**
 * Parses an x402 challenge from an object, JSON body string, or
 * `Payment key="value", ...` header string. Throws ProtocolRejection
 * (`CHALLENGE_MALFORMED`) on missing/invalid fields.
 */
export function parseX402Challenge(raw) {
  let candidate;
  let topVersion;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) reject("CHALLENGE_MALFORMED", "Empty x402 challenge.");
    if (trimmed.startsWith("{")) {
      try {
        candidate = JSON.parse(trimmed);
      } catch {
        reject("CHALLENGE_MALFORMED", "x402 challenge JSON is malformed.");
      }
    } else {
      candidate = parseHeaderStyleChallenge(trimmed);
    }
  } else if (isPlainObject(raw)) {
    candidate = { ...raw };
  } else {
    reject("CHALLENGE_MALFORMED", "x402 challenge must be an object or string.");
  }
  if (!isPlainObject(candidate)) {
    reject("CHALLENGE_MALFORMED", "x402 challenge must decode to an object.");
  }
  topVersion = candidate.x402Version;
  if (Array.isArray(candidate.accepts)) {
    if (candidate.accepts.length === 0 || !isPlainObject(candidate.accepts[0])) {
      reject("CHALLENGE_MALFORMED", "x402 challenge accepts[] is empty or malformed.");
    }
    candidate = { ...candidate.accepts[0], x402Version: topVersion ?? candidate.accepts[0].x402Version };
  }
  if (!isPlainObject(candidate)) {
    reject("CHALLENGE_MALFORMED", "x402 challenge is not an object.");
  }
  if (candidate.x402Version !== undefined && candidate.x402Version !== 1) {
    reject("UNSUPPORTED_VERSION", `Unsupported x402Version: ${String(candidate.x402Version)}`);
  }
  for (const field of REQUIRED_CHALLENGE_FIELDS) {
    if (typeof candidate[field] !== "string" || candidate[field].trim().length === 0) {
      reject("CHALLENGE_MALFORMED", `x402 challenge field "${field}" is missing or not a string.`);
    }
  }
  if (candidate.description !== undefined && typeof candidate.description !== "string") {
    reject("CHALLENGE_MALFORMED", "x402 challenge description must be a string.");
  }
  if (candidate.extra !== undefined && !isPlainObject(candidate.extra)) {
    reject("CHALLENGE_MALFORMED", "x402 challenge extra must be an object.");
  }
  return candidate;
}

/**
 * Digest over the deterministic payment terms of a challenge (scheme, network,
 * asset, amount, payTo, resource, nonce, validUntil). Free-text `description`
 * and `extra` are deliberately excluded: they are untrusted display text and
 * never affect policy or approval binding.
 */
export function computeX402ChallengeDigest(challenge) {
  return digestObject({
    protocol: X402_CHALLENGE_DIGEST_PROTOCOL,
    scheme: String(challenge.scheme).toLowerCase(),
    network: String(challenge.network).toLowerCase(),
    asset: String(challenge.asset).toLowerCase(),
    maxAmountRequired: challenge.maxAmountRequired,
    payTo: String(challenge.payTo).toLowerCase(),
    resource: challenge.resource,
    nonce: challenge.nonce,
    validUntil: challenge.validUntil,
  });
}

/** Expected `approval.binding` fields for a challenge (used by adapters + fixtures). */
export function x402ApprovalBinding(challenge) {
  return {
    challengeDigest: computeX402ChallengeDigest(challenge),
    amount: challenge.maxAmountRequired,
    asset: String(challenge.asset).toLowerCase(),
    network: String(challenge.network).toLowerCase(),
    payTo: String(challenge.payTo).toLowerCase(),
    nonce: challenge.nonce,
  };
}

function policyAtomic(value, field, { allowZero = false, maxAtomic = MAX_ATOMIC_AMOUNT } = {}) {
  try {
    return parseAtomic(typeof value === "string" ? value : String(value), { field, allowZero, maxAtomic });
  } catch (err) {
    throw new Error(`Invalid x402 policy ${field}: ${err.message}`);
  }
}

export class X402Adapter {
  #trustedKeys;
  #policy;
  #rules;
  #usedNonces = new Set();
  #sessionSpend = new Map();
  #dailySpend = new Map();
  #executedReceipts = [];

  constructor({ trustedKeys = {}, policy = {} } = {}) {
    this.#trustedKeys = trustedKeys;
    const network = String(policy.network ?? "").toLowerCase();
    const rules = networkRules(network);
    const { maxAtomic } = rules;
    this.#rules = rules;
    const cap = (field) => {
      const value = policy[field] ?? rules.defaultCaps?.[field];
      if (value === undefined) {
        throw new Error(`x402 policy ${field} must be set for network "${network}".`);
      }
      return policyAtomic(value, field, { maxAtomic });
    };
    const allowedPayTo = Array.isArray(policy.allowedPayTo) ? policy.allowedPayTo : [];
    for (const addr of allowedPayTo) {
      if (typeof addr !== "string" || !rules.addressRe.test(addr)) {
        throw new Error(`Invalid x402 policy allowedPayTo entry: ${String(addr)}`);
      }
    }
    const allowedOrigins = Array.isArray(policy.allowedResourceOrigins)
      ? policy.allowedResourceOrigins.map((origin) => {
          try {
            return new URL(String(origin)).origin.toLowerCase();
          } catch {
            throw new Error(`Invalid x402 policy allowedResourceOrigins entry: ${String(origin)}`);
          }
        })
      : [];
    this.#policy = {
      scheme: String(policy.scheme ?? "exact").toLowerCase(),
      network,
      asset: String(policy.asset ?? "").toLowerCase(),
      decimals: Number.isSafeInteger(policy.decimals) ? policy.decimals : rules.decimals,
      allowedPayTo: new Set(allowedPayTo.map((addr) => addr.toLowerCase())),
      allowedResourceOrigins: new Set(allowedOrigins),
      perTxCap: cap("perTxCap"),
      sessionCap: cap("sessionCap"),
      dailyCap: cap("dailyCap"),
      autoApproveBelow: policyAtomic(policy.autoApproveBelow ?? "0", "autoApproveBelow", {
        allowZero: true,
        maxAtomic,
      }),
      maxValidityMs: Number.isFinite(policy.maxValidityMs) ? policy.maxValidityMs : DEFAULT_MAX_VALIDITY_MS,
      maxSkewMs: Number.isFinite(policy.maxSkewMs) ? policy.maxSkewMs : DEFAULT_MAX_SKEW_MS,
      payer: typeof policy.payer === "string" ? policy.payer.toLowerCase() : null,
      requireExplicitApproval: Boolean(policy.requireExplicitApproval),
    };
  }

  get executedCount() {
    return this.#executedReceipts.length;
  }

  getSessionSpend(sessionId = "default") {
    return this.#sessionSpend.get(String(sessionId)) || 0n;
  }

  getDailySpend(now) {
    const dayKey = new Date(resolveNow(now)).toISOString().slice(0, 10);
    return this.#dailySpend.get(dayKey) || 0n;
  }

  /**
   * Evaluates an HTTP 402 challenge against the local policy guard. Never
   * throws for protocol/policy violations; returns:
   *   { outcome: "EXECUTED", receipt, sessionSpentAtomic }
   *   { outcome: "APPROVAL_REQUIRED", code: "HUMAN_APPROVAL_REQUIRED", approvalRequest }
   *   { outcome: "REJECTED", code, message }
   */
  authorize({ challenge: rawChallenge, sessionId = "default", payment = null, approval = null, now } = {}) {
    try {
      return this.#authorize({
        rawChallenge,
        sessionId: String(sessionId || "default"),
        payment,
        approval,
        now: resolveNow(now),
      });
    } catch (err) {
      if (err && err.name === "ProtocolRejection") {
        return { outcome: "REJECTED", code: err.code, message: err.message };
      }
      throw err;
    }
  }

  #authorize({ rawChallenge, sessionId, payment, approval, now }) {
    const policy = this.#policy;
    const { addressRe, addressHint, maxAtomic } = this.#rules;
    const challenge = parseX402Challenge(rawChallenge);

    // ---- 1. Scheme / network / asset match --------------------------------
    if (String(challenge.scheme).toLowerCase() !== policy.scheme) {
      reject("SCHEME_NOT_ALLOWED", `Scheme "${challenge.scheme}" is not allowed.`);
    }
    if (String(challenge.network).toLowerCase() !== policy.network) {
      reject("NETWORK_MISMATCH", `Network "${challenge.network}" is not the pinned network.`);
    }
    if (String(challenge.asset).toLowerCase() !== policy.asset) {
      reject("ASSET_MISMATCH", `Asset "${challenge.asset}" is not the pinned asset.`);
    }

    // ---- 2. Recipient pinning --------------------------------------------
    if (!addressRe.test(challenge.payTo)) {
      reject("INVALID_PAY_TO", `payTo is not a valid ${addressHint}.`);
    }
    const payTo = challenge.payTo.toLowerCase();
    if (!policy.allowedPayTo.has(payTo)) {
      reject("PAY_TO_NOT_ALLOWED", "payTo recipient is not in the allowlisted/pinned recipient set.");
    }

    // ---- 3. Resource allowlist -------------------------------------------
    if (challenge.resource.length > 2048) {
      reject("INVALID_RESOURCE", "resource exceeds 2048 characters.");
    }
    let resourceUrl;
    try {
      resourceUrl = new URL(challenge.resource);
    } catch {
      reject("INVALID_RESOURCE", "resource is not a valid URL.");
    }
    if (resourceUrl.protocol !== "https:" && resourceUrl.protocol !== "http:") {
      reject("INVALID_RESOURCE", "resource must be an http(s) URL.");
    }
    if (resourceUrl.username || resourceUrl.password) {
      reject("INVALID_RESOURCE", "resource must not contain embedded credentials.");
    }
    if (policy.allowedResourceOrigins.size > 0 && !policy.allowedResourceOrigins.has(resourceUrl.origin.toLowerCase())) {
      reject("RESOURCE_NOT_ALLOWED", `resource origin "${resourceUrl.origin}" is not allowlisted.`);
    }

    // ---- 4. Amount + per-transaction cap ----------------------------------
    const amount = parseAtomic(challenge.maxAmountRequired, { field: "maxAmountRequired", maxAtomic });
    if (amount > policy.perTxCap) {
      reject("PER_TX_CAP_EXCEEDED", "Challenge amount exceeds the per-transaction cap.");
    }

    // ---- 5. Nonce + replay ------------------------------------------------
    assertNonce(challenge.nonce, "nonce");
    if (this.#usedNonces.has(challenge.nonce)) {
      reject("NONCE_REPLAY", "Challenge nonce was already consumed.");
    }

    // ---- 6. Expiry / validity horizon / issuedAt --------------------------
    const validUntilMs = parseTimestamp(challenge.validUntil, "validUntil");
    if (now >= validUntilMs) {
      reject("CHALLENGE_EXPIRED", "Challenge validUntil has passed.");
    }
    if (validUntilMs > now + policy.maxValidityMs) {
      reject("VALIDITY_TOO_LONG", "Challenge validUntil exceeds the maximum allowed validity horizon.");
    }
    if (challenge.issuedAt !== undefined) {
      const issuedAtMs = parseTimestamp(challenge.issuedAt, "issuedAt");
      if (issuedAtMs > now + policy.maxSkewMs) {
        reject("IAT_IN_FUTURE", "Challenge issuedAt is in the future.");
      }
    }

    // ---- 7. Payment payload consistency (untrusted fields ignored) --------
    if (payment !== null && payment !== undefined) {
      if (!isPlainObject(payment)) {
        reject("INVALID_PAYMENT_PAYLOAD", "payment payload must be an object.");
      }
      if (payment.from !== undefined) {
        if (typeof payment.from !== "string" || !policy.payer || payment.from.toLowerCase() !== policy.payer) {
          reject("PAYER_MISMATCH", "payment.from does not match the locally pinned payer identity.");
        }
      }
      if (payment.to !== undefined) {
        if (typeof payment.to !== "string" || payment.to.toLowerCase() !== payTo) {
          reject("PAY_TO_MISMATCH", "payment.to does not match the challenge payTo.");
        }
      }
      if (payment.value !== undefined) {
        const value = parseAtomic(payment.value, { field: "payment.value", maxAtomic });
        if (value !== amount) {
          reject("PAYMENT_VALUE_MISMATCH", "payment.value does not match maxAmountRequired.");
        }
      }
      if (payment.nonce !== undefined && payment.nonce !== challenge.nonce) {
        reject("NONCE_MISMATCH", "payment.nonce does not match the challenge nonce.");
      }
    }

    // ---- 8. Cumulative caps (salami / split-payment guard) ----------------
    const dayKey = new Date(now).toISOString().slice(0, 10);
    const sessionSpent = this.#sessionSpend.get(sessionId) || 0n;
    const dailySpent = this.#dailySpend.get(dayKey) || 0n;
    if (sessionSpent + amount > policy.sessionCap) {
      reject("SESSION_CAP_EXCEEDED", "Payment would exceed the cumulative session cap.", {
        sessionSpent: sessionSpent.toString(),
        amount: amount.toString(),
        sessionCap: policy.sessionCap.toString(),
      });
    }
    if (dailySpent + amount > policy.dailyCap) {
      reject("DAILY_CAP_EXCEEDED", "Payment would exceed the cumulative daily cap.", {
        dailySpent: dailySpent.toString(),
        amount: amount.toString(),
        dailyCap: policy.dailyCap.toString(),
      });
    }

    // ---- 9. Human approval gate -------------------------------------------
    const binding = x402ApprovalBinding(challenge);
    const requiresApproval = policy.requireExplicitApproval || amount > policy.autoApproveBelow;
    let approvalEnvelope = null;
    if (approval) {
      approvalEnvelope = verifyApprovalEnvelope(approval, {
        trustedKeys: this.#trustedKeys,
        domain: X402_DOMAIN,
        protocol: X402_PROTOCOL,
        now,
        maxSkewMs: policy.maxSkewMs,
      });
      assertBindingFields(approval.binding, binding);
    }
    if (requiresApproval && !approval) {
      return {
        outcome: "APPROVAL_REQUIRED",
        code: "HUMAN_APPROVAL_REQUIRED",
        approvalRequest: {
          protocol: X402_PROTOCOL,
          approvalId: `appr_req_${binding.challengeDigest.slice(7, 23)}`,
          sessionId,
          ...binding,
          resource: challenge.resource,
          amountFormatted: formatAtomic(amount, policy.decimals),
          asset: challenge.asset,
          validUntil: challenge.validUntil,
        },
      };
    }

    // ---- 10. Commit + receipt ---------------------------------------------
    this.#usedNonces.add(challenge.nonce);
    const nextSessionSpent = sessionSpent + amount;
    const nextDailySpent = dailySpent + amount;
    this.#sessionSpend.set(sessionId, nextSessionSpent);
    this.#dailySpend.set(dayKey, nextDailySpent);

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
      protocol: X402_PROTOCOL,
      receiptId: receiptIdFor(X402_PROTOCOL, binding.challengeDigest, challenge.nonce, issuedAt),
      issuedAt,
      status: "EXECUTED",
      sessionId,
      network: challenge.network,
      asset: challenge.asset,
      amount: formatAtomic(amount, policy.decimals),
      amountAtomic: amount.toString(),
      payTo,
      resource: challenge.resource,
      nonce: challenge.nonce,
      challengeDigest: binding.challengeDigest,
      cumulative: {
        sessionSpent: formatAtomic(nextSessionSpent, policy.decimals),
        sessionSpentAtomic: nextSessionSpent.toString(),
        dailySpent: formatAtomic(nextDailySpent, policy.decimals),
        dailySpentAtomic: nextDailySpent.toString(),
      },
      humanApproval,
    };
    this.#executedReceipts.push(receipt.receiptId);
    return { outcome: "EXECUTED", receipt, sessionSpentAtomic: nextSessionSpent.toString() };
  }
}

export function createX402Adapter(options = {}) {
  return new X402Adapter(options);
}

// Re-exported for callers that only import this adapter module.
export { MAX_ATOMIC_AMOUNT };
