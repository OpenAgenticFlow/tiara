/**
 * Shared zero-dependency primitives for the local payment protocol adapters
 * (AP2, ACP, x402).
 *
 * Scope note (read `src/protocols/README.md`): these adapters are LOCAL
 * verification and approval-gate implementations of the core protocol
 * semantics. They are NOT official/certified SDKs and do NOT talk to live
 * settlement rails. Signing uses Node's built-in Ed25519 keys with a local
 * domain-separated signing convention (`TIARA-*-LOCAL-*`); upstream specs use
 * their own JWS / W3C VC / EIP-712 signature envelopes.
 */

import crypto from "node:crypto";

export const PAY_RECEIPT_SCHEMA = "TIARA-PAY-RECEIPT-V1";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/**
 * Error type thrown internally by adapters for every protocol/policy
 * rejection. Adapters convert this into `{ outcome: "REJECTED", code, message }`
 * at their public boundary so a malicious payload never crashes a caller.
 */
export class ProtocolRejection extends Error {
  constructor(code, message, details = null) {
    super(message);
    this.name = "ProtocolRejection";
    this.code = code;
    this.details = details;
  }
}

export function reject(code, message, details = null) {
  throw new ProtocolRejection(code, message, details);
}

// ---------------------------------------------------------------------------
// Canonical JSON + digests
// ---------------------------------------------------------------------------

function canonicalizeValue(value, depth) {
  if (depth > 12) {
    reject("PAYLOAD_TOO_DEEP", "Payload nesting depth exceeds 12.");
  }
  if (value === null) return null;
  const kind = typeof value;
  if (kind === "string" || kind === "boolean") return value;
  if (kind === "number") {
    if (!Number.isFinite(value)) {
      reject("INVALID_CANONICAL_VALUE", "Canonical payload cannot contain NaN or Infinity.");
    }
    if (!Number.isSafeInteger(value)) {
      reject("INVALID_CANONICAL_VALUE", "Canonical payload numbers must be safe integers (amounts are decimal strings).");
    }
    return value;
  }
  if (kind === "bigint") {
    reject("INVALID_CANONICAL_VALUE", "BigInt is not valid canonical JSON.");
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item, depth + 1));
  }
  if (kind === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (FORBIDDEN_KEYS.has(key)) {
        reject("FORBIDDEN_KEY", `Forbidden key in canonical payload: ${key}`);
      }
      const v = value[key];
      if (v === undefined) continue;
      out[key] = canonicalizeValue(v, depth + 1);
    }
    return out;
  }
  reject("INVALID_CANONICAL_VALUE", `Unsupported value type in canonical payload: ${kind}`);
}

/** Deterministic canonical JSON: recursively sorted object keys, no floats/NaN. */
export function canonicalJson(value) {
  return JSON.stringify(canonicalizeValue(value, 0));
}

export function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

/** Returns `sha256:<hex>` over the canonical JSON serialization of `value`. */
export function digestObject(value) {
  return `sha256:${sha256Hex(Buffer.from(canonicalJson(value), "utf8"))}`;
}

// ---------------------------------------------------------------------------
// Ed25519 keys + signatures (local convention)
// ---------------------------------------------------------------------------

/** 16-hex key id derived from the SPKI public key PEM (same convention as src/core/policy-signing.mjs). */
export function keyIdFor(publicKeyPem) {
  return sha256Hex(Buffer.from(String(publicKeyPem), "utf8")).slice(0, 16);
}

/** Generates an Ed25519 keypair for local test / adapter use. */
export function generateEd25519Keypair({ role = "user", subject = "" } = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  return {
    algorithm: "Ed25519",
    role,
    subject,
    keyId: keyIdFor(publicKeyPem),
    publicKeyPem,
    privateKeyPem,
  };
}

function unsignedCopy(obj) {
  const { signature, ...unsigned } = obj;
  return unsigned;
}

function signingPayload(domain, unsigned) {
  return Buffer.from(`${domain}\n${canonicalJson(unsigned)}`, "utf8");
}

/** Returns a shallow copy of `obj` with a detached Ed25519 `signature` block attached. */
export function signObject(obj, { privateKeyPem, keyId, domain }) {
  if (!privateKeyPem || !keyId || !domain) {
    throw new Error("signObject requires privateKeyPem, keyId and domain.");
  }
  const unsigned = unsignedCopy(obj);
  const signature = crypto.sign(
    null,
    signingPayload(domain, unsigned),
    crypto.createPrivateKey(privateKeyPem),
  );
  return {
    ...unsigned,
    signature: {
      alg: "Ed25519",
      keyId,
      value: signature.toString("base64"),
    },
  };
}

const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function verifyObjectSignature(obj, { publicKeyPem, domain }) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    reject("SIGNATURE_MISSING", "Signed object is missing.");
  }
  const sig = obj.signature;
  if (!sig || typeof sig !== "object" || Array.isArray(sig)) {
    reject("SIGNATURE_MISSING", "Signature block is missing.");
  }
  if (sig.alg !== "Ed25519") {
    reject("UNSUPPORTED_SIGNATURE_ALG", `Unsupported signature algorithm: ${String(sig.alg)}`);
  }
  if (typeof sig.value !== "string" || sig.value.length === 0 || !BASE64_RE.test(sig.value)) {
    reject("SIGNATURE_MALFORMED", "Signature value is not valid base64.");
  }
  const sigBuf = Buffer.from(sig.value, "base64");
  if (sigBuf.length !== 64) {
    reject("SIGNATURE_MALFORMED", "Ed25519 signature must decode to exactly 64 bytes.");
  }
  let ok = false;
  try {
    ok = crypto.verify(
      null,
      signingPayload(domain, unsignedCopy(obj)),
      crypto.createPublicKey(publicKeyPem),
      sigBuf,
    );
  } catch {
    ok = false;
  }
  if (!ok) {
    reject("SIGNATURE_INVALID", "Signature does not verify against the trusted key.");
  }
  return true;
}

/**
 * Verifies a signed object against the trusted key registry and checks the
 * key's role/subject: the key that signed an IntentMandate must belong to the
 * `user` role and to that mandate's issuer, a CartMandate must be signed by a
 * `merchant` key bound to that merchantId, and so on.
 */
export function verifySignedObject(obj, { domain, trustedKeys, role, subject }) {
  const sig = obj && typeof obj === "object" ? obj.signature : null;
  if (!sig || typeof sig !== "object" || typeof sig.keyId !== "string") {
    reject("SIGNATURE_MISSING", "Signature block with keyId is missing.");
  }
  const entry = trustedKeys ? trustedKeys[sig.keyId] : null;
  if (!entry || typeof entry.publicKeyPem !== "string") {
    reject("UNTRUSTED_KEY", `Signing key ${sig.keyId} is not in the trusted key registry.`);
  }
  if (role !== undefined && entry.role !== role) {
    reject("SIGNER_ROLE_MISMATCH", `Key ${sig.keyId} role "${entry.role}" cannot sign a ${role} object.`);
  }
  if (subject !== undefined && entry.subject !== subject) {
    reject("SIGNER_SUBJECT_MISMATCH", `Key ${sig.keyId} belongs to "${entry.subject}", not "${subject}".`);
  }
  verifyObjectSignature(obj, { publicKeyPem: entry.publicKeyPem, domain });
  return { keyId: sig.keyId, role: entry.role, subject: entry.subject };
}

// ---------------------------------------------------------------------------
// Time helpers
// ---------------------------------------------------------------------------

export function parseTimestamp(value, field) {
  if (typeof value !== "string" || value.trim().length === 0) {
    reject("INVALID_TIMESTAMP", `${field} must be an ISO-8601 timestamp string.`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    reject("INVALID_TIMESTAMP", `${field} is not a parseable timestamp.`);
  }
  return ms;
}

export function resolveNow(now) {
  if (now === undefined || now === null) return Date.now();
  if (typeof now === "number" && Number.isFinite(now)) return now;
  return parseTimestamp(now, "now");
}

export function assertIatNotInFuture({ iat, now, maxSkewMs, label = "iat" }) {
  const iatMs = parseTimestamp(iat, label);
  if (iatMs > now + maxSkewMs) {
    reject("IAT_IN_FUTURE", `${label} is more than ${maxSkewMs}ms in the future.`);
  }
  return iatMs;
}

export function assertNotExpired({ exp, now, code = "EXPIRED", label = "exp" }) {
  const expMs = parseTimestamp(exp, label);
  if (now >= expMs) {
    reject(code, `${label} has expired.`);
  }
  return expMs;
}

// ---------------------------------------------------------------------------
// Money helpers (BigInt minor units; never floats)
// ---------------------------------------------------------------------------

export const CURRENCY_DECIMALS = Object.freeze({
  USD: 2,
  EUR: 2,
  JPY: 0,
  KRW: 0,
  USDC: 6,
});

// Absurd-value ceilings that also catch 2^53+ overflow payloads.
export const MAX_DECIMAL_MINOR = 10n ** 15n; // 10 trillion whole units at 2 decimals
export const MAX_ATOMIC_AMOUNT = 10n ** 15n; // 1 billion USDC at 6 decimals
export const MAX_NANO_RAW_AMOUNT = 2n ** 128n - 1n; // Nano (XNO) balances are 128-bit; 1 XNO = 10^30 raw

/**
 * Parses a strict decimal amount string (e.g. "129.00") into BigInt minor units.
 * Rejects numbers (NaN / 2^53+ precision loss), exponent notation, negatives,
 * leading zeros, whitespace, and over-precision fractions.
 */
export function parseDecimalMinor(
  raw,
  currency,
  { field = "amount", maxMinor = MAX_DECIMAL_MINOR, allowZero = false } = {},
) {
  const decimals = CURRENCY_DECIMALS[currency];
  if (decimals === undefined) {
    reject("UNSUPPORTED_CURRENCY", `Unsupported currency: ${String(currency)}`);
  }
  if (typeof raw !== "string") {
    reject("INVALID_AMOUNT", `${field} must be a decimal string, got ${typeof raw}.`);
  }
  const match = /^(0|[1-9]\d{0,17})(?:\.(\d+))?$/.exec(raw);
  if (!match) {
    reject("INVALID_AMOUNT", `${field} is not a valid decimal amount.`);
  }
  const fraction = match[2] || "";
  if (fraction.length > decimals) {
    reject("INVALID_AMOUNT", `${field} has more than ${decimals} decimal places for ${currency}.`);
  }
  const fractionPadded = decimals === 0 ? "0" : fraction.padEnd(decimals, "0") || "0";
  const minor = BigInt(match[1]) * 10n ** BigInt(decimals) + BigInt(fractionPadded);
  if (minor === 0n && !allowZero) {
    reject("AMOUNT_NOT_POSITIVE", `${field} must be greater than zero.`);
  }
  if (minor > maxMinor) {
    reject("AMOUNT_OUT_OF_BOUNDS", `${field} exceeds the maximum supported amount.`);
  }
  return minor;
}

/** Formats BigInt minor units back into a canonical decimal string. */
export function formatMinor(minor, currency) {
  const decimals = CURRENCY_DECIMALS[currency];
  if (decimals === undefined) {
    reject("UNSUPPORTED_CURRENCY", `Unsupported currency: ${String(currency)}`);
  }
  const negative = minor < 0n;
  const abs = negative ? -minor : minor;
  const digits = abs.toString().padStart(decimals + 1, "0");
  const body = decimals === 0 ? digits : `${digits.slice(0, -decimals)}.${digits.slice(-decimals)}`;
  return negative ? `-${body}` : body;
}

/**
 * Parses an x402 atomic-unit amount string (base units, e.g. USDC 6 decimals).
 * Only a canonical non-negative integer string is accepted.
 */
export function parseAtomic(
  raw,
  { field = "maxAmountRequired", maxAtomic = MAX_ATOMIC_AMOUNT, allowZero = false } = {},
) {
  if (typeof raw !== "string") {
    reject("INVALID_AMOUNT", `${field} must be an atomic-unit integer string, got ${typeof raw}.`);
  }
  const maxDigits = Math.max(20, maxAtomic.toString().length);
  if (raw.length > maxDigits || !/^(0|[1-9]\d*)$/.test(raw)) {
    reject("INVALID_AMOUNT", `${field} is not a canonical atomic-unit integer string.`);
  }
  const value = BigInt(raw);
  if (value === 0n && !allowZero) {
    reject("AMOUNT_NOT_POSITIVE", `${field} must be greater than zero.`);
  }
  if (value > maxAtomic) {
    reject("AMOUNT_OUT_OF_BOUNDS", `${field} exceeds the maximum supported atomic amount.`);
  }
  return value;
}

/** Formats an atomic-unit BigInt into a human-readable decimal string. */
export function formatAtomic(atomic, decimals) {
  const digits = atomic.toString().padStart(decimals + 1, "0");
  return decimals === 0 ? digits : `${digits.slice(0, -decimals)}.${digits.slice(-decimals)}`;
}

// ---------------------------------------------------------------------------
// Human approval receipts
// ---------------------------------------------------------------------------

/**
 * Verifies the envelope of a HumanApproval receipt: type, protocol, trusted
 * approver role key, decision === "approve", approvedAt freshness and expiry.
 * Protocol-specific binding fields are compared by each adapter afterwards.
 */
export function verifyApprovalEnvelope(
  approval,
  { trustedKeys, domain, protocol, now, maxSkewMs = 300_000 },
) {
  if (!approval || typeof approval !== "object" || Array.isArray(approval)) {
    reject("APPROVAL_INVALID", "Human approval receipt is missing or malformed.");
  }
  if (approval.type !== "HumanApproval") {
    reject("APPROVAL_INVALID", "Approval type must be HumanApproval.");
  }
  if (approval.protocol !== protocol) {
    reject("APPROVAL_PROTOCOL_MISMATCH", "Approval receipt protocol does not match.");
  }
  if (typeof approval.approverId !== "string" || approval.approverId.length === 0) {
    reject("APPROVAL_INVALID", "approval.approverId is required.");
  }
  verifySignedObject(approval, {
    domain,
    trustedKeys,
    role: "approver",
    subject: approval.approverId,
  });
  if (approval.decision !== "approve") {
    reject("APPROVAL_DECLINED", "Human approval decision is not approve.");
  }
  const approvedAtMs = parseTimestamp(approval.approvedAt, "approval.approvedAt");
  if (approvedAtMs > now + maxSkewMs) {
    reject("APPROVAL_FROM_FUTURE", "Human approval timestamp is in the future.");
  }
  if (approval.exp !== undefined) {
    const expMs = parseTimestamp(approval.exp, "approval.exp");
    if (now >= expMs) {
      reject("APPROVAL_EXPIRED", "Human approval receipt has expired.");
    }
  }
  if (!approval.binding || typeof approval.binding !== "object" || Array.isArray(approval.binding)) {
    reject("APPROVAL_BINDING_MISMATCH", "Human approval receipt has no binding object.");
  }
  return {
    approverId: approval.approverId,
    approvalDigest: digestObject(approval),
    approvedAt: approval.approvedAt,
  };
}

/** Compares expected binding fields against an approval receipt's `binding`. */
export function assertBindingFields(binding, expected, code = "APPROVAL_BINDING_MISMATCH") {
  for (const [field, value] of Object.entries(expected)) {
    if (binding[field] !== value) {
      reject(code, `Approval binding mismatch for ${field}.`, {
        field,
        expected: value,
        actual: binding[field] ?? null,
      });
    }
  }
}

/** Deterministic receipt id derived from protocol, binding digest, nonce and issue time. */
export function receiptIdFor(protocol, refDigest, nonce, issuedAt) {
  return `rcpt_${sha256Hex(Buffer.from(`${protocol}|${refDigest}|${nonce}|${issuedAt}`, "utf8")).slice(0, 24)}`;
}

const NONCE_RE = /^[A-Za-z0-9_.:-]{8,128}$/;

export function assertNonce(value, field = "nonce") {
  if (typeof value !== "string" || !NONCE_RE.test(value)) {
    reject("INVALID_NONCE", `${field} must be 8-128 characters of [A-Za-z0-9_.:-].`);
  }
  return value;
}
