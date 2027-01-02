/**
 * Offline-verifiable DSSE envelope + in-toto Statement v1 exporter for
 * OpenTiara execution receipts (`HHP-RECEIPT-V1`, produced by
 * `src/core/receipt.mjs`).
 *
 * What is standard and what is an OpenTiara mapping
 * -------------------------------------------------
 * - DSSE envelope (`payloadType` / `payload` / `signatures`) follows the
 *   Dead Simple Signing Envelope spec (https://github.com/secure-systems-lab/dsse):
 *   signature = Sign(PAE(payloadType, payloadBytes)) over `"DSSEv1 " +
 *   len(type) + " " + type + " " + len(body) + " " + body`.
 * - The payload is an in-toto Statement v1
 *   (`https://in-toto.io/Statement/v1`) whose `subject[0].digest.sha256` is the
 *   JCS SHA-256 of the HHP receipt, and whose `predicate` carries the receipt.
 * - The predicate type URI (`PREDICATE_TYPE_HHP_RECEIPT`) is an OpenTiara
 *   identifier, not a hosted schema — treat it as a label.
 * - `predicate.ap2MandateRef` is an OPTIONAL reference stub for correlating a
 *   receipt with a Google Agent Payments Protocol (AP2) mandate id. It is a
 *   plain mapping field only: OpenTiara does not implement or claim AP2
 *   conformance/certification, and does not emit or validate AP2 mandates.
 * - Signing uses Node's built-in Ed25519 (`node:crypto`) with the same
 *   PEM/keyId convention as `src/core/policy-signing.mjs`
 *   (`keyId = sha256(publicKeyPem).slice(0,16)`). OpenTiara's companion-device
 *   *approval* attestations use ECDSA P-256 (`src/crypto/device-signing.mjs`);
 *   this exporter intentionally supports Ed25519 only and rejects other keys.
 *
 * Zero runtime dependencies; verification is offline and returns a structured
 * result instead of throwing.
 */

import crypto from "node:crypto";
import { SecurityInvariantError } from "../guard/index.mjs";
import { canonicalizeJcs, sha256Hex } from "./jcs.mjs";

export const DSSE_PAYLOAD_TYPE_INTOTO = "application/vnd.in-toto+json";
export const INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
export const TIARA_RECEIPT_PREDICATE_TYPE = "https://opentiara.dev/attestation/hhp-receipt/v1";
export const DSSE_RECEIPT_EXPORTER_VERSION = "opentiara-receipt-dsse/1";

/**
 * @typedef {object} DsseSignature
 * @property {string} keyid
 * @property {string} sig     base64 Ed25519 signature over the PAE bytes
 *
 * @typedef {object} DsseEnvelope
 * @property {string} payloadType
 * @property {string} payload   base64-encoded in-toto Statement JSON
 * @property {DsseSignature[]} signatures
 */

function keyIdFromPublicKeyPem(publicKeyPem) {
  return sha256Hex(String(publicKeyPem)).slice(0, 16);
}

// Reference-only stub: 1-128 printable ASCII chars with no whitespace/control chars.
const AP2_MANDATE_REF_RE = /^[\x21-\x7e]{1,128}$/;

function normalizeAp2MandateRef(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string" || !AP2_MANDATE_REF_RE.test(raw)) {
    throw new SecurityInvariantError(
      "ap2MandateRef must be a 1-128 character printable ASCII string without whitespace when provided.",
      { code: "INVALID_AP2_MANDATE_REF", statusCode: 400 },
    );
  }
  return raw;
}

/**
 * Strict standard-base64 decoder: rejects non-base64 characters, bad length, missing
 * padding, or non-canonical encodings that Buffer.from("base64") would silently accept.
 */
function decodeStrictBase64(value) {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 !== 0) return null;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value)) return null;
  const buf = Buffer.from(value, "base64");
  if (buf.toString("base64") !== value) return null;
  return buf;
}

/**
 * Generates an Ed25519 keypair for receipt signing.
 * @returns {{ algorithm: "Ed25519", keyId: string, publicKeyPem: string, privateKeyPem: string }}
 */
export function generateReceiptSigningKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  return {
    algorithm: "Ed25519",
    keyId: keyIdFromPublicKeyPem(publicKeyPem),
    publicKeyPem,
    privateKeyPem,
  };
}

/**
 * Computes the subject digest (lowercase SHA-256 hex of the JCS canonical receipt).
 * @param {object} receipt
 * @returns {string}
 */
export function computeReceiptSubjectDigest(receipt) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new SecurityInvariantError("A receipt object is required.", {
      code: "INVALID_RECEIPT",
      statusCode: 400,
    });
  }
  return sha256Hex(canonicalizeJcs(receipt));
}

/**
 * Converts an OpenTiara HHP receipt into an in-toto Statement v1.
 * @param {object} receipt
 * @param {{ subjectName?: string, predicateType?: string, ap2MandateRef?: string|null }} [options]
 * @returns {object}
 */
export function toInTotoStatement(receipt, options = {}) {
  const digest = computeReceiptSubjectDigest(receipt);
  const subjectName = String(
    options.subjectName || `tiara-receipt:${receipt.ticketId || "unknown-ticket"}`,
  );
  return {
    _type: INTOTO_STATEMENT_TYPE,
    subject: [
      {
        name: subjectName,
        digest: { sha256: digest },
      },
    ],
    predicateType: String(options.predicateType || TIARA_RECEIPT_PREDICATE_TYPE),
    predicate: {
      schema: String(receipt.schema || "HHP-RECEIPT-V1"),
      exporter: DSSE_RECEIPT_EXPORTER_VERSION,
      receipt,
      // Optional stub; see file header. Reference-only mapping to a Google AP2
      // mandate identifier — no AP2 mandate is created or verified here.
      ap2MandateRef: normalizeAp2MandateRef(options.ap2MandateRef),
    },
  };
}

/**
 * DSSE Pre-Authentication Encoding:
 * `"DSSEv1 " + LEN(type) + " " + type + " " + LEN(body) + " " + body` (byte lengths).
 * @param {string} payloadType
 * @param {Buffer|Uint8Array|string} payload
 * @returns {Buffer}
 */
export function dssePae(payloadType, payload) {
  const typeBuf = Buffer.from(String(payloadType), "utf8");
  const bodyBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBuf.length} `, "utf8"),
    typeBuf,
    Buffer.from(` ${bodyBuf.length} `, "utf8"),
    bodyBuf,
  ]);
}

/**
 * Wraps and signs an HHP receipt into a DSSE envelope carrying an in-toto Statement v1.
 * @param {object} receipt
 * @param {{
 *   privateKeyPem: string,
 *   publicKeyPem?: string,
 *   keyId?: string,
 *   payloadType?: string,
 *   subjectName?: string,
 *   predicateType?: string,
 *   ap2MandateRef?: string|null,
 * }} options
 * @returns {DsseEnvelope}
 */
export function signReceiptDsse(receipt, options = {}) {
  const { privateKeyPem } = options;
  if (!privateKeyPem) {
    throw new SecurityInvariantError("privateKeyPem is required to sign a DSSE receipt.", {
      code: "MISSING_SIGNING_KEY",
      statusCode: 400,
    });
  }
  let privateKey;
  try {
    privateKey = crypto.createPrivateKey(privateKeyPem);
  } catch (err) {
    throw new SecurityInvariantError(`Invalid private key PEM: ${err.message}`, {
      code: "INVALID_SIGNING_KEY",
      statusCode: 400,
    });
  }
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new SecurityInvariantError(
      `Unsupported receipt signing key type: ${privateKey.asymmetricKeyType}. Use Ed25519.`,
      { code: "UNSUPPORTED_SIGNING_KEY", statusCode: 400 },
    );
  }
  const derivedPublicKey = crypto.createPublicKey(privateKey);
  const derivedPublicPem = derivedPublicKey.export({ type: "spki", format: "pem" }).toString();
  if (options.publicKeyPem) {
    let suppliedPublicKey;
    try {
      suppliedPublicKey = crypto.createPublicKey(String(options.publicKeyPem));
    } catch (err) {
      throw new SecurityInvariantError(`Invalid public key PEM: ${err.message}`, {
        code: "INVALID_PUBLIC_KEY",
        statusCode: 400,
      });
    }
    const suppliedDer = suppliedPublicKey.export({ type: "spki", format: "der" });
    const derivedDer = derivedPublicKey.export({ type: "spki", format: "der" });
    if (!suppliedDer.equals(derivedDer)) {
      throw new SecurityInvariantError("publicKeyPem does not match privateKeyPem.", {
        code: "KEY_MISMATCH",
        statusCode: 400,
      });
    }
  }
  const keyId = String(options.keyId || keyIdFromPublicKeyPem(derivedPublicPem));
  const payloadType = String(options.payloadType || DSSE_PAYLOAD_TYPE_INTOTO);
  const statement = toInTotoStatement(receipt, {
    subjectName: options.subjectName,
    predicateType: options.predicateType,
    ap2MandateRef: options.ap2MandateRef,
  });
  // Canonical JSON bytes keep the payload and signature deterministic.
  const payloadBytes = Buffer.from(canonicalizeJcs(statement), "utf8");
  const signature = crypto.sign(null, dssePae(payloadType, payloadBytes), privateKey);
  return {
    payloadType,
    payload: payloadBytes.toString("base64"),
    signatures: [{ keyid: keyId, sig: signature.toString("base64") }],
  };
}

function invalid(reason, code, extra = {}) {
  return {
    valid: false,
    code,
    reason,
    statement: null,
    receipt: null,
    subjectDigestValid: false,
    ap2MandateRef: null,
    signerKeyId: null,
    ...extra,
  };
}

function timingSafeHexEqual(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Offline verification of a DSSE-wrapped OpenTiara receipt.
 * Checks envelope shape, Ed25519 signature over the PAE bytes, in-toto Statement v1
 * shape, and that `subject[0].digest.sha256` still matches the receipt body.
 * Never throws; always returns a structured result.
 * @param {DsseEnvelope} envelope
 * @param {{ publicKeyPem: string, keyId?: string|null }} options
 * @returns {{
 *   valid: boolean,
 *   code: string,
 *   reason: string|null,
 *   payloadType: string|null,
 *   signerKeyId: string|null,
 *   subjectDigestValid: boolean,
 *   statement: object|null,
 *   receipt: object|null,
 *   ap2MandateRef: string|null,
 * }}
 */
export function verifyDsseReceipt(envelope, options = {}) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    return invalid("Envelope must be a JSON object.", "INVALID_ENVELOPE", { payloadType: null });
  }
  if (typeof envelope.payloadType !== "string" || !envelope.payloadType) {
    return invalid("Envelope payloadType must be a non-empty string.", "INVALID_ENVELOPE", { payloadType: null });
  }
  if (envelope.payloadType !== DSSE_PAYLOAD_TYPE_INTOTO) {
    return invalid(
      `Unsupported payloadType "${envelope.payloadType}" (expected ${DSSE_PAYLOAD_TYPE_INTOTO}).`,
      "UNSUPPORTED_PAYLOAD_TYPE",
      { payloadType: envelope.payloadType },
    );
  }
  if (typeof envelope.payload !== "string" || envelope.payload.length === 0) {
    return invalid("Envelope payload must be a base64 string.", "INVALID_ENVELOPE", { payloadType: envelope.payloadType });
  }
  if (!Array.isArray(envelope.signatures) || envelope.signatures.length === 0) {
    return invalid("Envelope has no signatures.", "NO_SIGNATURE", { payloadType: envelope.payloadType });
  }
  for (const sig of envelope.signatures) {
    if (!sig || typeof sig !== "object" || typeof sig.sig !== "string" || sig.sig.length === 0) {
      return invalid("Envelope contains a malformed signature entry.", "INVALID_ENVELOPE", { payloadType: envelope.payloadType });
    }
  }
  if (!options || !options.publicKeyPem) {
    return invalid("publicKeyPem is required to verify a DSSE receipt.", "KEY_REQUIRED", { payloadType: envelope.payloadType });
  }

  const payloadBytes = decodeStrictBase64(envelope.payload);
  if (!payloadBytes) {
    return invalid("Envelope payload is not valid canonical base64.", "INVALID_ENVELOPE", { payloadType: envelope.payloadType });
  }
  if (payloadBytes.length === 0) {
    return invalid("Envelope payload decodes to zero bytes.", "INVALID_ENVELOPE", { payloadType: envelope.payloadType });
  }

  let publicKey;
  try {
    publicKey = crypto.createPublicKey(String(options.publicKeyPem));
  } catch (err) {
    return invalid(`Invalid public key: ${err.message}`, "INVALID_PUBLIC_KEY", { payloadType: envelope.payloadType });
  }
  if (publicKey.asymmetricKeyType !== "ed25519") {
    return invalid(
      `Unsupported verification key type: ${publicKey.asymmetricKeyType}. Use Ed25519.`,
      "UNSUPPORTED_KEY",
      { payloadType: envelope.payloadType },
    );
  }

  const pae = dssePae(envelope.payloadType, payloadBytes);
  const expectedKeyId = keyIdFromPublicKeyPem(publicKey.export({ type: "spki", format: "pem" }).toString());
  const wantedKeyId = options.keyId ? String(options.keyId) : null;
  const candidates = wantedKeyId
    ? envelope.signatures.filter((s) => String(s.keyid || "") === wantedKeyId)
    : envelope.signatures;
  if (candidates.length === 0) {
    return invalid(
      `No signature matches keyId "${wantedKeyId}".`,
      "NO_MATCHING_SIGNATURE",
      { payloadType: envelope.payloadType },
    );
  }

  let verified = false;
  let verifiedKeyId = null;
  let lastError = null;
  for (const candidate of candidates) {
    try {
      const sigBytes = decodeStrictBase64(candidate.sig);
      if (!sigBytes) {
        lastError = "signature is not valid base64";
        continue;
      }
      const ok = sigBytes.length > 0 && crypto.verify(null, pae, publicKey, sigBytes);
      if (ok) {
        // When the caller did not pin a keyId, the envelope keyid is still checked
        // against the supplied public key's fingerprint so a tampered keyid cannot pass.
        if (wantedKeyId === null && candidate.keyid && String(candidate.keyid) !== expectedKeyId) {
          lastError = "signature keyid does not match the supplied public key";
          continue;
        }
        verified = true;
        verifiedKeyId = String(candidate.keyid || "");
        break;
      }
      lastError = "signature does not verify with the supplied public key";
    } catch (err) {
      lastError = err?.message || "malformed signature";
    }
  }
  if (!verified) {
    return invalid(
      `DSSE signature verification failed: ${lastError || "invalid signature"}.`,
      "SIGNATURE_INVALID",
      { payloadType: envelope.payloadType },
    );
  }

  let statement;
  try {
    statement = JSON.parse(payloadBytes.toString("utf8"));
  } catch (err) {
    return invalid(`Payload is not valid JSON: ${err.message}`, "INVALID_PAYLOAD", {
      payloadType: envelope.payloadType,
      signerKeyId: verifiedKeyId,
    });
  }
  if (!statement || typeof statement !== "object" || statement._type !== INTOTO_STATEMENT_TYPE) {
    return invalid(
      `Payload is not an in-toto Statement v1 (expected _type ${INTOTO_STATEMENT_TYPE}).`,
      "INVALID_STATEMENT",
      { payloadType: envelope.payloadType, signerKeyId: verifiedKeyId },
    );
  }
  if (!Array.isArray(statement.subject) || statement.subject.length === 0) {
    return invalid("in-toto statement has no subject.", "INVALID_STATEMENT", {
      payloadType: envelope.payloadType,
      signerKeyId: verifiedKeyId,
    });
  }
  const subjectDigest = statement.subject[0]?.digest?.sha256;
  if (typeof subjectDigest !== "string" || !/^[0-9a-f]{64}$/.test(subjectDigest)) {
    return invalid("in-toto subject digest is missing or not a sha256 hex digest.", "INVALID_STATEMENT", {
      payloadType: envelope.payloadType,
      signerKeyId: verifiedKeyId,
    });
  }
  const receipt = statement.predicate?.receipt;
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return invalid("in-toto predicate does not carry a receipt object.", "INVALID_STATEMENT", {
      payloadType: envelope.payloadType,
      signerKeyId: verifiedKeyId,
    });
  }

  let recomputed;
  try {
    recomputed = sha256Hex(canonicalizeJcs(receipt));
  } catch (err) {
    return invalid(
      `Receipt body cannot be canonicalized: ${err?.message || "invalid receipt"}`,
      "INVALID_STATEMENT",
      { payloadType: envelope.payloadType, signerKeyId: verifiedKeyId, statement, receipt },
    );
  }
  if (!timingSafeHexEqual(subjectDigest, recomputed)) {
    return invalid(
      "Receipt body does not match the signed in-toto subject digest (tampered receipt).",
      "SUBJECT_DIGEST_MISMATCH",
      {
        payloadType: envelope.payloadType,
        signerKeyId: verifiedKeyId,
        statement,
        receipt,
      },
    );
  }

  const rawAp2Ref = statement.predicate?.ap2MandateRef;
  let ap2MandateRef = null;
  if (rawAp2Ref !== undefined && rawAp2Ref !== null) {
    if (typeof rawAp2Ref !== "string" || !AP2_MANDATE_REF_RE.test(rawAp2Ref)) {
      return invalid("in-toto predicate carries a malformed ap2MandateRef stub.", "INVALID_STATEMENT", {
        payloadType: envelope.payloadType,
        signerKeyId: verifiedKeyId,
        statement,
        receipt,
      });
    }
    ap2MandateRef = rawAp2Ref;
  }

  return {
    valid: true,
    code: "OK",
    reason: null,
    payloadType: envelope.payloadType,
    signerKeyId: verifiedKeyId,
    subjectDigestValid: true,
    statement,
    receipt,
    ap2MandateRef,
  };
}
