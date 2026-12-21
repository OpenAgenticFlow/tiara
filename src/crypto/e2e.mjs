import crypto from "node:crypto";
import { SecurityInvariantError } from "../guard/index.mjs";

export const E2E_PROTOCOL = "tiara-e2e-v1";
export const E2E_CURVE = "P-256";
export const E2E_CONTENT_TYPE = "application/vnd.opentiara.e2e+json";

const MAX_CLOCK_SKEW_MS = 60_000;
const REPLAY_TTL_MS = 120_000;
const MAX_REPLAY_ENTRIES = 4096;

function toBase64Url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function fromBase64Url(str, fieldName) {
  if (typeof str !== "string" || str.length === 0 || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new SecurityInvariantError(`Invalid base64url field in E2E envelope: ${fieldName}`, {
      code: "E2E_INVALID_ENVELOPE",
      statusCode: 400,
    });
  }
  return Buffer.from(str, "base64url");
}

function computeKeyId(pubRaw) {
  return crypto.createHash("sha256").update(pubRaw).digest("hex").slice(0, 16);
}

export function buildEnvelopeAad({ method, pathname, ts, keyId }) {
  return Buffer.from(
    `${E2E_PROTOCOL}|${String(method || "POST").toUpperCase()}|${String(pathname || "/")}|${ts}|${keyId}`,
    "utf8",
  );
}

function deriveAesKey(sharedSecret, salt, keyId) {
  const info = Buffer.from(`${E2E_PROTOCOL}:aes-256-gcm:${keyId}`, "utf8");
  return Buffer.from(crypto.hkdfSync("sha256", sharedSecret, salt, info, 32));
}

export function isE2eContentType(contentType) {
  return typeof contentType === "string" && contentType.toLowerCase().includes(E2E_CONTENT_TYPE);
}

/**
 * Generates an ephemeral per-boot P-256 keypair for OpenTiara Hub.
 * Public key is encoded as 65-byte uncompressed SEC1 (0x04 || X || Y) in base64url.
 */
export function createE2eKeypair() {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  const pubRaw = ecdh.getPublicKey(null, "uncompressed");
  const privRaw = ecdh.getPrivateKey();
  const keyId = computeKeyId(pubRaw);
  const pub = toBase64Url(pubRaw);

  return {
    protocol: E2E_PROTOCOL,
    curve: E2E_CURVE,
    keyId,
    pub,
    pubRaw,
    computeSharedSecret(peerPubRaw) {
      const peer = Buffer.from(peerPubRaw);
      if (peer.length !== 65 || peer[0] !== 0x04) {
        throw new SecurityInvariantError("Invalid P-256 uncompressed ephemeral public key.", {
          code: "E2E_INVALID_PUBKEY",
          statusCode: 400,
        });
      }
      const local = crypto.createECDH("prime256v1");
      local.setPrivateKey(privRaw);
      try {
        return local.computeSecret(peer);
      } catch {
        throw new SecurityInvariantError("ECDH key agreement failed (invalid curve point).", {
          code: "E2E_INVALID_PUBKEY",
          statusCode: 400,
        });
      }
    },
    publicInfo() {
      return {
        protocol: E2E_PROTOCOL,
        curve: E2E_CURVE,
        keyId,
        pub,
      };
    },
    zeroize() {
      privRaw.fill(0);
    },
  };
}

/**
 * Bounded anti-replay cache keyed on (epk, iv) with 120s TTL.
 */
export class E2eReplayCache {
  #seen = new Map();
  #ttlMs;
  #maxEntries;

  constructor({ ttlMs = REPLAY_TTL_MS, maxEntries = MAX_REPLAY_ENTRIES } = {}) {
    this.#ttlMs = ttlMs;
    this.#maxEntries = maxEntries;
  }

  checkAndRemember(key, nowMs = Date.now()) {
    this.#prune(nowMs);
    if (this.#seen.has(key)) {
      return false;
    }
    if (this.#seen.size >= this.#maxEntries) {
      const oldest = this.#seen.keys().next().value;
      if (oldest !== undefined) this.#seen.delete(oldest);
    }
    this.#seen.set(key, nowMs + this.#ttlMs);
    return true;
  }

  #prune(nowMs) {
    for (const [k, exp] of this.#seen) {
      if (exp <= nowMs) {
        this.#seen.delete(k);
      } else {
        break;
      }
    }
  }
}

/**
 * Encrypts a JSON-serializable payload into a tiara-e2e-v1 envelope using
 * ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM with method+path AAD binding.
 */
export function encryptEnvelope({
  hubPub,
  hubKeyId,
  method = "POST",
  pathname = "/",
  payload,
  ts = Date.now(),
}) {
  const hubPubRaw = typeof hubPub === "string" ? fromBase64Url(hubPub, "hubPub") : Buffer.from(hubPub);
  if (hubPubRaw.length !== 65 || hubPubRaw[0] !== 0x04) {
    throw new SecurityInvariantError("Invalid Hub P-256 public key.", {
      code: "E2E_INVALID_PUBKEY",
      statusCode: 400,
    });
  }
  const expectedKeyId = computeKeyId(hubPubRaw);
  const resolvedKeyId = hubKeyId || expectedKeyId;
  if (resolvedKeyId !== expectedKeyId) {
    throw new SecurityInvariantError("Hub keyId does not match public key fingerprint.", {
      code: "E2E_KEY_MISMATCH",
      statusCode: 409,
    });
  }

  const eph = crypto.createECDH("prime256v1");
  eph.generateKeys();
  const epkRaw = eph.getPublicKey(null, "uncompressed");
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  let sharedSecret = null;
  let aesKey = null;

  try {
    sharedSecret = eph.computeSecret(hubPubRaw);
    aesKey = deriveAesKey(sharedSecret, salt, resolvedKeyId);
    const aad = buildEnvelopeAad({ method, pathname, ts, keyId: resolvedKeyId });
    const plaintext = Buffer.from(JSON.stringify(payload ?? {}), "utf8");
    const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
    cipher.setAAD(aad);
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      v: E2E_PROTOCOL,
      kid: resolvedKeyId,
      epk: toBase64Url(epkRaw),
      salt: toBase64Url(salt),
      iv: toBase64Url(iv),
      ts,
      ct: toBase64Url(ct),
      tag: toBase64Url(tag),
    };
  } finally {
    if (sharedSecret) sharedSecret.fill(0);
    if (aesKey) aesKey.fill(0);
  }
}

/**
 * Verifies freshness, anti-replay, AAD binding, and GCM authentication tag,
 * then decrypts a tiara-e2e-v1 envelope into a parsed JSON object.
 */
export function decryptEnvelope({
  keypair,
  method = "POST",
  pathname = "/",
  envelope,
  replayCache = null,
  nowMs = Date.now(),
}) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new SecurityInvariantError("E2E envelope must be a JSON object.", {
      code: "E2E_INVALID_ENVELOPE",
      statusCode: 400,
    });
  }

  if (envelope.v !== E2E_PROTOCOL) {
    throw new SecurityInvariantError(`Unsupported E2E protocol version: ${envelope.v}`, {
      code: "E2E_UNSUPPORTED_VERSION",
      statusCode: 400,
    });
  }

  if (envelope.kid !== keypair.keyId) {
    throw new SecurityInvariantError("E2E key ID mismatch (Hub key rotated; refresh /api/crypto/pubkey).", {
      code: "E2E_KEY_MISMATCH",
      statusCode: 409,
    });
  }

  const ts = Number(envelope.ts);
  if (!Number.isFinite(ts) || Math.abs(nowMs - ts) > MAX_CLOCK_SKEW_MS) {
    throw new SecurityInvariantError("E2E envelope timestamp outside 60-second freshness window.", {
      code: "E2E_STALE_TIMESTAMP",
      statusCode: 403,
    });
  }

  const epkRaw = fromBase64Url(envelope.epk, "epk");
  const salt = fromBase64Url(envelope.salt, "salt");
  const iv = fromBase64Url(envelope.iv, "iv");
  const ct = fromBase64Url(envelope.ct, "ct");
  const tag = fromBase64Url(envelope.tag, "tag");

  if (salt.length !== 16 || iv.length !== 12 || tag.length !== 16) {
    throw new SecurityInvariantError("Invalid salt/iv/tag length in E2E envelope.", {
      code: "E2E_INVALID_ENVELOPE",
      statusCode: 400,
    });
  }

  const replayKey = `${envelope.epk}:${envelope.iv}`;
  if (replayCache && !replayCache.checkAndRemember(replayKey, nowMs)) {
    throw new SecurityInvariantError("Replayed E2E envelope rejected.", {
      code: "E2E_REPLAY_DETECTED",
      statusCode: 409,
    });
  }

  let sharedSecret = null;
  let aesKey = null;
  let plaintext = null;

  try {
    sharedSecret = keypair.computeSharedSecret(epkRaw);
    aesKey = deriveAesKey(sharedSecret, salt, keypair.keyId);
    const aad = buildEnvelopeAad({ method, pathname, ts, keyId: keypair.keyId });

    const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    try {
      plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
    } catch {
      throw new SecurityInvariantError("E2E envelope authentication failed (tampered ciphertext or AAD).", {
        code: "E2E_DECRYPT_FAILED",
        statusCode: 403,
      });
    }

    let parsed;
    try {
      parsed = JSON.parse(plaintext.toString("utf8"));
    } catch {
      throw new SecurityInvariantError("Decrypted E2E payload is not valid JSON.", {
        code: "E2E_INVALID_PLAINTEXT",
        statusCode: 400,
      });
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new SecurityInvariantError("Decrypted E2E payload must be a JSON object.", {
        code: "E2E_INVALID_PLAINTEXT",
        statusCode: 400,
      });
    }

    return parsed;
  } finally {
    if (sharedSecret) sharedSecret.fill(0);
    if (aesKey) aesKey.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}
