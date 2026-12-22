import crypto from "node:crypto";
import { SecurityInvariantError } from "../guard/index.mjs";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALLOWED_ALGORITHMS = new Map([
  ["SHA1", "sha1"],
  ["SHA-1", "sha1"],
  ["SHA256", "sha256"],
  ["SHA-256", "sha256"],
  ["SHA512", "sha512"],
  ["SHA-512", "sha512"],
]);

/**
 * Decodes an RFC 4648 Base32 secret into a raw Buffer (case-insensitive, ignores spaces/hyphens/padding).
 */
export function decodeBase32(input) {
  if (typeof input !== "string") {
    throw new SecurityInvariantError("TOTP Base32 secret must be a string.", {
      code: "INVALID_TOTP_SECRET",
      statusCode: 400,
    });
  }
  const cleaned = input.toUpperCase().replace(/[\s-]+/g, "").replace(/=+$/g, "");
  if (!cleaned) {
    throw new SecurityInvariantError("TOTP Base32 secret cannot be empty.", {
      code: "INVALID_TOTP_SECRET",
      statusCode: 400,
    });
  }

  let bits = 0;
  let value = 0;
  const bytes = [];
  for (let i = 0; i < cleaned.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) {
      throw new SecurityInvariantError("TOTP secret contains invalid Base32 characters.", {
        code: "INVALID_TOTP_SECRET",
        statusCode: 400,
      });
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  if (bytes.length === 0) {
    throw new SecurityInvariantError("TOTP Base32 secret decoded to 0 bytes.", {
      code: "INVALID_TOTP_SECRET",
      statusCode: 400,
    });
  }
  return Buffer.from(bytes);
}

/**
 * Parses an `otpauth://totp/...` URI into validated TOTP parameters.
 */
export function parseOtpAuthUri(uri) {
  let parsed;
  try {
    parsed = new URL(String(uri || "").trim());
  } catch {
    throw new SecurityInvariantError("Invalid otpauth:// URI.", {
      code: "INVALID_TOTP_URI",
      statusCode: 400,
    });
  }
  if (parsed.protocol !== "otpauth:" || parsed.hostname.toLowerCase() !== "totp") {
    throw new SecurityInvariantError("Only otpauth://totp/ URIs are supported.", {
      code: "INVALID_TOTP_URI",
      statusCode: 400,
    });
  }
  const secret = parsed.searchParams.get("secret") || "";
  if (!secret) {
    throw new SecurityInvariantError("otpauth://totp/ URI is missing secret parameter.", {
      code: "INVALID_TOTP_SECRET",
      statusCode: 400,
    });
  }
  const algorithm = (parsed.searchParams.get("algorithm") || "SHA1").toUpperCase();
  if (!ALLOWED_ALGORITHMS.has(algorithm)) {
    throw new SecurityInvariantError(`Unsupported TOTP algorithm: ${algorithm}`, {
      code: "INVALID_TOTP_ALGORITHM",
      statusCode: 400,
    });
  }
  const digits = Number(parsed.searchParams.get("digits") || 6);
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) {
    throw new SecurityInvariantError("TOTP digits must be 6, 7, or 8.", {
      code: "INVALID_TOTP_DIGITS",
      statusCode: 400,
    });
  }
  const period = Number(parsed.searchParams.get("period") || 30);
  if (!Number.isInteger(period) || period < 10 || period > 120) {
    throw new SecurityInvariantError("TOTP period must be between 10 and 120 seconds.", {
      code: "INVALID_TOTP_PERIOD",
      statusCode: 400,
    });
  }
  return { secret, algorithm, digits, period };
}

/**
 * Generates an RFC 6238 TOTP code in RAM and zeroizes the key buffer immediately.
 */
export function generateTotp({
  secret,
  algorithm = "SHA1",
  digits = 6,
  period = 30,
  timestampMs = Date.now(),
} = {}) {
  const nodeAlg = ALLOWED_ALGORITHMS.get(String(algorithm || "SHA1").toUpperCase());
  if (!nodeAlg) {
    throw new SecurityInvariantError(`Unsupported TOTP algorithm: ${algorithm}`, {
      code: "INVALID_TOTP_ALGORITHM",
      statusCode: 400,
    });
  }
  const numDigits = Number(digits);
  if (!Number.isInteger(numDigits) || numDigits < 6 || numDigits > 8) {
    throw new SecurityInvariantError("TOTP digits must be 6, 7, or 8.", {
      code: "INVALID_TOTP_DIGITS",
      statusCode: 400,
    });
  }
  const numPeriod = Number(period);
  if (!Number.isInteger(numPeriod) || numPeriod < 10 || numPeriod > 120) {
    throw new SecurityInvariantError("TOTP period must be between 10 and 120 seconds.", {
      code: "INVALID_TOTP_PERIOD",
      statusCode: 400,
    });
  }

  const keyBuf = Buffer.isBuffer(secret) ? Buffer.from(secret) : decodeBase32(secret);
  try {
    const epochSec = Math.floor(Number(timestampMs) / 1000);
    const counter = BigInt(Math.floor(epochSec / numPeriod));
    const counterBuf = Buffer.alloc(8);
    counterBuf.writeBigUInt64BE(counter, 0);

    const hmac = crypto.createHmac(nodeAlg, keyBuf).update(counterBuf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);
    const mod = 10 ** numDigits;
    const code = String(binary % mod).padStart(numDigits, "0");
    const remainingSec = numPeriod - (epochSec % numPeriod);

    hmac.fill(0);
    return {
      code,
      digits: numDigits,
      period: numPeriod,
      remainingSec,
    };
  } finally {
    keyBuf.fill(0);
  }
}

/**
 * Resolves a live 6-8 digit TOTP code from a vault value:
 * - `otpauth://totp/...` URI
 * - Pre-computed 6-8 digit code (e.g. from `op item get --otp` or `bw get totp`)
 * - Raw Base32 shared secret
 */
export function resolveTotpCode(rawVaultValue, { timestampMs = Date.now() } = {}) {
  const trimmed = String(rawVaultValue || "").trim();
  if (!trimmed) {
    throw new SecurityInvariantError("Vault returned an empty TOTP value.", {
      code: "INVALID_TOTP_SECRET",
      statusCode: 400,
    });
  }
  if (/^otpauth:\/\//i.test(trimmed)) {
    const parsed = parseOtpAuthUri(trimmed);
    return generateTotp({ ...parsed, timestampMs });
  }
  if (/^\d{6,8}$/.test(trimmed)) {
    const epochSec = Math.floor(Number(timestampMs) / 1000);
    return {
      code: trimmed,
      digits: trimmed.length,
      period: 30,
      remainingSec: 30 - (epochSec % 30),
    };
  }
  return generateTotp({ secret: trimmed, timestampMs });
}
