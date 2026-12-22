import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { SecurityInvariantError } from "../guard/index.mjs";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

function padTo32(buf) {
  if (buf.length === 32) return buf;
  if (buf.length > 32) return buf.subarray(buf.length - 32);
  return Buffer.concat([Buffer.alloc(32 - buf.length), buf]);
}

function publicKeyBase64UrlFromJwk(jwk) {
  const x = padTo32(Buffer.from(jwk.x, "base64url"));
  const y = padTo32(Buffer.from(jwk.y, "base64url"));
  return Buffer.concat([Buffer.from([0x04]), x, y]).toString("base64url");
}

/**
 * Generates an ephemeral P-256 VAPID keypair using Node's native crypto module.
 */
export function generateVapidKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const jwk = privateKey.export({ format: "jwk" });
  const publicKeyBase64Url = publicKeyBase64UrlFromJwk(jwk);
  return {
    publicKeyBase64Url,
    publicKey,
    privateKey,
    jwk,
  };
}

/**
 * Loads an existing persisted VAPID P-256 keypair (0600) or generates & persists one.
 */
export function loadOrCreateVapidKeys({ filePath = null } = {}) {
  if (filePath && fs.existsSync(filePath)) {
    try {
      const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
      if (raw?.jwk?.kty === "EC" && raw?.jwk?.crv === "P-256" && raw?.jwk?.d) {
        const privateKey = crypto.createPrivateKey({ key: raw.jwk, format: "jwk" });
        const publicKey = crypto.createPublicKey(privateKey);
        return {
          publicKeyBase64Url: publicKeyBase64UrlFromJwk(raw.jwk),
          publicKey,
          privateKey,
          jwk: raw.jwk,
        };
      }
    } catch {
      // Regenerate if persisted file is unreadable or malformed
    }
  }

  const created = generateVapidKeypair();
  if (filePath) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(filePath, JSON.stringify({ v: 1, jwk: created.jwk }, null, 2), {
      mode: 0o600,
    });
  }
  return created;
}

/**
 * Validates a browser PushSubscription against SSRF, embedded credentials,
 * insecure remote HTTP, and malformed P-256 / auth keys.
 */
export function validatePushSubscription(sub, { allowLoopbackEndpointForTest = false } = {}) {
  if (!sub || typeof sub !== "object") {
    throw new SecurityInvariantError("Push subscription object is required.", {
      code: "INVALID_PUSH_SUBSCRIPTION",
      statusCode: 400,
    });
  }

  let parsed;
  try {
    parsed = new URL(String(sub.endpoint || "").trim());
  } catch {
    throw new SecurityInvariantError("Invalid Web Push endpoint URL.", {
      code: "INVALID_PUSH_ENDPOINT",
      statusCode: 400,
    });
  }

  if (parsed.username || parsed.password) {
    throw new SecurityInvariantError("Embedded credentials in push endpoint URL are forbidden.", {
      code: "INVALID_PUSH_ENDPOINT",
      statusCode: 400,
    });
  }

  const isHttps = parsed.protocol === "https:";
  const isAllowedLoopbackHttp =
    allowLoopbackEndpointForTest &&
    parsed.protocol === "http:" &&
    LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());

  if (!isHttps && !isAllowedLoopbackHttp) {
    throw new SecurityInvariantError("Web Push endpoints MUST use HTTPS.", {
      code: "INSECURE_PUSH_ENDPOINT",
      statusCode: 400,
    });
  }

  const p256dhRaw = String(sub.keys?.p256dh || "").trim();
  const authRaw = String(sub.keys?.auth || "").trim();
  const p256dhBuf = Buffer.from(p256dhRaw, "base64url");
  const authBuf = Buffer.from(authRaw, "base64url");

  if (p256dhBuf.length !== 65 || p256dhBuf[0] !== 0x04) {
    throw new SecurityInvariantError("Push subscription p256dh must be a 65-byte uncompressed P-256 public key.", {
      code: "INVALID_PUSH_KEY",
      statusCode: 400,
    });
  }
  if (authBuf.length !== 16) {
    throw new SecurityInvariantError("Push subscription auth secret must be 16 bytes.", {
      code: "INVALID_PUSH_KEY",
      statusCode: 400,
    });
  }

  return {
    endpoint: parsed.toString(),
    keys: {
      p256dh: p256dhBuf.toString("base64url"),
      auth: authBuf.toString("base64url"),
    },
  };
}

/**
 * Builds RFC 8292 VAPID ES256 Authorization header (`vapid t=<jwt>, k=<pub>`).
 */
export function buildVapidAuthorization({
  endpoint,
  vapidKeys,
  subject = "mailto:security@opentiara.local",
  expirationSec = 12 * 3600,
} = {}) {
  const aud = new URL(endpoint).origin;
  const exp = Math.floor(Date.now() / 1000) + Math.min(24 * 3600, Math.max(60, Number(expirationSec) || 3600));
  const headerB64 = Buffer.from(JSON.stringify({ typ: "JWT", alg: "ES256" }), "utf8").toString("base64url");
  const payloadB64 = Buffer.from(JSON.stringify({ aud, exp, sub: subject }), "utf8").toString("base64url");
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto
    .sign("sha256", Buffer.from(signingInput, "utf8"), {
      key: vapidKeys.privateKey,
      dsaEncoding: "ieee-p1363",
    })
    .toString("base64url");
  const jwt = `${signingInput}.${sig}`;
  return {
    jwt,
    authorization: `vapid t=${jwt}, k=${vapidKeys.publicKeyBase64Url}`,
  };
}

/**
 * Encrypts a UTF-8 push payload per RFC 8291 (`aes128gcm` content encoding).
 */
export function encryptWebPushPayload(plaintext, { p256dh, auth }) {
  const uaPublic = Buffer.from(p256dh, "base64url");
  const authSecret = Buffer.from(auth, "base64url");

  const asEcdh = crypto.createECDH("prime256v1");
  asEcdh.generateKeys();
  const asPublic = asEcdh.getPublicKey();
  const sharedSecret = asEcdh.computeSecret(uaPublic);
  const salt = crypto.randomBytes(16);

  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\0", "utf8"), uaPublic, asPublic]);
  const ikm = Buffer.from(crypto.hkdfSync("sha256", sharedSecret, authSecret, keyInfo, 32));
  const cek = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0", "utf8"), 16),
  );
  const nonce = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0", "utf8"), 12),
  );

  const padded = Buffer.concat([Buffer.from(String(plaintext), "utf8"), Buffer.from([0x02])]);
  const cipher = crypto.createCipheriv("aes-128-gcm", cek, nonce);
  const encrypted = Buffer.concat([cipher.update(padded), cipher.final(), cipher.getAuthTag()]);

  const rsBuf = Buffer.alloc(4);
  rsBuf.writeUInt32BE(4096, 0);
  const body = Buffer.concat([salt, rsBuf, Buffer.from([asPublic.length]), asPublic, encrypted]);

  return {
    body,
    contentEncoding: "aes128gcm",
    salt,
    asPublic,
  };
}

/**
 * Decrypts an RFC 8291 (`aes128gcm`) Web Push body for test/interoperability verification.
 */
export function decryptWebPushPayload(bodyBuffer, { uaEcdh, auth }) {
  const buf = Buffer.isBuffer(bodyBuffer) ? bodyBuffer : Buffer.from(bodyBuffer);
  if (buf.length < 16 + 4 + 1 + 65 + 17) {
    throw new Error("Web Push aes128gcm body too short.");
  }
  const salt = buf.subarray(0, 16);
  const idLen = buf[20];
  const asPublic = buf.subarray(21, 21 + idLen);
  const payloadWithTag = buf.subarray(21 + idLen);
  const ciphertext = payloadWithTag.subarray(0, payloadWithTag.length - 16);
  const authTag = payloadWithTag.subarray(payloadWithTag.length - 16);

  const uaPublic = uaEcdh.getPublicKey();
  const authSecret = Buffer.from(auth, "base64url");
  const sharedSecret = uaEcdh.computeSecret(asPublic);

  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\0", "utf8"), uaPublic, asPublic]);
  const ikm = Buffer.from(crypto.hkdfSync("sha256", sharedSecret, authSecret, keyInfo, 32));
  const cek = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0", "utf8"), 16),
  );
  const nonce = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0", "utf8"), 12),
  );

  const decipher = crypto.createDecipheriv("aes-128-gcm", cek, nonce);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

  // Strip trailing 0x00 padding and final 0x02 delimiter (RFC 8188)
  let end = decrypted.length;
  while (end > 0 && decrypted[end - 1] === 0x00) end -= 1;
  if (end === 0 || decrypted[end - 1] !== 0x02) {
    throw new Error("Invalid RFC 8188 record delimiter.");
  }
  return decrypted.subarray(0, end - 1).toString("utf8");
}
