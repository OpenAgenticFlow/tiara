import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { SecurityInvariantError } from "../guard/index.mjs";

export const APPROVE_SIGNING_PROTOCOL = "HHP-APPROVE-V1";
export const APPROVE_SIGNING_ALGORITHM = "ECDSA-P256-SHA256";

function fromBase64Url(value, fieldName) {
  if (typeof value !== "string" || value.length === 0 || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new SecurityInvariantError(`Invalid base64url field: ${fieldName}`, {
      code: "INVALID_DEVICE_SIGNATURE",
      statusCode: 400,
    });
  }
  return Buffer.from(value, "base64url");
}

export function generateApprovalNonce() {
  return crypto.randomBytes(16).toString("base64url");
}

/**
 * Deterministic canonical payload signed by hardware-backed ECDSA P-256 device keys.
 */
export function buildApprovalSigningPayload({
  ticketId,
  origin,
  action,
  riskLevel,
  approvalNonce,
  approvalDigest = "",
}) {
  const lines = [
    APPROVE_SIGNING_PROTOCOL,
    String(ticketId || ""),
    String(origin || ""),
    String(action || ""),
    String(riskLevel || "high"),
    String(approvalNonce || ""),
  ];
  if (approvalDigest) {
    lines.push(String(approvalDigest));
  }
  return Buffer.from(lines.join("\n"), "utf8");
}

/**
 * Registry of paired hardware/device ECDSA P-256 SPKI public keys with
 * single-use approval nonce replay protection.
 */
export class DeviceKeyRegistry {
  #devices = new Map();
  #consumedNonces = new Set();
  #maxConsumedNonces = 4096;
  #filePath = null;

  constructor({ filePath = null } = {}) {
    this.#filePath = filePath || null;
    this.#load();
  }

  #load() {
    if (!this.#filePath || !fs.existsSync(this.#filePath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.#filePath, "utf8"));
      if (!Array.isArray(parsed)) return;
      for (const item of parsed) {
        if (!item || typeof item.publicKeySpki !== "string") continue;
        try {
          const spkiDer = fromBase64Url(item.publicKeySpki, "publicKeySpki");
          const keyObject = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });
          if (keyObject.asymmetricKeyType !== "ec" || keyObject.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
            continue;
          }
          const keyId = crypto.createHash("sha256").update(spkiDer).digest("hex").slice(0, 16);
          this.#devices.set(keyId, {
            keyId,
            publicKeySpki: item.publicKeySpki,
            keyObject,
            deviceLabel: String(item.deviceLabel || "Paired Companion").slice(0, 80),
            hardwareBacked: Boolean(item.hardwareBacked),
            algorithm: APPROVE_SIGNING_ALGORITHM,
            registeredAt: String(item.registeredAt || new Date().toISOString()),
          });
        } catch {
          // Skip malformed persisted entry
        }
      }
    } catch {
      // Ignore corrupt device registry file
    }
  }

  #save() {
    if (!this.#filePath) return;
    fs.mkdirSync(path.dirname(this.#filePath), { recursive: true, mode: 0o700 });
    const serialized = Array.from(this.#devices.values()).map((e) => ({
      keyId: e.keyId,
      publicKeySpki: e.publicKeySpki,
      deviceLabel: e.deviceLabel,
      hardwareBacked: e.hardwareBacked,
      algorithm: e.algorithm,
      registeredAt: e.registeredAt,
    }));
    fs.writeFileSync(this.#filePath, `${JSON.stringify(serialized, null, 2)}\n`, { mode: 0o600 });
    try {
      fs.chmodSync(this.#filePath, 0o600);
    } catch {
      // ignore chmod on Windows
    }
  }

  register({
    publicKeySpki,
    deviceLabel = "Paired Companion",
    hardwareBacked = false,
    algorithm = APPROVE_SIGNING_ALGORITHM,
  } = {}) {
    if (algorithm !== APPROVE_SIGNING_ALGORITHM) {
      throw new SecurityInvariantError(`Unsupported signing algorithm: ${algorithm}`, {
        code: "UNSUPPORTED_SIGNING_ALGORITHM",
        statusCode: 400,
      });
    }
    const spkiDer = fromBase64Url(publicKeySpki, "publicKeySpki");
    let keyObject;
    try {
      keyObject = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });
    } catch {
      throw new SecurityInvariantError("Malformed ECDSA P-256 SPKI public key.", {
        code: "INVALID_DEVICE_KEY",
        statusCode: 400,
      });
    }
    if (keyObject.asymmetricKeyType !== "ec" || keyObject.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
      throw new SecurityInvariantError("Device signing key MUST be an EC P-256 (prime256v1) key.", {
        code: "INVALID_DEVICE_KEY",
        statusCode: 400,
      });
    }

    const keyId = crypto.createHash("sha256").update(spkiDer).digest("hex").slice(0, 16);
    const entry = {
      keyId,
      publicKeySpki,
      keyObject,
      deviceLabel: String(deviceLabel || "Paired Companion").slice(0, 80),
      hardwareBacked: Boolean(hardwareBacked),
      algorithm: APPROVE_SIGNING_ALGORITHM,
      registeredAt: new Date().toISOString(),
    };
    this.#devices.set(keyId, entry);
    this.#save();
    return this.#publicEntry(entry);
  }

  list() {
    return Array.from(this.#devices.values()).map((e) => this.#publicEntry(e));
  }

  count() {
    return this.#devices.size;
  }

  has(keyId) {
    return this.#devices.has(keyId);
  }

  getPublicKeySpki(keyId) {
    const entry = this.#devices.get(String(keyId || "").trim());
    return entry ? entry.publicKeySpki : null;
  }

  verifyApproval({
    ticket,
    deviceKeyId,
    deviceSignature,
    signedNonce,
  }) {
    const entry = this.#devices.get(String(deviceKeyId || "").trim());
    if (!entry) {
      throw new SecurityInvariantError("Unknown or unregistered device signing keyId.", {
        code: "UNKNOWN_DEVICE_KEY",
        statusCode: 403,
      });
    }

    const expectedNonce = String(ticket?.approvalNonce || "");
    const candidateNonce = String(signedNonce || "");
    if (!expectedNonce || candidateNonce !== expectedNonce) {
      throw new SecurityInvariantError("Approval nonce mismatch.", {
        code: "INVALID_APPROVAL_NONCE",
        statusCode: 403,
      });
    }
    if (this.#consumedNonces.has(expectedNonce)) {
      throw new SecurityInvariantError("Approval nonce already consumed (replay rejected).", {
        code: "NONCE_REPLAYED",
        statusCode: 409,
      });
    }

    const sigDer = fromBase64Url(deviceSignature, "deviceSignature");
    const payload = buildApprovalSigningPayload({
      ticketId: ticket.id,
      origin: ticket.origin,
      action: ticket.action,
      riskLevel: ticket.riskLevel,
      approvalNonce: expectedNonce,
      approvalDigest: ticket.approvalDigest || "",
    });

    let valid = false;
    try {
      valid = crypto.verify("sha256", payload, entry.keyObject, sigDer);
    } catch {
      valid = false;
    }

    if (!valid) {
      throw new SecurityInvariantError("ECDSA P-256 device approval signature verification failed.", {
        code: "INVALID_DEVICE_SIGNATURE",
        statusCode: 403,
      });
    }

    if (this.#consumedNonces.size >= this.#maxConsumedNonces) {
      const oldest = this.#consumedNonces.values().next().value;
      if (oldest) this.#consumedNonces.delete(oldest);
    }
    this.#consumedNonces.add(expectedNonce);

    return {
      verified: true,
      protocol: APPROVE_SIGNING_PROTOCOL,
      algorithm: APPROVE_SIGNING_ALGORITHM,
      keyId: entry.keyId,
      deviceLabel: entry.deviceLabel,
      hardwareBacked: entry.hardwareBacked,
      verifiedAt: new Date().toISOString(),
    };
  }

  #publicEntry(entry) {
    return {
      keyId: entry.keyId,
      deviceLabel: entry.deviceLabel,
      hardwareBacked: entry.hardwareBacked,
      algorithm: entry.algorithm,
      registeredAt: entry.registeredAt,
    };
  }
}
