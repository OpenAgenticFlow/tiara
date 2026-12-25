/**
 * Signed Org `policy.yaml` (`#118`, `#119`).
 *
 * Uses zero-dependency Node `node:crypto` Ed25519 (and supports ECDSA P-256)
 * detached signatures (`policy.yaml.sig`, protocol `TIARA-POLICY-SIG-V1`) so
 * teams can prevent local developers or prompt-injected agents from weakening
 * org-managed firewall policies or calling `/api/firewall/allow`.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { SecurityInvariantError } from "../guard/index.mjs";

export const POLICY_SIG_PROTOCOL = "TIARA-POLICY-SIG-V1";

function computeKeyId(publicKeyPem) {
  return crypto.createHash("sha256").update(String(publicKeyPem), "utf8").digest("hex").slice(0, 16);
}

function sha256Hex(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function canonicalSigningPayload({ protocol, orgId, lockAllowlist, sha256, signedAt }) {
  return Buffer.from(
    [protocol, orgId, String(Boolean(lockAllowlist)), sha256, signedAt].join("\n"),
    "utf8",
  );
}

/** Generates a new Ed25519 signing keypair for org-signed policy manifests. */
export function generatePolicySigningKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  return {
    algorithm: "Ed25519",
    keyId: computeKeyId(publicKeyPem),
    publicKeyPem,
    privateKeyPem,
  };
}

/**
 * Creates a detached signature envelope (`<policyPath>.sig`, mode 0600) over `policy.yaml`.
 */
export function signPolicyFile(
  policyPath,
  {
    privateKeyPem,
    sigPath = `${policyPath}.sig`,
    orgId = "default-org",
    lockAllowlist = true,
  } = {},
) {
  if (!policyPath || !fs.existsSync(policyPath)) {
    throw new SecurityInvariantError(`Policy file not found: ${policyPath}`, {
      code: "POLICY_NOT_FOUND",
      statusCode: 404,
    });
  }
  if (!privateKeyPem) {
    throw new SecurityInvariantError("privateKeyPem is required to sign policy.yaml.", {
      code: "MISSING_SIGNING_KEY",
      statusCode: 400,
    });
  }

  const keyObj = crypto.createPrivateKey(privateKeyPem);
  const keyType = keyObj.asymmetricKeyType;
  if (keyType !== "ed25519" && keyType !== "ec") {
    throw new SecurityInvariantError(`Unsupported policy signing key type: ${keyType}`, {
      code: "UNSUPPORTED_SIGNING_KEY",
      statusCode: 400,
    });
  }
  const algorithm = keyType === "ed25519" ? "Ed25519" : "ES256";
  const publicKeyPem = crypto.createPublicKey(keyObj).export({ type: "spki", format: "pem" }).toString();
  const rawBytes = fs.readFileSync(policyPath);
  const digest = sha256Hex(rawBytes);
  const signedAt = new Date().toISOString();

  const payload = canonicalSigningPayload({
    protocol: POLICY_SIG_PROTOCOL,
    orgId: String(orgId || "default-org"),
    lockAllowlist: Boolean(lockAllowlist),
    sha256: digest,
    signedAt,
  });

  const sigBuf =
    keyType === "ed25519"
      ? crypto.sign(null, payload, keyObj)
      : crypto.sign("sha256", payload, keyObj);

  const envelope = {
    protocol: POLICY_SIG_PROTOCOL,
    algorithm,
    keyId: computeKeyId(publicKeyPem),
    orgId: String(orgId || "default-org"),
    lockAllowlist: Boolean(lockAllowlist),
    sha256: digest,
    signedAt,
    signature: sigBuf.toString("base64"),
  };

  fs.mkdirSync(path.dirname(sigPath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(sigPath, `${JSON.stringify(envelope, null, 2)}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(sigPath, 0o600);
  } catch {
    // ignore chmod on Windows
  }

  return { sigPath, envelope, publicKeyPem };
}

/**
 * Verifies a detached `policy.yaml.sig` envelope against the current `policy.yaml` bytes
 * and the supplied public key.
 */
export function verifyPolicyFileSignature(
  policyPath,
  { publicKeyPem = null, sigPath = `${policyPath}.sig` } = {},
) {
  if (!policyPath || !fs.existsSync(policyPath)) {
    return { valid: false, code: "POLICY_NOT_FOUND", reason: `Policy file not found: ${policyPath}` };
  }
  if (!sigPath || !fs.existsSync(sigPath)) {
    return { valid: false, code: "SIGNATURE_MISSING", reason: `Signature file not found: ${sigPath}` };
  }

  let envelope;
  try {
    envelope = JSON.parse(fs.readFileSync(sigPath, "utf8"));
  } catch {
    return { valid: false, code: "SIGNATURE_MALFORMED", reason: "Signature file is not valid JSON." };
  }

  if (envelope?.protocol !== POLICY_SIG_PROTOCOL || !envelope?.signature || !envelope?.sha256) {
    return { valid: false, code: "SIGNATURE_MALFORMED", reason: "Invalid TIARA-POLICY-SIG-V1 envelope." };
  }

  const currentDigest = sha256Hex(fs.readFileSync(policyPath));
  const expBuf = Buffer.from(String(envelope.sha256), "utf8");
  const actBuf = Buffer.from(currentDigest, "utf8");
  if (expBuf.length !== actBuf.length || !crypto.timingSafeEqual(expBuf, actBuf)) {
    return {
      valid: false,
      code: "POLICY_TAMPERED",
      reason: "policy.yaml SHA-256 digest does not match signed envelope.",
      orgId: envelope.orgId,
      keyId: envelope.keyId,
    };
  }

  const resolvedPub = publicKeyPem || process.env.OPENTIARA_ORG_POLICY_PUBKEY || null;
  if (!resolvedPub) {
    return {
      valid: false,
      code: "MISSING_PUBLIC_KEY",
      reason: "Public key is required to verify policy signature.",
      orgId: envelope.orgId,
      keyId: envelope.keyId,
    };
  }

  try {
    const pubObj = crypto.createPublicKey(resolvedPub);
    const payload = canonicalSigningPayload({
      protocol: envelope.protocol,
      orgId: String(envelope.orgId || "default-org"),
      lockAllowlist: Boolean(envelope.lockAllowlist),
      sha256: envelope.sha256,
      signedAt: String(envelope.signedAt || ""),
    });
    const sigBuf = Buffer.from(envelope.signature, "base64");
    const ok =
      pubObj.asymmetricKeyType === "ed25519"
        ? crypto.verify(null, payload, pubObj, sigBuf)
        : crypto.verify("sha256", payload, pubObj, sigBuf);
    if (!ok) {
      return {
        valid: false,
        code: "ORG_POLICY_SIGNATURE_INVALID",
        reason: "Cryptographic signature verification failed.",
        orgId: envelope.orgId,
        keyId: envelope.keyId,
      };
    }
  } catch (err) {
    return {
      valid: false,
      code: "ORG_POLICY_SIGNATURE_INVALID",
      reason: err.message,
      orgId: envelope.orgId,
      keyId: envelope.keyId,
    };
  }

  return {
    valid: true,
    code: null,
    reason: null,
    orgId: envelope.orgId,
    keyId: envelope.keyId,
    algorithm: envelope.algorithm,
    lockAllowlist: Boolean(envelope.lockAllowlist),
    signedAt: envelope.signedAt,
    sigPath,
  };
}

/**
 * Checks whether `policyPath` is locked by an org-signed `.sig` envelope (or enforced
 * via `OPENTIARA_ORG_POLICY_PUBKEY`). Throws `ORG_POLICY_SIGNATURE_INVALID` if a required
 * org pubkey is configured and the signature is missing/invalid.
 */
export function isOrgPolicyLocked(policyPath, { sigPath = `${policyPath}.sig`, env = process.env } = {}) {
  const configuredPub = env?.OPENTIARA_ORG_POLICY_PUBKEY || null;
  const sigExists = Boolean(sigPath && fs.existsSync(sigPath));

  if (configuredPub) {
    const verified = verifyPolicyFileSignature(policyPath, { publicKeyPem: configuredPub, sigPath });
    if (!verified.valid) {
      throw new SecurityInvariantError(
        `Org-managed policy signature check failed: ${verified.reason}`,
        { code: "ORG_POLICY_SIGNATURE_INVALID", statusCode: 403 },
      );
    }
    return {
      locked: verified.lockAllowlist !== false,
      orgId: verified.orgId,
      keyId: verified.keyId,
      sigPath,
      verified: true,
    };
  }

  if (!sigExists) {
    return { locked: false, orgId: null, keyId: null, sigPath: null, verified: false };
  }

  try {
    const envObj = JSON.parse(fs.readFileSync(sigPath, "utf8"));
    if (envObj?.protocol === POLICY_SIG_PROTOCOL && envObj.lockAllowlist !== false) {
      return {
        locked: true,
        orgId: String(envObj.orgId || "default-org"),
        keyId: String(envObj.keyId || ""),
        sigPath,
        verified: false,
      };
    }
  } catch {
    return {
      locked: true,
      orgId: "unknown-org",
      keyId: "",
      sigPath,
      verified: false,
    };
  }

  return { locked: false, orgId: null, keyId: null, sigPath, verified: false };
}
