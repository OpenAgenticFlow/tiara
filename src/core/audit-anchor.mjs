import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { SecurityInvariantError } from "../guard/index.mjs";

export const AUDIT_ANCHOR_PROTOCOL = "HHP-AUDIT-ANCHOR-V1";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const VALID_ANCHOR_MODES = new Set(["off", "per-approval", "periodic"]);

/**
 * Deterministic canonical payload for phone/device ECDSA P-256 audit-head co-signing.
 */
export function buildAuditAnchorSigningPayload({
  seq,
  headHash,
  anchoredAt,
  hubId = "",
} = {}) {
  return Buffer.from(
    [
      AUDIT_ANCHOR_PROTOCOL,
      String(Number(seq) || 0),
      String(headHash || "").trim(),
      String(anchoredAt || "").trim(),
      String(hubId || "").trim(),
    ].join("\n"),
    "utf8",
  );
}

function parseP256PublicKey(publicKeySpki) {
  if (!publicKeySpki) return null;
  if (typeof publicKeySpki === "object" && typeof publicKeySpki.asymmetricKeyType === "string") {
    return publicKeySpki;
  }
  const text = String(publicKeySpki).trim();
  if (!text) return null;
  let keyObj;
  if (text.includes("BEGIN PUBLIC KEY")) {
    keyObj = crypto.createPublicKey(text);
  } else {
    const der = /^[A-Za-z0-9_-]+$/.test(text)
      ? Buffer.from(text, "base64url")
      : Buffer.from(text, "base64");
    keyObj = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
  }
  if (keyObj.asymmetricKeyType !== "ec" || keyObj.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new SecurityInvariantError("Audit anchor co-signing key MUST be EC P-256 (prime256v1).", {
      code: "INVALID_ANCHOR_KEY",
      statusCode: 400,
    });
  }
  return keyObj;
}

function decodeSignatureBytes(sig) {
  if (Buffer.isBuffer(sig)) return sig;
  const text = String(sig || "").trim();
  if (!text) return Buffer.alloc(0);
  if (/^[A-Za-z0-9_-]+$/.test(text)) return Buffer.from(text, "base64url");
  return Buffer.from(text, "base64");
}

/**
 * Verifies an ECDSA P-256 co-signature over an HHP-AUDIT-ANCHOR-V1 anchor record.
 * Supports both IEEE-P1363 (64-byte raw r||s) and ASN.1 DER encodings.
 */
export function verifyAnchorCosignature(anchor, { publicKeySpki = null } = {}) {
  try {
    const cosig = anchor?.cosignature || anchor;
    const keyInput = publicKeySpki || cosig?.publicKeySpki;
    const sigInput = cosig?.signature;
    if (!keyInput || !sigInput) return false;

    const keyObj = parseP256PublicKey(keyInput);
    const sigBuf = decodeSignatureBytes(sigInput);
    if (!keyObj || sigBuf.length === 0) return false;

    const payload = buildAuditAnchorSigningPayload({
      seq: anchor.seq,
      headHash: anchor.headHash,
      anchoredAt: cosig.anchoredAt || anchor.anchoredAt,
      hubId: cosig.hubId ?? anchor.hubId ?? "",
    });

    if (sigBuf.length === 64) {
      return crypto.verify("sha256", payload, { key: keyObj, dsaEncoding: "ieee-p1363" }, sigBuf);
    }
    return crypto.verify("sha256", payload, keyObj, sigBuf);
  } catch {
    return false;
  }
}

/**
 * Permits strictly HTTPS webhook URLs or loopback HTTP URLs (127.0.0.1, localhost, [::1]).
 */
export function assertSafeAnchorWebhookUrl(rawUrl) {
  const text = String(rawUrl || "").trim();
  if (!text) return null;
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    throw new SecurityInvariantError(`Invalid audit anchor webhook URL: ${text}`, {
      code: "INSECURE_ANCHOR_WEBHOOK_URL",
      statusCode: 400,
    });
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol === "https:") return parsed.toString();
  if (parsed.protocol === "http:" && LOOPBACK_HOSTS.has(host)) return parsed.toString();
  throw new SecurityInvariantError(
    `Audit anchor webhook URL must use HTTPS or loopback HTTP (rejected: ${parsed.protocol}//${host}).`,
    { code: "INSECURE_ANCHOR_WEBHOOK_URL", statusCode: 400 },
  );
}

/**
 * Manages opt-in external audit-log head-hash anchoring (HHP-AUDIT-ANCHOR-V1).
 * Defaults strictly to mode="off" (zero outbound network traffic / zero telemetry).
 */
export class AuditAnchorManager {
  #mode;
  #intervalSec;
  #filePath;
  #webhookUrl;
  #webhookSecret;
  #hubId;
  #fetchImpl;
  #logger;
  #timer = null;
  #history = [];
  #maxHistory = 200;

  constructor({
    mode = "off",
    intervalSec = 300,
    filePath = null,
    webhookUrl = null,
    webhookSecret = null,
    hubId = "",
    fetchImpl = fetch,
    logger = null,
  } = {}) {
    const normMode = String(mode || "off").trim().toLowerCase();
    this.#mode = VALID_ANCHOR_MODES.has(normMode) ? normMode : "off";
    this.#intervalSec = Math.max(10, Math.min(86_400, Number(intervalSec) || 300));
    this.#filePath = filePath ? String(filePath).trim() : null;
    this.#webhookUrl = webhookUrl ? assertSafeAnchorWebhookUrl(webhookUrl) : null;
    this.#webhookSecret = webhookSecret ? String(webhookSecret) : null;
    this.#hubId = String(hubId || "").slice(0, 80);
    this.#fetchImpl = fetchImpl;
    this.#logger = logger;
  }

  get mode() {
    return this.#mode;
  }

  get intervalSec() {
    return this.#intervalSec;
  }

  #persistRecord(record) {
    this.#history.push(record);
    if (this.#history.length > this.#maxHistory) {
      this.#history.shift();
    }
    if (this.#filePath) {
      fs.mkdirSync(path.dirname(this.#filePath), { recursive: true, mode: 0o700 });
      fs.appendFileSync(this.#filePath, `${JSON.stringify(record)}\n`, { mode: 0o600 });
      try {
        fs.chmodSync(this.#filePath, 0o600);
      } catch {
        // Ignore chmod on Windows
      }
    }
  }

  async #deliverWebhook(record) {
    if (!this.#webhookUrl) return { delivered: false, skipped: true };
    const bodyText = JSON.stringify(record);
    const headers = {
      "Content-Type": "application/json",
      "X-Tiara-Anchor-Protocol": AUDIT_ANCHOR_PROTOCOL,
    };
    if (this.#webhookSecret) {
      const mac = crypto
        .createHmac("sha256", this.#webhookSecret)
        .update(bodyText, "utf8")
        .digest("hex");
      headers["X-Tiara-Anchor-Signature"] = `sha256=${mac}`;
    }
    const res = await this.#fetchImpl(this.#webhookUrl, {
      method: "POST",
      headers,
      body: bodyText,
      signal: AbortSignal.timeout(5000),
    });
    return { delivered: Boolean(res?.ok), status: res?.status || 0 };
  }

  async anchorHead(head, { reason = "manual", cosignature = null, anchoredAt = null } = {}) {
    const seq = Number(head?.seq) || 0;
    const headHash = String(head?.headHash || "");
    const count = Number(head?.count ?? seq) || 0;
    const record = {
      protocol: AUDIT_ANCHOR_PROTOCOL,
      seq,
      headHash,
      count,
      anchoredAt: anchoredAt || new Date().toISOString(),
      reason: String(reason || "manual").slice(0, 64),
      hubId: this.#hubId,
      cosignature: cosignature || null,
    };
    this.#persistRecord(record);
    if (this.#webhookUrl) {
      try {
        await this.#deliverWebhook(record);
      } catch (err) {
        this.#logger?.(`[opentiara-anchor] webhook delivery failed: ${err?.message || "error"}`);
      }
    }
    return record;
  }

  async recordCosignedAnchor({
    seq,
    headHash,
    anchoredAt,
    deviceId = "",
    publicKeySpki,
    signature,
    hubId = undefined,
  } = {}) {
    const ts = String(anchoredAt || new Date().toISOString());
    const resolvedHubId = hubId !== undefined ? String(hubId || "") : this.#hubId;
    const candidate = {
      protocol: AUDIT_ANCHOR_PROTOCOL,
      seq: Number(seq) || 0,
      headHash: String(headHash || "").trim(),
      anchoredAt: ts,
      hubId: resolvedHubId,
      cosignature: {
        deviceId: String(deviceId || "").slice(0, 64),
        publicKeySpki: typeof publicKeySpki === "string" ? publicKeySpki : null,
        signature: typeof signature === "string" ? signature : "",
        anchoredAt: ts,
        hubId: resolvedHubId,
      },
    };
    const valid = verifyAnchorCosignature(candidate, { publicKeySpki });
    if (!valid) {
      throw new SecurityInvariantError("Invalid ECDSA P-256 audit anchor co-signature.", {
        code: "INVALID_ANCHOR_SIGNATURE",
        statusCode: 403,
      });
    }
    return this.anchorHead(
      { seq: candidate.seq, headHash: candidate.headHash, count: candidate.seq },
      { reason: "cosigned", cosignature: candidate.cosignature, anchoredAt: ts },
    );
  }

  start(getHeadFn) {
    if (this.#mode !== "periodic" || this.#timer || typeof getHeadFn !== "function") return;
    this.#timer = setInterval(() => {
      void Promise.resolve(getHeadFn())
        .then((head) => {
          if (head && head.seq > 0) {
            return this.anchorHead(head, { reason: "periodic" });
          }
          return null;
        })
        .catch((err) => {
          this.#logger?.(`[opentiara-anchor] periodic anchor failed: ${err?.message || "error"}`);
        });
    }, this.#intervalSec * 1000);
    this.#timer.unref?.();
  }

  stop() {
    if (this.#timer) {
      clearInterval(this.#timer);
      this.#timer = null;
    }
  }

  getLatest() {
    return this.#history.length > 0 ? structuredClone(this.#history[this.#history.length - 1]) : null;
  }

  list({ limit = 50 } = {}) {
    const n = Math.max(1, Math.min(this.#maxHistory, Number(limit) || 50));
    return this.#history.slice(-n).reverse().map((r) => structuredClone(r));
  }
}
