import crypto from "node:crypto";
import { SecurityInvariantError } from "../guard/index.mjs";

const MAX_BOUND_PARAMS_BYTES = 8 * 1024;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const IDEMPOTENCY_KEY_RE = /^[\x21-\x7e]{1,128}$/;

export const EXECUTION_STATES = Object.freeze([
  "PENDING",
  "APPROVED",
  "EXECUTING",
  "COMMITTED",
  "FAILED",
  "UNKNOWN_OUTCOME",
  "DRIFT_BLOCKED",
]);

/**
 * Validates and normalizes an optional idempotency key (1-128 printable ASCII, no whitespace).
 */
export function normalizeIdempotencyKey(raw) {
  if (raw === undefined || raw === null) return null;
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  if (!IDEMPOTENCY_KEY_RE.test(trimmed)) {
    throw new SecurityInvariantError(
      "idempotency_key must be 1-128 printable ASCII characters without whitespace.",
      { code: "INVALID_IDEMPOTENCY_KEY", statusCode: 400 },
    );
  }
  return trimmed;
}

function normalizeValue(val, depth = 0) {
  if (depth > 8) {
    throw new SecurityInvariantError("bound_params exceeds maximum nesting depth (8).", {
      code: "INVALID_BOUND_PARAMS",
      statusCode: 400,
    });
  }
  if (val === null || typeof val === "string" || typeof val === "number" || typeof val === "boolean") {
    if (typeof val === "number" && !Number.isFinite(val)) {
      throw new SecurityInvariantError("bound_params cannot contain NaN or Infinity.", {
        code: "INVALID_BOUND_PARAMS",
        statusCode: 400,
      });
    }
    return val;
  }
  if (Array.isArray(val)) {
    return val.map((item) => normalizeValue(item, depth + 1));
  }
  if (typeof val === "object") {
    const out = {};
    const keys = Object.keys(val).sort();
    for (const k of keys) {
      if (FORBIDDEN_KEYS.has(k)) continue;
      const v = val[k];
      if (v === undefined) continue;
      out[k] = normalizeValue(v, depth + 1);
    }
    return out;
  }
  throw new SecurityInvariantError("bound_params must contain only JSON-serializable values.", {
    code: "INVALID_BOUND_PARAMS",
    statusCode: 400,
  });
}

/**
 * Deterministically canonicalizes bound approval parameters (sorted keys, <= 8 KB).
 */
export function canonicalizeBoundParams(params) {
  if (params === null || params === undefined) return null;
  if (typeof params !== "object" || Array.isArray(params)) {
    throw new SecurityInvariantError("bound_params must be a JSON object.", {
      code: "INVALID_BOUND_PARAMS",
      statusCode: 400,
    });
  }
  const canonicalObject = normalizeValue(params, 0);
  const canonicalJson = JSON.stringify(canonicalObject);
  if (Buffer.byteLength(canonicalJson, "utf8") > MAX_BOUND_PARAMS_BYTES) {
    throw new SecurityInvariantError("bound_params exceeds 8 KB limit.", {
      code: "INVALID_BOUND_PARAMS",
      statusCode: 400,
    });
  }
  return { canonicalObject, canonicalJson };
}

function normalizeOriginLoose(origin) {
  const raw = String(origin || "").trim();
  if (!raw) return "";
  try {
    return new URL(raw).origin.toLowerCase();
  } catch {
    return raw.toLowerCase();
  }
}

/**
 * Computes a deterministic SHA-256 digest binding approved action, origin, and canonical parameters.
 */
export function computeApprovalDigest({ action = "", origin = "", boundParams = null } = {}) {
  const canon = boundParams ? canonicalizeBoundParams(boundParams) : null;
  const payload = [
    "HHP-BIND-V1",
    String(action || "").trim(),
    normalizeOriginLoose(origin),
    canon ? canon.canonicalJson : "",
  ].join("\n");
  return `sha256:${crypto.createHash("sha256").update(payload, "utf8").digest("hex")}`;
}

/**
 * Sidecar-enforced verification that an execution attempt matches the exact human-approved
 * action, origin, and bound parameters (prevents post-approval parameter tampering & replays).
 */
export function verifyExecutionBinding(ticket, { action, origin, params, idempotencyKey = null } = {}) {
  if (!ticket) {
    throw new SecurityInvariantError("Approval ticket not found.", {
      code: "TICKET_NOT_FOUND",
      statusCode: 404,
    });
  }
  if (ticket.status !== "APPROVED") {
    throw new SecurityInvariantError(
      `Ticket ${ticket.id} is not APPROVED (current status: ${ticket.status}).`,
      { code: "APPROVAL_NOT_GRANTED", statusCode: 403 },
    );
  }
  if (ticket.executionConsumedAt) {
    throw new SecurityInvariantError(
      `Approval ticket ${ticket.id} was already consumed at ${ticket.executionConsumedAt}.`,
      { code: "APPROVAL_ALREADY_CONSUMED", statusCode: 409 },
    );
  }

  const normalizedKey = normalizeIdempotencyKey(idempotencyKey);
  if (ticket.idempotencyKey) {
    if (!normalizedKey || normalizedKey !== ticket.idempotencyKey) {
      throw new SecurityInvariantError(
        `Execution idempotency_key mismatch for ticket ${ticket.id}.`,
        { code: "IDEMPOTENCY_KEY_MISMATCH", statusCode: 403 },
      );
    }
  }

  const candidateAction = action !== undefined && action !== null ? String(action).trim() : ticket.action;
  if (candidateAction !== ticket.action) {
    throw new SecurityInvariantError(
      `Execution action mismatch: approved "${ticket.action}", attempted "${candidateAction}".`,
      { code: "APPROVAL_BINDING_MISMATCH", statusCode: 403 },
    );
  }

  const expectedOrigin = normalizeOriginLoose(ticket.origin);
  if (expectedOrigin) {
    const candidateOrigin = normalizeOriginLoose(origin !== undefined ? origin : ticket.origin);
    if (candidateOrigin !== expectedOrigin) {
      throw new SecurityInvariantError(
        `Execution origin mismatch: approved "${expectedOrigin}", attempted "${candidateOrigin}".`,
        { code: "APPROVAL_BINDING_MISMATCH", statusCode: 403 },
      );
    }
  }

  if (ticket.boundParams !== null && ticket.boundParams !== undefined) {
    const actualDigest = computeApprovalDigest({
      action: candidateAction,
      origin: expectedOrigin,
      boundParams: params ?? null,
    });
    const expectedBuf = Buffer.from(String(ticket.approvalDigest || ""), "utf8");
    const actualBuf = Buffer.from(actualDigest, "utf8");
    if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
      throw new SecurityInvariantError(
        "Execution parameters do not match the human-approved bound_params digest.",
        { code: "APPROVAL_BINDING_MISMATCH", statusCode: 403 },
      );
    }
  }

  return {
    verified: true,
    ticketId: ticket.id,
    action: ticket.action,
    origin: ticket.origin,
    approvalDigest: ticket.approvalDigest || null,
  };
}
