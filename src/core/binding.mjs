import crypto from "node:crypto";
import { assertLinearSafeRegex, SecurityInvariantError } from "../guard/index.mjs";

const MAX_BOUND_PARAMS_BYTES = 8 * 1024;
const MAX_PAGE_STATE_BYTES = 8 * 1024;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const IDEMPOTENCY_KEY_RE = /^[\x21-\x7e]{1,128}$/;

export const PAGE_STATE_PROTOCOL = "HHP-PAGE-V1";

// Case-insensitive, linear-safe source patterns. `source` is exported so browser-side
// capture code (Chrome CDP Runtime.evaluate / MV3 content script) can compile the exact
// same regexes without re-typing them; `regex` is the validated RegExp used in Node.
const RISK_WARNING_SOURCES = Object.freeze([
  Object.freeze({
    code: "FINAL_SALE",
    source: "(?:\\bfinal[ \\t]+sale\\b|\\ball[ \\t]+sales[ \\t]+final\\b)",
  }),
  Object.freeze({
    code: "NON_REFUNDABLE",
    source: "(?:\\bnon[- ]?refundable\\b|\\bno[ \\t]+refunds?\\b|\\bno[ \\t]+returns?\\b|환불[ \\t]*불가|반품[ \\t]*불가|청약철회[ \\t]*불가)",
  }),
  Object.freeze({
    code: "AUTO_RENEWAL",
    source: "(?:\\bauto[- ]?renew(?:s|al|ing)?\\b|\\bautomatically[ \\t]+renews?\\b|\\brecurring[ \\t]+(?:charge|billing|payment)s?\\b|자동[ \\t]*결제|자동[ \\t]*갱신)",
  }),
  Object.freeze({
    code: "RETURN_WINDOW",
    source: "(?:\\b\\d{1,3}[ \\t-]?days?[ \\t]+(?:return|returns|refund|exchange|money[- ]back)\\b|\\breturns?[ \\t]+(?:window|period)\\b|\\breturns?[ \\t]+(?:accepted[ \\t]+)?(?:within|for)[ \\t]+\\d{1,3}[ \\t]+days?\\b|\\d{1,3}[ \\t]*일[ \\t]*(?:이내)?[ \\t]*(?:반품|교환|환불)|(?:반품|교환|환불)[ \\t]*(?:기한|가능[ \\t]*기간))",
  }),
  Object.freeze({
    code: "EXCHANGE_ONLY",
    source: "(?:\\bexchanges?[ \\t]+only\\b|\\bonly[ \\t]+exchanges?\\b|교환[ \\t]*만[ \\t]*(?:가능|됩니다)?|교환[ \\t]*전용)",
  }),
  Object.freeze({
    code: "STORE_CREDIT",
    source: "(?:\\bstore[ \\t-]?credit\\b|\\bmerchandise[ \\t]+credit\\b|스토어[ \\t]*크레딧|상품권[ \\t]*(?:으로)?[ \\t]*만[ \\t]*(?:환불|지급)|적립금[ \\t]*(?:으로)?[ \\t]*만[ \\t]*(?:환불|지급))",
  }),
]);

export const EXTRACTABLE_RISK_WARNING_PATTERNS = Object.freeze(
  RISK_WARNING_SOURCES.map((item) =>
    Object.freeze({
      code: item.code,
      source: item.source,
      regex: assertLinearSafeRegex(`(?i)${item.source}`),
    }),
  ),
);

const RISK_WARNING_CODES = new Set(EXTRACTABLE_RISK_WARNING_PATTERNS.map((item) => item.code));

/**
 * Extracts normalized checkout risk warning codes (`FINAL_SALE`, `NON_REFUNDABLE`,
 * `AUTO_RENEWAL`, `RETURN_WINDOW`, `EXCHANGE_ONLY`, `STORE_CREDIT`) from text or a
 * page-state snapshot without mutating digests.
 */
export function extractCheckoutRiskWarnings(input) {
  let haystack = "";
  if (typeof input === "string") {
    haystack = input;
  } else if (input && typeof input === "object") {
    const parts = [
      input.title || "",
      input.heading || "",
      input.summary || "",
      ...(Array.isArray(input.primaryButtons) ? input.primaryButtons : []),
      ...(Array.isArray(input.riskWarnings) ? input.riskWarnings : []),
    ];
    haystack = parts.join(" ");
  }
  if (!haystack) return [];
  const found = new Set();
  for (const item of EXTRACTABLE_RISK_WARNING_PATTERNS) {
    if (item.regex.test(haystack)) found.add(item.code);
  }
  if (input && typeof input === "object" && Array.isArray(input.riskWarnings)) {
    for (const w of input.riskWarnings) {
      const code = String(w || "").trim().toUpperCase();
      if (RISK_WARNING_CODES.has(code)) {
        found.add(code);
      }
    }
  }
  return Array.from(found).sort();
}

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

function normalizePageText(value, maxLen = 160) {
  return String(value ?? "").replace(/\s+/g, " ").trim().slice(0, maxLen);
}

function normalizePageList(value, { maxItems = 8, maxLen = 80 } = {}) {
  if (!Array.isArray(value)) return [];
  const seen = new Set();
  const out = [];
  for (const item of value) {
    const text = normalizePageText(item, maxLen);
    if (!text || seen.has(text)) continue;
    seen.add(text);
    out.push(text);
  }
  out.sort();
  return out.slice(0, maxItems);
}

function normalizeFormAction(rawAction) {
  const text = String(rawAction || "").trim();
  if (!text) return "";
  try {
    const u = new URL(text);
    if (u.protocol === "http:" || u.protocol === "https:") {
      return `${u.origin.toLowerCase()}${u.pathname}`.slice(0, 160);
    }
    return "";
  } catch {
    return text.split("?")[0].split("#")[0].slice(0, 160);
  }
}

/**
 * Normalizes a strictly non-secret page/DOM state snapshot captured by the sidecar.
 * Never includes input values, cookies, storage, or query strings.
 */
export function normalizePageStateSnapshot(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const origin = normalizeOriginLoose(raw.origin || "");
  const pathname = String(raw.pathname || "").split("?")[0].split("#")[0].trim().slice(0, 180) || "/";
  const title = normalizePageText(raw.title, 160);
  const heading = normalizePageText(raw.heading, 160);
  const visibleAmounts = normalizePageList(raw.visibleAmounts, { maxItems: 8, maxLen: 48 });
  const primaryButtons = normalizePageList(raw.primaryButtons, { maxItems: 6, maxLen: 64 });
  const formActions = normalizePageList(
    Array.isArray(raw.formActions) ? raw.formActions.map(normalizeFormAction).filter(Boolean) : [],
    { maxItems: 4, maxLen: 160 },
  );

  const snapshot = {
    origin,
    pathname,
    title,
    heading,
    visibleAmounts,
    primaryButtons,
    formActions,
  };
  // Preserve byte-identical HHP-PAGE-V1 digest when riskWarnings is absent/empty.
  if (Array.isArray(raw.riskWarnings) && raw.riskWarnings.length > 0) {
    const normWarnings = normalizePageList(
      raw.riskWarnings.map((w) => String(w || "").trim().toUpperCase()).filter(Boolean),
      { maxItems: 6, maxLen: 32 },
    );
    if (normWarnings.length > 0) {
      snapshot.riskWarnings = normWarnings;
    }
  }
  const json = JSON.stringify(snapshot);
  if (Buffer.byteLength(json, "utf8") > MAX_PAGE_STATE_BYTES) {
    snapshot.visibleAmounts = snapshot.visibleAmounts.slice(0, 4);
    snapshot.primaryButtons = snapshot.primaryButtons.slice(0, 4);
    snapshot.formActions = snapshot.formActions.slice(0, 2);
  }
  return snapshot;
}

/**
 * Computes a deterministic SHA-256 digest over a normalized non-secret page/DOM state snapshot.
 * Returns null if snapshot is null/empty.
 */
export function computePageStateDigest(snapshot) {
  const normalized = normalizePageStateSnapshot(snapshot);
  if (!normalized) return null;
  const canonicalJson = JSON.stringify(normalized);
  const payload = `${PAGE_STATE_PROTOCOL}\n${canonicalJson}`;
  return `sha256:${crypto.createHash("sha256").update(payload, "utf8").digest("hex")}`;
}

/**
 * Computes a deterministic SHA-256 digest binding approved action, origin, canonical parameters,
 * and (optionally) a sidecar-captured pageStateDigest.
 *
 * Backward compatibility: when pageStateDigest is null/falsy, the exact 4-line HHP-BIND-V1
 * format is preserved byte-identically.
 */
export function computeApprovalDigest({
  action = "",
  origin = "",
  boundParams = null,
  pageStateDigest = null,
} = {}) {
  const canon = boundParams ? canonicalizeBoundParams(boundParams) : null;
  const lines = [
    "HHP-BIND-V1",
    String(action || "").trim(),
    normalizeOriginLoose(origin),
    canon ? canon.canonicalJson : "",
  ];
  const psd = typeof pageStateDigest === "string" ? pageStateDigest.trim() : "";
  if (psd) {
    lines.push(psd);
  }
  const payload = lines.join("\n");
  return `sha256:${crypto.createHash("sha256").update(payload, "utf8").digest("hex")}`;
}

/**
 * Sidecar-enforced verification that an execution attempt matches the exact human-approved
 * action, origin, bound parameters, and optional pageStateDigest.
 */
export function verifyExecutionBinding(
  ticket,
  { action, origin, params, idempotencyKey = null, pageStateDigest = undefined } = {},
) {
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

  const hasBoundParams = ticket.boundParams !== null && ticket.boundParams !== undefined;
  const hasPageState = Boolean(ticket.pageStateDigest);
  if (hasBoundParams || hasPageState) {
    const actualDigest = computeApprovalDigest({
      action: candidateAction,
      origin: expectedOrigin,
      boundParams: hasBoundParams ? (params ?? null) : null,
      pageStateDigest: hasPageState ? (pageStateDigest ?? ticket.pageStateDigest) : null,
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
