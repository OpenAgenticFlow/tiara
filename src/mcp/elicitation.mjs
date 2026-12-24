import crypto from "node:crypto";
import { SecurityInvariantError } from "../guard/index.mjs";

export const ELICITATION_ERROR_CODE = -32003;

export const SENSITIVE_ELICITATION_FIELD_RE =
  /(?:password|passwd|passcode|pwd|otp|totp|one[-_]?time|2fa|mfa|\bpin\b|cvv|cvc|card[-_]?num|credit[-_]?card|secret|api[-_]?key|access[-_]?token|auth[-_]?token|private[-_]?key|seed[-_]?phrase|mnemonic|ssn)/i;

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const ALLOWED_PRIMITIVE_TYPES = new Set(["string", "number", "integer", "boolean"]);
const MAX_FORM_FIELDS = 12;
const MAX_STRING_LENGTH = 280;
const FORBIDDEN_PROPERTY_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function parseSafeElicitationUrl(rawUrl, { rejectPairParam = false } = {}) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new SecurityInvariantError("URL Mode elicitation requires a non-empty url.", {
      code: "INVALID_ELICITATION_URL",
      statusCode: 400,
    });
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SecurityInvariantError("Invalid URL in elicitation request.", {
      code: "INVALID_ELICITATION_URL",
      statusCode: 403,
    });
  }
  if (parsed.username || parsed.password) {
    throw new SecurityInvariantError("Elicitation URL MUST NOT contain embedded userinfo credentials.", {
      code: "INVALID_ELICITATION_URL",
      statusCode: 403,
    });
  }
  const proto = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  const isSafe = proto === "https:" || (proto === "http:" && LOOPBACK_HOSTS.has(host));
  if (!isSafe) {
    throw new SecurityInvariantError(
      `Elicitation URL must use https:// or loopback http:// (rejected: ${parsed.protocol}).`,
      { code: "INVALID_ELICITATION_URL", statusCode: 403 },
    );
  }
  if (rejectPairParam && /(?:^|[?#&])pair=/i.test(`${parsed.search}${parsed.hash}`)) {
    throw new SecurityInvariantError(
      "Client-facing elicitation URL MUST NOT include pairing token parameters.",
      { code: "UNSAFE_ELICITATION_URL", statusCode: 403 },
    );
  }
  return parsed;
}

function assertNonSensitiveField(key, prop) {
  const format = String(prop?.format || "").trim().toLowerCase();
  if (format === "password") {
    throw new SecurityInvariantError(
      `MCP Form Elicitation field "${key}" requests a password; use tiara_request_blind_fill or tiara_request_blind_otp instead (0 B to LLM).`,
      { code: "TIARA_ELICITATION_SECRET_BLOCKED", statusCode: 403 },
    );
  }
  const inspectValues = [key, prop?.title, prop?.description];
  for (const val of inspectValues) {
    if (typeof val === "string" && SENSITIVE_ELICITATION_FIELD_RE.test(val)) {
      throw new SecurityInvariantError(
        `MCP Form Elicitation field "${key}" appears to request a secret/credential; blocked by OpenTiara zero-secret invariant.`,
        { code: "TIARA_ELICITATION_SECRET_BLOCKED", statusCode: 403 },
      );
    }
  }
}

/**
 * Parses and validates an MCP `elicitation/create` params object (URL Mode or Form Mode).
 * Enforces OpenTiara's P0 zero-secret invariant (blocks password/OTP/token fields in Form Mode)
 * and strict HTTPS/loopback URL validation in URL Mode.
 */
export function parseElicitationRequest(params) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new SecurityInvariantError("MCP elicitation/create params must be an object.", {
      code: "INVALID_ELICITATION_REQUEST",
      statusCode: 400,
    });
  }

  const message = typeof params.message === "string" ? params.message.trim().slice(0, 500) : "";
  if (!message) {
    throw new SecurityInvariantError("MCP elicitation/create requires a non-empty message.", {
      code: "INVALID_ELICITATION_REQUEST",
      statusCode: 400,
    });
  }

  const mode = String(params.mode || "form").trim().toLowerCase();
  if (mode !== "url" && mode !== "form") {
    throw new SecurityInvariantError(
      `Unsupported MCP elicitation mode "${mode}". Supported: "url", "form".`,
      { code: "INVALID_ELICITATION_MODE", statusCode: 400 },
    );
  }

  if (mode === "url") {
    const parsed = parseSafeElicitationUrl(params.url);
    const elicitationId =
      typeof params.elicitationId === "string" && params.elicitationId.trim()
        ? params.elicitationId.trim().slice(0, 128)
        : crypto.randomUUID();
    return {
      mode: "url",
      elicitationId,
      url: parsed.toString(),
      origin: parsed.origin,
      message,
    };
  }

  // Form Mode (MCP 2025-06-18 flat primitive object schema)
  const rawSchema = params.requestedSchema;
  if (
    !rawSchema ||
    typeof rawSchema !== "object" ||
    Array.isArray(rawSchema) ||
    rawSchema.type !== "object" ||
    !rawSchema.properties ||
    typeof rawSchema.properties !== "object" ||
    Array.isArray(rawSchema.properties)
  ) {
    throw new SecurityInvariantError(
      "MCP Form Elicitation requires requestedSchema with type='object' and properties.",
      { code: "INVALID_ELICITATION_SCHEMA", statusCode: 400 },
    );
  }

  const entries = Object.entries(rawSchema.properties);
  if (entries.length === 0 || entries.length > MAX_FORM_FIELDS) {
    throw new SecurityInvariantError(
      `MCP Form Elicitation must declare between 1 and ${MAX_FORM_FIELDS} fields.`,
      { code: "INVALID_ELICITATION_SCHEMA", statusCode: 400 },
    );
  }

  const cleanProperties = {};
  for (const [key, prop] of entries) {
    if (FORBIDDEN_PROPERTY_KEYS.has(key)) {
      throw new SecurityInvariantError(
        `MCP Form Elicitation field "${key}" uses a forbidden prototype key.`,
        { code: "INVALID_ELICITATION_SCHEMA", statusCode: 400 },
      );
    }
    if (!key || !prop || typeof prop !== "object" || Array.isArray(prop)) {
      throw new SecurityInvariantError(`Invalid schema definition for field "${key}".`, {
        code: "INVALID_ELICITATION_SCHEMA",
        statusCode: 400,
      });
    }
    assertNonSensitiveField(key, prop);

    const type = String(prop.type || "").trim().toLowerCase();
    if (!ALLOWED_PRIMITIVE_TYPES.has(type)) {
      throw new SecurityInvariantError(
        `MCP Form Elicitation field "${key}" uses unsupported type "${type}" (flat primitives only).`,
        { code: "INVALID_ELICITATION_SCHEMA", statusCode: 400 },
      );
    }

    const cleanProp = { type };
    if (typeof prop.title === "string" && prop.title.trim()) {
      cleanProp.title = prop.title.trim().slice(0, 100);
    }
    if (typeof prop.description === "string" && prop.description.trim()) {
      cleanProp.description = prop.description.trim().slice(0, 200);
    }
    if (Array.isArray(prop.enum) && prop.enum.length > 0) {
      cleanProp.enum = prop.enum.slice(0, 32).map((v) => String(v));
    }
    if (prop.default !== undefined) {
      cleanProp.default = prop.default;
    }
    if (typeof prop.minimum === "number" && Number.isFinite(prop.minimum)) {
      cleanProp.minimum = prop.minimum;
    }
    if (typeof prop.maximum === "number" && Number.isFinite(prop.maximum)) {
      cleanProp.maximum = prop.maximum;
    }
    if (typeof prop.minLength === "number" && Number.isFinite(prop.minLength) && prop.minLength >= 0) {
      cleanProp.minLength = Math.floor(prop.minLength);
    }
    if (typeof prop.maxLength === "number" && Number.isFinite(prop.maxLength) && prop.maxLength >= 0) {
      cleanProp.maxLength = Math.min(MAX_STRING_LENGTH, Math.floor(prop.maxLength));
    }
    cleanProperties[key] = cleanProp;
  }

  const required = Array.isArray(rawSchema.required)
    ? rawSchema.required.filter((k) => typeof k === "string" && Object.hasOwn(cleanProperties, k))
    : [];

  return {
    mode: "form",
    elicitationId:
      typeof params.elicitationId === "string" && params.elicitationId.trim()
        ? params.elicitationId.trim().slice(0, 128)
        : null,
    message,
    requestedSchema: {
      type: "object",
      properties: cleanProperties,
      ...(required.length > 0 ? { required } : {}),
    },
  };
}

/**
 * Validates human-submitted Form Mode elicitation content against `requestedSchema`.
 */
export function validateElicitationFormContent(requestedSchema, rawContent) {
  if (!requestedSchema || typeof requestedSchema !== "object" || !requestedSchema.properties) {
    throw new SecurityInvariantError("Missing requestedSchema for form content validation.", {
      code: "INVALID_ELICITATION_SCHEMA",
      statusCode: 400,
    });
  }
  if (!rawContent || typeof rawContent !== "object" || Array.isArray(rawContent)) {
    throw new SecurityInvariantError("Form elicitation content must be an object.", {
      code: "INVALID_ELICITATION_CONTENT",
      statusCode: 400,
    });
  }

  const props = requestedSchema.properties;
  const required = Array.isArray(requestedSchema.required) ? requestedSchema.required : [];

  for (const key of Object.keys(rawContent)) {
    if (FORBIDDEN_PROPERTY_KEYS.has(key)) {
      throw new SecurityInvariantError(
        `Form elicitation content field "${key}" uses a forbidden prototype key.`,
        { code: "INVALID_ELICITATION_CONTENT", statusCode: 400 },
      );
    }
    if (!Object.hasOwn(props, key)) {
      throw new SecurityInvariantError(`Unexpected form elicitation field "${key}".`, {
        code: "INVALID_ELICITATION_CONTENT",
        statusCode: 400,
      });
    }
    assertNonSensitiveField(key, props[key]);
  }

  const out = {};
  for (const [key, prop] of Object.entries(props)) {
    if (FORBIDDEN_PROPERTY_KEYS.has(key)) {
      throw new SecurityInvariantError(
        `Requested schema field "${key}" uses a forbidden prototype key.`,
        { code: "INVALID_ELICITATION_SCHEMA", statusCode: 400 },
      );
    }
    assertNonSensitiveField(key, prop);
    const hasVal = Object.hasOwn(rawContent, key) && rawContent[key] !== undefined && rawContent[key] !== null;
    if (!hasVal) {
      if (required.includes(key)) {
        throw new SecurityInvariantError(`Required form elicitation field "${key}" is missing.`, {
          code: "INVALID_ELICITATION_CONTENT",
          statusCode: 400,
        });
      }
      continue;
    }

    const val = rawContent[key];
    if (prop.type === "boolean") {
      if (typeof val !== "boolean") {
        throw new SecurityInvariantError(`Field "${key}" must be a boolean.`, {
          code: "INVALID_ELICITATION_CONTENT",
          statusCode: 400,
        });
      }
      out[key] = val;
    } else if (prop.type === "number" || prop.type === "integer") {
      const num = typeof val === "number" ? val : Number(val);
      if (!Number.isFinite(num) || (prop.type === "integer" && !Number.isInteger(num))) {
        throw new SecurityInvariantError(`Field "${key}" must be a valid ${prop.type}.`, {
          code: "INVALID_ELICITATION_CONTENT",
          statusCode: 400,
        });
      }
      if (typeof prop.minimum === "number" && num < prop.minimum) {
        throw new SecurityInvariantError(`Field "${key}" is below minimum (${prop.minimum}).`, {
          code: "INVALID_ELICITATION_CONTENT",
          statusCode: 400,
        });
      }
      if (typeof prop.maximum === "number" && num > prop.maximum) {
        throw new SecurityInvariantError(`Field "${key}" exceeds maximum (${prop.maximum}).`, {
          code: "INVALID_ELICITATION_CONTENT",
          statusCode: 400,
        });
      }
      out[key] = num;
    } else {
      if (typeof val !== "string") {
        throw new SecurityInvariantError(`Field "${key}" must be a string.`, {
          code: "INVALID_ELICITATION_CONTENT",
          statusCode: 400,
        });
      }
      const trimmed = val.trim();
      const maxLen = typeof prop.maxLength === "number" ? Math.min(MAX_STRING_LENGTH, prop.maxLength) : MAX_STRING_LENGTH;
      if (trimmed.length > maxLen) {
        throw new SecurityInvariantError(`Field "${key}" exceeds max length (${maxLen}).`, {
          code: "INVALID_ELICITATION_CONTENT",
          statusCode: 400,
        });
      }
      if (typeof prop.minLength === "number" && trimmed.length < prop.minLength) {
        throw new SecurityInvariantError(`Field "${key}" is shorter than minLength (${prop.minLength}).`, {
          code: "INVALID_ELICITATION_CONTENT",
          statusCode: 400,
        });
      }
      if (Array.isArray(prop.enum) && prop.enum.length > 0 && !prop.enum.includes(trimmed)) {
        throw new SecurityInvariantError(`Field "${key}" must be one of: ${prop.enum.join(", ")}.`, {
          code: "INVALID_ELICITATION_CONTENT",
          statusCode: 400,
        });
      }
      out[key] = trimmed;
    }
  }

  return out;
}

/**
 * Maps an HHP v1.0 resolution into an MCP Elicitation JSON-RPC result object.
 */
export function buildElicitationResult({ decision, mode, requestedSchema = null, content = null } = {}) {
  const norm = String(decision || "").trim().toLowerCase();
  if (norm === "approved" || norm === "handed_back" || norm === "accept") {
    if (mode === "form") {
      const validated = validateElicitationFormContent(requestedSchema, content || {});
      return { action: "accept", content: validated };
    }
    return { action: "accept" };
  }
  if (norm === "rejected" || norm === "decline") {
    return { action: "decline" };
  }
  return { action: "cancel" };
}

export function buildElicitationCompleteNotification(elicitationId) {
  return {
    jsonrpc: "2.0",
    method: "notifications/elicitation/complete",
    params: {
      elicitationId: String(elicitationId),
    },
  };
}

export function buildUrlElicitationRequest({ id, elicitationId, url, message }) {
  const parsed = parseSafeElicitationUrl(url, { rejectPairParam: true });
  return {
    jsonrpc: "2.0",
    id,
    method: "elicitation/create",
    params: {
      mode: "url",
      elicitationId: String(elicitationId || crypto.randomUUID()),
      url: parsed.toString(),
      message: String(message || "Action requires human confirmation in OpenTiara.").slice(0, 500),
    },
  };
}

/**
 * Races an HHP v1.0 phone ticket resolution against an optional desktop MCP Client
 * URL Mode `elicitation/create` prompt:
 * - If the phone resolves first, sends `notifications/elicitation/complete` to dismiss desktop UI.
 * - If the desktop client declines or cancels first, invokes `onClientDeclineOrCancel`.
 * - If the desktop client errors or does not respond, phone approval continues unaffected.
 */
export async function runWithClientUrlElicitation({
  ticket,
  publicUrl,
  requestUrlElicitation,
  sendElicitationComplete,
  waitTicket,
  onClientDeclineOrCancel = null,
}) {
  if (!ticket?.id || typeof waitTicket !== "function") {
    throw new Error("runWithClientUrlElicitation requires ticket and waitTicket.");
  }

  let safeBase = "";
  try {
    const parsed = parseSafeElicitationUrl(publicUrl, { rejectPairParam: true });
    safeBase = parsed.origin;
  } catch {
    return waitTicket();
  }

  const targetUrl = `${safeBase}/#ticket=${encodeURIComponent(ticket.id)}`;
  const msg = ticket.summary || `OpenTiara handoff (${ticket.action || ticket.kind}) requires confirmation.`;

  let settled = false;
  const ticketPromise = Promise.resolve().then(() => waitTicket());

  if (typeof requestUrlElicitation === "function") {
    Promise.resolve()
      .then(() =>
        requestUrlElicitation({
          elicitationId: ticket.id,
          url: targetUrl,
          message: msg,
        }),
      )
      .then(async (clientRes) => {
        if (settled) return;
        const action = String(clientRes?.action || "").trim().toLowerCase();
        if (action === "decline" || action === "cancel") {
          await onClientDeclineOrCancel?.(action);
        }
      })
      .catch(() => {
        // Desktop client elicitation is best-effort; phone push remains authoritative.
      });
  }

  try {
    const result = await ticketPromise;
    settled = true;
    try {
      await sendElicitationComplete?.(ticket.id);
    } catch {
      // Ignore notification delivery errors
    }
    return result;
  } finally {
    settled = true;
  }
}
