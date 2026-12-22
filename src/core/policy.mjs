import fs from "node:fs";
import path from "node:path";
import { DEFAULT_STATE_DIR } from "./config.mjs";
import { parseYaml } from "./yaml.mjs";
import { SecurityInvariantError } from "../guard/index.mjs";

export const DEFAULT_POLICY_PATH = path.join(DEFAULT_STATE_DIR, "policy.yaml");

const RISK_RANK = {
  medium: 1,
  high: 2,
  critical: 3,
};

const AMOUNT_KEY_RE = /(amount|total|price|cost|value|sum|payment|usd|eur|krw|jpy|gbp|transfer)/i;

function normalizeRiskLevel(value, fallback = "high") {
  const lower = String(value || "").trim().toLowerCase();
  return Object.hasOwn(RISK_RANK, lower) ? lower : fallback;
}

function elevateRisk(current, target) {
  const c = normalizeRiskLevel(current, "high");
  const t = normalizeRiskLevel(target, "high");
  return RISK_RANK[t] > RISK_RANK[c] ? t : c;
}

function normalizeStringList(value) {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => String(item ?? "").trim())
    .filter((item) => item.length > 0);
}

function parseOriginLike(raw) {
  const text = String(raw || "").trim();
  if (!text) return { origin: "", host: "" };
  try {
    const u = new URL(text.includes("://") ? text : `https://${text}`);
    return {
      origin: u.origin.toLowerCase(),
      host: u.hostname.toLowerCase(),
    };
  } catch {
    return {
      origin: text.toLowerCase(),
      host: text.toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0],
    };
  }
}

function originMatchesRule(targetOrigin, rule) {
  const cleanedRule = String(rule || "").trim().toLowerCase();
  if (!cleanedRule) return false;
  const target = parseOriginLike(targetOrigin);
  if (!target.origin && !target.host) return false;

  // Wildcard host rule: *.example.com or https://*.example.com
  const wildcardHost = cleanedRule
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split(":")[0];
  if (wildcardHost.startsWith("*.")) {
    const suffix = wildcardHost.slice(2);
    return target.host === suffix || target.host.endsWith(`.${suffix}`);
  }

  if (cleanedRule.includes("://")) {
    const parsedRule = parseOriginLike(cleanedRule);
    return target.origin === parsedRule.origin;
  }

  return target.host === wildcardHost || target.origin === cleanedRule;
}

function parseCurrencyNumber(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value !== "string") return null;
  const cleaned = value.trim().replace(/,/g, "");
  const match = cleaned.match(/-?\d+(?:\.\d+)?/);
  if (!match) return null;
  const num = Number(match[0]);
  return Number.isFinite(num) ? num : null;
}

/**
 * Extracts the largest monetary/numeric amount from boundParams (if present).
 */
export function extractNumericAmount(boundParams, depth = 0) {
  if (boundParams == null || depth > 3) return null;
  if (typeof boundParams === "number" || typeof boundParams === "string") {
    return parseCurrencyNumber(boundParams);
  }
  if (typeof boundParams !== "object") return null;

  let maxAmount = null;
  const entries = Array.isArray(boundParams)
    ? boundParams.map((v, i) => [String(i), v])
    : Object.entries(boundParams);

  for (const [key, val] of entries) {
    let candidate = null;
    if (AMOUNT_KEY_RE.test(key) && (typeof val === "number" || typeof val === "string")) {
      candidate = parseCurrencyNumber(val);
    } else if (val && typeof val === "object") {
      candidate = extractNumericAmount(val, depth + 1);
    }
    if (candidate !== null && (maxAmount === null || candidate > maxAmount)) {
      maxAmount = candidate;
    }
  }
  return maxAmount;
}

/**
 * Normalizes a parsed policy object into a deterministic structure.
 */
export function parsePolicyObject(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new SecurityInvariantError("Policy document must be an object.", {
      code: "INVALID_POLICY",
      statusCode: 400,
    });
  }

  const thresholdsRaw = raw.amount_thresholds || raw.amountThresholds || {};
  const highNum =
    thresholdsRaw.high !== undefined && thresholdsRaw.high !== null
      ? Number(thresholdsRaw.high)
      : null;
  const criticalNum =
    thresholdsRaw.critical !== undefined && thresholdsRaw.critical !== null
      ? Number(thresholdsRaw.critical)
      : null;

  const escRaw = raw.escalation || {};
  const afterSec =
    escRaw.after_sec !== undefined && escRaw.after_sec !== null
      ? Number(escRaw.after_sec)
      : escRaw.afterSec !== undefined && escRaw.afterSec !== null
      ? Number(escRaw.afterSec)
      : null;

  const vaultBindingsRaw = raw.vault_bindings || raw.vaultBindings || null;
  const vaultBindings = [];
  if (Array.isArray(vaultBindingsRaw)) {
    for (const item of vaultBindingsRaw) {
      if (!item || typeof item !== "object") continue;
      const ref = String(item.vault_ref || item.vaultRef || "").trim();
      const origins = normalizeStringList(item.origins || (item.origin ? [item.origin] : []));
      if (ref && origins.length > 0) {
        vaultBindings.push({ vault_ref: ref, origins });
      }
    }
  } else if (vaultBindingsRaw && typeof vaultBindingsRaw === "object") {
    for (const [refKey, val] of Object.entries(vaultBindingsRaw)) {
      const ref = String(refKey || "").trim();
      const origins = normalizeStringList(Array.isArray(val) ? val : [val]);
      if (ref && origins.length > 0) {
        vaultBindings.push({ vault_ref: ref, origins });
      }
    }
  }

  return {
    blocked_origins: normalizeStringList(raw.blocked_origins || raw.blockedOrigins),
    critical_origins: normalizeStringList(raw.critical_origins || raw.criticalOrigins),
    strict_vault_bindings: Boolean(raw.strict_vault_bindings ?? raw.strictVaultBindings ?? false),
    vault_bindings: vaultBindings,
    amount_thresholds: {
      high: Number.isFinite(highNum) && highNum >= 0 ? highNum : null,
      critical: Number.isFinite(criticalNum) && criticalNum >= 0 ? criticalNum : null,
    },
    escalation: {
      after_sec: Number.isFinite(afterSec) && afterSec > 0 ? afterSec : null,
      channels: normalizeStringList(escRaw.channels),
    },
  };
}

function vaultRefMatchesRule(vaultRef, ruleRef) {
  const target = String(vaultRef || "").trim();
  const rule = String(ruleRef || "").trim();
  if (!target || !rule) return false;
  if (rule.endsWith("*")) {
    return target.startsWith(rule.slice(0, -1));
  }
  return target === rule;
}

/**
 * Evaluates vault_ref <-> origin binding policy for Blind Fill and Blind TOTP.
 * Throws VAULT_ORIGIN_MISMATCH (403) when a bound vault_ref is requested for a different origin,
 * or when strict_vault_bindings is enabled and no binding rule permits the pair.
 */
export function evaluateVaultBinding(policy, { vaultRef = "", origin = "" } = {}) {
  const ref = String(vaultRef || "").trim();
  const orig = String(origin || "").trim();
  if (!policy) {
    return { allowed: true, explicitlyBound: false, matchedRule: null };
  }
  const normalized = parsePolicyObject(policy);
  const matchingRules = normalized.vault_bindings.filter((entry) =>
    vaultRefMatchesRule(ref, entry.vault_ref),
  );

  if (matchingRules.length > 0) {
    for (const rule of matchingRules) {
      if (rule.origins.some((allowedOrig) => originMatchesRule(orig, allowedOrig))) {
        return { allowed: true, explicitlyBound: true, matchedRule: rule.vault_ref };
      }
    }
    throw new SecurityInvariantError(
      `Vault reference "${ref}" is not bound to origin "${orig}" in policy.yaml.`,
      { code: "VAULT_ORIGIN_MISMATCH", statusCode: 403 },
    );
  }

  if (normalized.strict_vault_bindings) {
    throw new SecurityInvariantError(
      `Vault reference "${ref}" has no explicit origin binding in strict policy mode.`,
      { code: "VAULT_ORIGIN_MISMATCH", statusCode: 403 },
    );
  }

  return { allowed: true, explicitlyBound: false, matchedRule: null };
}

/**
 * Loads and parses `~/.opentiara/policy.yaml` (supports YAML via parseSimpleYaml or JSON).
 * Returns null if the policy file does not exist.
 */
export function parsePolicyFile(filePath = DEFAULT_POLICY_PATH) {
  if (!filePath || !fs.existsSync(filePath)) {
    return null;
  }
  const rawText = fs.readFileSync(filePath, "utf8").trim();
  if (!rawText) {
    return parsePolicyObject({});
  }
  let parsed;
  if (rawText.startsWith("{")) {
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      throw new SecurityInvariantError(`Invalid JSON policy file: ${err.message}`, {
        code: "INVALID_POLICY",
        statusCode: 400,
      });
    }
  } else {
    try {
      parsed = parseYaml(rawText);
    } catch (err) {
      throw new SecurityInvariantError(`Invalid YAML policy file: ${err.message}`, {
        code: "INVALID_POLICY",
        statusCode: 400,
      });
    }
  }
  return parsePolicyObject(parsed);
}

/**
 * Evaluates a declarative OpenTiara approval policy against an incoming approval request.
 * Throws SecurityInvariantError (code: POLICY_DENIED, statusCode: 403) on blocked origins.
 */
export function evaluateApprovalPolicy(
  policy,
  { action = "", origin = "", riskLevel = "high", boundParams = null } = {},
) {
  let effectiveRiskLevel = normalizeRiskLevel(riskLevel, "high");
  const matchedRules = [];

  if (!policy) {
    return {
      allowed: true,
      action: String(action || ""),
      origin: String(origin || ""),
      effectiveRiskLevel,
      matchedRules,
      extractedAmount: extractNumericAmount(boundParams),
      escalateAfterSec: null,
      escalationChannels: [],
    };
  }

  const normalized = parsePolicyObject(policy);

  for (const blockedRule of normalized.blocked_origins) {
    if (originMatchesRule(origin, blockedRule)) {
      throw new SecurityInvariantError(
        `Approval request for origin "${origin}" denied by policy rule "${blockedRule}".`,
        {
          code: "POLICY_DENIED",
          statusCode: 403,
        },
      );
    }
  }

  for (const criticalRule of normalized.critical_origins) {
    if (originMatchesRule(origin, criticalRule)) {
      effectiveRiskLevel = elevateRisk(effectiveRiskLevel, "critical");
      matchedRules.push(`critical_origin:${criticalRule}`);
      break;
    }
  }

  const extractedAmount = extractNumericAmount(boundParams);
  if (extractedAmount !== null) {
    if (
      normalized.amount_thresholds.critical !== null &&
      extractedAmount >= normalized.amount_thresholds.critical
    ) {
      effectiveRiskLevel = elevateRisk(effectiveRiskLevel, "critical");
      matchedRules.push(`amount_threshold:critical>=${normalized.amount_thresholds.critical}`);
    } else if (
      normalized.amount_thresholds.high !== null &&
      extractedAmount >= normalized.amount_thresholds.high
    ) {
      effectiveRiskLevel = elevateRisk(effectiveRiskLevel, "high");
      matchedRules.push(`amount_threshold:high>=${normalized.amount_thresholds.high}`);
    }
  }

  const escalateAfterSec =
    normalized.escalation.after_sec && normalized.escalation.channels.length > 0
      ? normalized.escalation.after_sec
      : null;
  const escalationChannels = escalateAfterSec ? [...normalized.escalation.channels] : [];

  return {
    allowed: true,
    action: String(action || ""),
    origin: String(origin || ""),
    effectiveRiskLevel,
    matchedRules,
    extractedAmount,
    escalateAfterSec,
    escalationChannels,
  };
}
