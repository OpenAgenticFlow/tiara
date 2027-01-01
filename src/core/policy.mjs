import fs from "node:fs";
import path from "node:path";
import { DEFAULT_STATE_DIR } from "./config.mjs";
import { parseYaml } from "./yaml.mjs";
import { SecurityInvariantError } from "../guard/index.mjs";
import { originMatchesRule, parseOriginLike } from "./origin.mjs";
import { isOrgPolicyLocked } from "./policy-signing.mjs";

export const DEFAULT_POLICY_PATH = path.join(DEFAULT_STATE_DIR, "policy.yaml");

/**
 * Core built-in shell/file tools (mirrors `FILE_TOOLS` ∪ `SHELL_TOOLS` in
 * `src/firewall/index.mjs`). Allowlisting one of these in `firewall.allowlist_tools`
 * bypasses Checks 1–5 of the firewall engine, so the policy API refuses to add them.
 */
export const CORE_BUILTIN_TOOL_NAMES = Object.freeze([
  "bash",
  "before_read_file",
  "before_shell_execution",
  "delete",
  "delete_file",
  "edit",
  "edit_file",
  "editfiles",
  "exec",
  "execute_command",
  "glob",
  "grep",
  "multiedit",
  "multi_replace_file_content",
  "notebookedit",
  "pre_read_code",
  "pre_run_command",
  "pre_write_code",
  "read",
  "read_code",
  "read_file",
  "replace",
  "replace_file_content",
  "run_command",
  "run_shell_command",
  "sh",
  "shell",
  "strreplace",
  "terminal",
  "view",
  "view_file",
  "write",
  "write_code",
  "write_file",
  "zsh",
]);

const CORE_BUILTIN_TOOL_SET = new Set(CORE_BUILTIN_TOOL_NAMES);

export function isCoreBuiltinTool(toolName) {
  return CORE_BUILTIN_TOOL_SET.has(String(toolName || "").trim().toLowerCase());
}

const RISK_RANK = {
  medium: 1,
  high: 2,
  critical: 3,
};

const AMOUNT_KEY_RE = /(amount|total|price|cost|value|sum|payment|usd|eur|krw|jpy|gbp|transfer)/i;
const CAP_INCREASE_ACTION_RE =
  /\b(?:increase_spending_cap|raise_spending_cap|increase_cap|raise_limit|update_spending_cap)\b/i;
const FINANCIAL_ACTION_RE =
  /(?:^|[\s_-])(?:pay|payment|checkout|purchase|buy|transfer|wire|charge|invoice|refund|payout|withdraw|billing)(?:[\s_-]|$)/i;

export const POLICY_PRESETS = Object.freeze({
  "narrow-money-delete": Object.freeze({
    amount_thresholds: { high: 50, critical: 500 },
    spending_caps: {
      per_action_cap: 500,
      daily_cap: 1500,
      probation_cap: 100,
      probation_min_commits: 3,
      window_hours: 24,
      merchant_caps: {},
      risk_group_caps: {},
    },
  }),
  "strict-financial": Object.freeze({
    strict_vault_bindings: true,
    amount_thresholds: { high: 1, critical: 100 },
    spending_caps: {
      per_action_cap: 200,
      daily_cap: 500,
      probation_cap: 50,
      probation_min_commits: 5,
      window_hours: 24,
      merchant_caps: {},
      risk_group_caps: {},
    },
  }),
});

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


function parseCurrencyNumber(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value !== "string") return null;
  const cleaned = value.trim().replace(/,/g, "");
  const matches = cleaned.match(/-?\d+(?:\.\d+)?/g);
  if (!matches || matches.length === 0) return null;
  let maxVal = null;
  for (const token of matches) {
    const num = Number(token);
    if (Number.isFinite(num) && (maxVal === null || num > maxVal)) {
      maxVal = num;
    }
  }
  return maxVal;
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

function parseOptionalNonNeg(value) {
  if (value === undefined || value === null || value === "") return null;
  const num = Number(value);
  return Number.isFinite(num) && num >= 0 ? num : null;
}

function parseCapMap(rawMap) {
  if (!rawMap || typeof rawMap !== "object" || Array.isArray(rawMap)) return {};
  const out = {};
  for (const [k, v] of Object.entries(rawMap)) {
    const key = String(k || "").trim().toLowerCase();
    const num = parseOptionalNonNeg(v);
    if (key && num !== null) out[key] = num;
  }
  return out;
}

function parseStringMap(rawMap) {
  if (!rawMap || typeof rawMap !== "object" || Array.isArray(rawMap)) return {};
  const out = {};
  for (const [k, v] of Object.entries(rawMap)) {
    const key = String(k || "").trim().toLowerCase();
    const val = String(v || "").trim().toLowerCase();
    if (key && val) out[key] = val;
  }
  return out;
}

function lookupOriginMap(map, origin, host, fallbackKey = "") {
  if (!map || typeof map !== "object") return null;
  if (origin && Object.hasOwn(map, origin)) return map[origin];
  if (host && Object.hasOwn(map, host)) return map[host];
  if (fallbackKey && Object.hasOwn(map, fallbackKey)) return map[fallbackKey];
  for (const [rule, mapped] of Object.entries(map)) {
    if (originMatchesRule(origin || host, rule)) return mapped;
  }
  return null;
}

function extractMerchantAndRiskMeta(boundParams, origin, spendingCaps = null) {
  const parsedOrigin = parseOriginLike(origin);
  const host = parsedOrigin.host || "";
  const bp = boundParams && typeof boundParams === "object" && !Array.isArray(boundParams)
    ? boundParams
    : {};

  // Authoritative merchantId: operator policy map > verified origin host > fallback boundParams (non-web only)
  const mappedMerchant = lookupOriginMap(
    spendingCaps?.origin_merchants,
    parsedOrigin.origin,
    host,
  );
  const merchantId = String(
    mappedMerchant || host || bp.merchant_id || bp.merchantId || bp.merchant || "unknown",
  )
    .trim()
    .toLowerCase();

  const merchantFingerprint = String(
    bp.merchant_fingerprint || bp.merchantFingerprint || bp.payee_account || bp.payeeAccount || bp.recipient || bp.iban || "",
  ).trim();

  // Authoritative riskGroup: operator policy map > explicit configured risk_group_caps key > "default"
  const mappedGroup = lookupOriginMap(
    spendingCaps?.origin_risk_groups,
    parsedOrigin.origin,
    host,
    merchantId,
  );
  let riskGroup = mappedGroup || "default";
  if (!mappedGroup) {
    const candidate = String(bp.risk_group || bp.riskGroup || bp.category || "")
      .trim()
      .toLowerCase();
    if (
      candidate &&
      spendingCaps?.risk_group_caps &&
      Object.hasOwn(spendingCaps.risk_group_caps, candidate)
    ) {
      riskGroup = candidate;
    }
  }
  return { merchantId, merchantFingerprint, riskGroup };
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

  const presetName = String(raw.preset || "").trim().toLowerCase();
  if (presetName && !Object.hasOwn(POLICY_PRESETS, presetName)) {
    throw new SecurityInvariantError(
      `Unknown policy preset "${presetName}". Valid presets: ${Object.keys(POLICY_PRESETS).join(", ")}.`,
      { code: "INVALID_POLICY", statusCode: 400 },
    );
  }
  const preset = presetName ? POLICY_PRESETS[presetName] : null;

  const thresholdsRaw = {
    ...(preset?.amount_thresholds || {}),
    ...(raw.amount_thresholds || raw.amountThresholds || {}),
  };
  const highNum = parseOptionalNonNeg(thresholdsRaw.high);
  const criticalNum = parseOptionalNonNeg(thresholdsRaw.critical);

  const rawCaps = raw.spending_caps || raw.spendingCaps || {};
  const baseCaps = preset?.spending_caps || {};
  const hasCaps = Boolean(preset?.spending_caps || raw.spending_caps || raw.spendingCaps);
  const spendingCaps = hasCaps
    ? {
        per_action_cap: parseOptionalNonNeg(
          rawCaps.per_action_cap ?? rawCaps.perActionCap ?? baseCaps.per_action_cap,
        ),
        daily_cap: parseOptionalNonNeg(
          rawCaps.daily_cap ?? rawCaps.dailyCap ?? baseCaps.daily_cap,
        ),
        probation_cap: parseOptionalNonNeg(
          rawCaps.probation_cap ?? rawCaps.probationCap ?? baseCaps.probation_cap,
        ),
        probation_min_commits: Math.max(
          1,
          Number(
            rawCaps.probation_min_commits ??
              rawCaps.probationMinCommits ??
              baseCaps.probation_min_commits ??
              3,
          ) || 3,
        ),
        window_hours: Math.max(
          1,
          Number(rawCaps.window_hours ?? rawCaps.windowHours ?? baseCaps.window_hours ?? 24) || 24,
        ),
        merchant_caps: {
          ...parseCapMap(baseCaps.merchant_caps),
          ...parseCapMap(rawCaps.merchant_caps ?? rawCaps.merchantCaps),
        },
        risk_group_caps: {
          ...parseCapMap(baseCaps.risk_group_caps),
          ...parseCapMap(rawCaps.risk_group_caps ?? rawCaps.riskGroupCaps),
        },
        origin_merchants: {
          ...parseStringMap(baseCaps.origin_merchants ?? baseCaps.merchant_aliases),
          ...parseStringMap(
            rawCaps.origin_merchants ??
              rawCaps.originMerchants ??
              rawCaps.merchant_aliases ??
              rawCaps.merchantAliases,
          ),
        },
        origin_risk_groups: {
          ...parseStringMap(baseCaps.origin_risk_groups ?? baseCaps.merchant_risk_groups),
          ...parseStringMap(
            rawCaps.origin_risk_groups ??
              rawCaps.originRiskGroups ??
              rawCaps.merchant_risk_groups ??
              rawCaps.merchantRiskGroups,
          ),
        },
      }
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

  const rawAnchor = raw.audit_anchoring || raw.auditAnchoring || null;
  const anchorModeRaw = String(rawAnchor?.mode || "off").trim().toLowerCase();
  const anchorMode = ["off", "per-approval", "periodic"].includes(anchorModeRaw)
    ? anchorModeRaw
    : "off";
  const anchorIntervalRaw = Number(rawAnchor?.interval_sec ?? rawAnchor?.intervalSec ?? 300);

  const rawFirewall = raw.firewall || null;
  const fwModeRaw = String(rawFirewall?.mode || "smart").trim().toLowerCase();
  const fwMode = ["smart", "strict", "audit"].includes(fwModeRaw) ? fwModeRaw : "smart";

  const rawQuorum = raw.quorum || null;
  const critQuorum = Math.max(1, Math.min(10, Math.floor(Number(rawQuorum?.critical_approvals ?? rawQuorum?.criticalApprovals ?? 1) || 1)));
  const highQuorum = Math.max(1, Math.min(10, Math.floor(Number(rawQuorum?.high_approvals ?? rawQuorum?.highApprovals ?? 1) || 1)));

  return {
    preset: presetName || null,
    blocked_origins: normalizeStringList(raw.blocked_origins || raw.blockedOrigins),
    critical_origins: normalizeStringList(raw.critical_origins || raw.criticalOrigins),
    hard_freeze_critical_origins:
      raw.hard_freeze_critical_origins !== undefined
        ? Boolean(raw.hard_freeze_critical_origins)
        : raw.hardFreezeCriticalOrigins !== undefined
        ? Boolean(raw.hardFreezeCriticalOrigins)
        : true,
    strict_vault_bindings: Boolean(
      raw.strict_vault_bindings ?? raw.strictVaultBindings ?? preset?.strict_vault_bindings ?? false,
    ),
    vault_bindings: vaultBindings,
    dom_total_selectors: normalizeStringList(raw.dom_total_selectors || raw.domTotalSelectors),
    amount_thresholds: {
      high: highNum,
      critical: criticalNum,
    },
    spending_caps: spendingCaps,
    escalation: {
      after_sec: Number.isFinite(afterSec) && afterSec > 0 ? afterSec : null,
      channels: normalizeStringList(escRaw.channels),
    },
    audit_anchoring: {
      mode: anchorMode,
      interval_sec: Number.isFinite(anchorIntervalRaw) && anchorIntervalRaw >= 10 ? anchorIntervalRaw : 300,
      file_path: rawAnchor?.file_path || rawAnchor?.filePath || null,
      webhook_url: rawAnchor?.webhook_url || rawAnchor?.webhookUrl || null,
    },
    quorum: {
      critical_approvals: critQuorum,
      high_approvals: highQuorum,
    },
    firewall: {
      enabled: rawFirewall?.enabled !== undefined ? Boolean(rawFirewall.enabled) : true,
      mode: fwMode,
      allowlist_paths: normalizeStringList(
        rawFirewall?.allowlist_paths || rawFirewall?.allowlistPaths,
      ),
      allowlist_domains: normalizeStringList(
        rawFirewall?.allowlist_domains || rawFirewall?.allowlistDomains,
      ),
      allowlist_tools: normalizeStringList(
        rawFirewall?.allowlist_tools || rawFirewall?.allowlistTools,
      ),
      notify_desktop:
        rawFirewall?.notify_desktop !== undefined
          ? Boolean(rawFirewall.notify_desktop)
          : rawFirewall?.notifyDesktop !== undefined
          ? Boolean(rawFirewall.notifyDesktop)
          : true,
      notify_phone:
        rawFirewall?.notify_phone !== undefined
          ? Boolean(rawFirewall.notify_phone)
          : rawFirewall?.notifyPhone !== undefined
          ? Boolean(rawFirewall.notifyPhone)
          : true,
      privacy_receipt:
        rawFirewall?.privacy_receipt !== undefined
          ? Boolean(rawFirewall.privacy_receipt)
          : rawFirewall?.privacyReceipt !== undefined
          ? Boolean(rawFirewall.privacyReceipt)
          : true,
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
 * Enforces `policy.blocked_origins` across all Blind Auth & HITL flows (`OT-SEC-2026-017`).
 * Throws SecurityInvariantError (`403 POLICY_DENIED`) if the target origin matches a blocked rule.
 */
export function assertOriginNotBlocked(policy, origin, actionLabel = "Request") {
  if (!policy || !origin) return;
  const normalized = parsePolicyObject(policy);
  for (const blockedRule of normalized.blocked_origins) {
    if (originMatchesRule(origin, blockedRule)) {
      throw new SecurityInvariantError(
        `${actionLabel} for origin "${origin}" denied by policy rule "${blockedRule}".`,
        {
          code: "POLICY_DENIED",
          statusCode: 403,
        },
      );
    }
  }
}

const PRIVATE_WEBMAIL_HOST_RE =
  /(?:^|\.)(?:mail\.google\.com|outlook\.live\.com|outlook\.office(?:365)?\.com|mail\.yahoo\.com|mail\.proton\.me|mail\.naver\.com|mail\.daum\.net)$/i;

/**
 * Sanitizes browser CDP tab metadata before returning `tiara_status` to an untrusted LLM
 * so query/hash tokens, webmail inbox subjects, and personal email addresses never leak.
 */
export function sanitizeCdpTabForLlm(tab) {
  const rawUrl = String(tab?.url || "").trim();
  const rawTitle = String(tab?.title || "").trim();
  let safeUrl = "";
  let host = "";
  if (rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      host = (parsed.hostname || "").toLowerCase();
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        safeUrl = `${parsed.origin}${parsed.pathname || "/"}`;
      } else {
        safeUrl = `${parsed.protocol}//${host}`;
      }
    } catch {
      safeUrl = rawUrl.split(/[?#]/)[0].slice(0, 120);
    }
  }

  let safeTitle = rawTitle;
  if (host && PRIVATE_WEBMAIL_HOST_RE.test(host)) {
    safeTitle = `${host} (mail tab redacted)`;
  } else if (safeTitle) {
    safeTitle = safeTitle
      .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[email-redacted]")
      .replace(/\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16})\b/g, "[token-redacted]")
      .slice(0, 96);
  }

  return {
    title: safeTitle,
    url: safeUrl,
  };
}

/**
 * Returns true if the given origin/URL matches any rule in policy.critical_origins.
 */
export function isOriginCritical(policy, origin) {
  if (!policy || !origin) return false;
  const list = Array.isArray(policy.critical_origins)
    ? policy.critical_origins
    : Array.isArray(policy.criticalOrigins)
    ? policy.criticalOrigins
    : [];
  if (list.length === 0) return false;
  return list.some((rule) => originMatchesRule(origin, rule));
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

  if (CAP_INCREASE_ACTION_RE.test(String(action || ""))) {
    effectiveRiskLevel = elevateRisk(effectiveRiskLevel, "critical");
    matchedRules.push("cap_increase:elevated_approval_required");
  }

  if (!policy) {
    const meta = extractMerchantAndRiskMeta(boundParams, origin, null);
    return {
      allowed: true,
      action: String(action || ""),
      origin: String(origin || ""),
      effectiveRiskLevel,
      matchedRules,
      extractedAmount: extractNumericAmount(boundParams),
      merchantId: meta.merchantId,
      merchantFingerprint: meta.merchantFingerprint,
      riskGroup: meta.riskGroup,
      spendingCaps: null,
      escalateAfterSec: null,
      escalationChannels: [],
    };
  }

  const normalized = parsePolicyObject(policy);
  const meta = extractMerchantAndRiskMeta(boundParams, origin, normalized.spending_caps);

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
  if (
    normalized.spending_caps &&
    FINANCIAL_ACTION_RE.test(String(action || "")) &&
    (extractedAmount === null || extractedAmount <= 0)
  ) {
    throw new SecurityInvariantError(
      `Financial action "${action}" requires a positive bound numeric amount when spending_caps is enabled.`,
      {
        code: "MISSING_BOUND_AMOUNT",
        statusCode: 400,
      },
    );
  }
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
    merchantId: meta.merchantId,
    merchantFingerprint: meta.merchantFingerprint,
    riskGroup: meta.riskGroup,
    spendingCaps: normalized.spending_caps,
    escalateAfterSec,
    escalationChannels,
  };
}

function serializeYamlValue(val, indent = 0) {
  const pad = "  ".repeat(indent);
  if (val === null || val === undefined) return "null";
  if (typeof val === "boolean" || typeof val === "number") return String(val);
  if (typeof val === "string") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    if (val.length === 0) return "[]";
    return `\n${val.map((item) => `${pad}  - ${serializeYamlValue(item, indent + 2)}`).join("\n")}`;
  }
  if (typeof val === "object") {
    const entries = Object.entries(val).filter(([, v]) => v !== undefined && v !== null);
    if (entries.length === 0) return "{}";
    return `\n${entries
      .map(([k, v]) => {
        const rendered = serializeYamlValue(v, indent + 1);
        return rendered.startsWith("\n") ? `${pad}  ${k}:${rendered}` : `${pad}  ${k}: ${rendered}`;
      })
      .join("\n")}`;
  }
  return JSON.stringify(String(val));
}

/**
 * Serializes a normalized OpenTiara policy object cleanly into zero-dependency YAML.
 */
export function serializePolicyYaml(policyObj) {
  const norm = parsePolicyObject(policyObj || {});
  const out = {};
  if (norm.preset) out.preset = norm.preset;
  if (norm.blocked_origins.length > 0) out.blocked_origins = norm.blocked_origins;
  if (norm.critical_origins.length > 0) out.critical_origins = norm.critical_origins;
  if (norm.hard_freeze_critical_origins === false) out.hard_freeze_critical_origins = false;
  if (norm.strict_vault_bindings) out.strict_vault_bindings = true;
  if (norm.vault_bindings.length > 0) {
    out.vault_bindings = {};
    for (const entry of norm.vault_bindings) {
      out.vault_bindings[entry.vault_ref] = entry.origins;
    }
  }
  if (norm.dom_total_selectors.length > 0) out.dom_total_selectors = norm.dom_total_selectors;
  if (norm.amount_thresholds.high !== null || norm.amount_thresholds.critical !== null) {
    out.amount_thresholds = {};
    if (norm.amount_thresholds.high !== null) out.amount_thresholds.high = norm.amount_thresholds.high;
    if (norm.amount_thresholds.critical !== null) {
      out.amount_thresholds.critical = norm.amount_thresholds.critical;
    }
  }
  if (norm.spending_caps) {
    out.spending_caps = norm.spending_caps;
  }
  if (norm.escalation.after_sec && norm.escalation.channels.length > 0) {
    out.escalation = norm.escalation;
  }
  if (norm.audit_anchoring && norm.audit_anchoring.mode !== "off") {
    out.audit_anchoring = norm.audit_anchoring;
  }
  if (norm.quorum && (norm.quorum.critical_approvals > 1 || norm.quorum.high_approvals > 1)) {
    out.quorum = norm.quorum;
  }
  out.firewall = norm.firewall;

  const lines = [];
  for (const [key, val] of Object.entries(out)) {
    const rendered = serializeYamlValue(val, 0);
    if (rendered.startsWith("\n")) {
      lines.push(`${key}:${rendered}`);
    } else {
      lines.push(`${key}: ${rendered}`);
    }
  }
  return `${lines.join("\n")}\n`;
}

/**
 * Updates `firewall` settings (mode & allowlists) in `policy.yaml` (or JSON policy file)
 * while preserving all unrelated policy blocks, creating a `0600` `.bak` backup.
 */
export function updatePolicyFirewall({
  filePath = DEFAULT_POLICY_PATH,
  enabled = null,
  mode = null,
  addPath = null,
  addDomain = null,
  addTool = null,
  removePath = null,
  removeDomain = null,
  removeTool = null,
  bypassOrgLock = false,
} = {}) {
  const existed = Boolean(filePath && fs.existsSync(filePath));
  if (existed && !bypassOrgLock) {
    const lock = isOrgPolicyLocked(filePath);
    if (lock.locked) {
      throw new SecurityInvariantError(
        `Policy file is locked by org signature (${lock.orgId || "org"}). Update policy.yaml through your signed org release pipeline.`,
        { code: "ORG_POLICY_LOCKED", statusCode: 403 },
      );
    }
  }
  if (addTool && isCoreBuiltinTool(addTool)) {
    throw new SecurityInvariantError(
      `Core built-in tool "${String(addTool).trim()}" cannot be added to firewall.allowlist_tools because doing so disables secret, exfiltration, poisoning, and destructive-CLI inspection for every call. Allowlist a specific path, domain, or individual MCP tool instead.`,
      { code: "CORE_TOOL_NOT_ALLOWLISTABLE", statusCode: 400, details: { tool: String(addTool).trim() } },
    );
  }

  let isJson = false;
  let existingRaw = "";
  let basePolicy = parsePolicyObject({});

  if (existed) {
    existingRaw = fs.readFileSync(filePath, "utf8").trim();
    isJson = existingRaw.startsWith("{");
    basePolicy = parsePolicyFile(filePath) || parsePolicyObject({});
  }

  const fw = { ...basePolicy.firewall };
  if (typeof enabled === "boolean") {
    fw.enabled = enabled;
  }
  if (mode !== null && mode !== undefined) {
    const cleanMode = String(mode).trim().toLowerCase();
    if (!["smart", "strict", "audit"].includes(cleanMode)) {
      throw new SecurityInvariantError(
        `Invalid firewall mode "${mode}". Valid modes: smart, strict, audit.`,
        { code: "INVALID_FIREWALL_MODE", statusCode: 400 },
      );
    }
    fw.mode = cleanMode;
  }

  const addUnique = (arr, item) => {
    const val = String(item || "").trim();
    if (!val) return arr;
    return arr.includes(val) ? arr : [...arr, val];
  };
  const removeItem = (arr, item) => {
    const val = String(item || "").trim();
    return arr.filter((x) => x !== val);
  };

  if (addPath) fw.allowlist_paths = addUnique(fw.allowlist_paths, addPath);
  if (addDomain) fw.allowlist_domains = addUnique(fw.allowlist_domains, addDomain);
  if (addTool) fw.allowlist_tools = addUnique(fw.allowlist_tools, addTool);
  if (removePath) fw.allowlist_paths = removeItem(fw.allowlist_paths, removePath);
  if (removeDomain) fw.allowlist_domains = removeItem(fw.allowlist_domains, removeDomain);
  if (removeTool) fw.allowlist_tools = removeItem(fw.allowlist_tools, removeTool);

  const updated = parsePolicyObject({ ...basePolicy, firewall: fw });

  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  let backupPath = null;
  if (existed) {
    backupPath = `${filePath}.bak`;
    fs.copyFileSync(filePath, backupPath);
    try {
      fs.chmodSync(backupPath, 0o600);
    } catch {
      // ignore chmod on Windows
    }
  }

  const content = isJson
    ? `${JSON.stringify(updated, null, 2)}\n`
    : serializePolicyYaml(updated);
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // ignore chmod on Windows
  }

  return {
    filePath,
    format: isJson ? "json" : "yaml",
    backupPath,
    firewall: updated.firewall,
  };
}
