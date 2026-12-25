/**
 * Phase 1 Privacy Receipt — PII detection rules, validators, masking and scanning.
 *
 * All patterns are compiled through `assertLinearSafeRegex` (zero ReDoS). Raw matched
 * values never leave this module: findings only carry a masked preview, length and a
 * truncated SHA-256 hash.
 */

import crypto from "node:crypto";
import { assertLinearSafeRegex } from "../../guard/index.mjs";

const MAX_SCAN_CHARS = 256 * 1024;
const MAX_FINDINGS_PER_RULE = 200;

// ---------------------------------------------------------------------------
// PII detection rules (all compiled through assertLinearSafeRegex -> zero ReDoS)
// ---------------------------------------------------------------------------

const NON_PERSONAL_EMAIL_LOCALS = new Set([
  "git",
  "noreply",
  "no-reply",
  "donotreply",
  "do-not-reply",
  "notifications",
  "mailer-daemon",
  "postmaster",
]);
const NON_PERSONAL_EMAIL_DOMAINS = new Set([
  "example.com",
  "example.org",
  "example.net",
  "example.edu",
  "localhost",
  "users.noreply.github.com",
]);
const FILE_EXTENSION_TLDS = new Set([
  "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "avif",
  "json", "jsonl", "js", "mjs", "cjs", "ts", "tsx", "jsx", "md", "mdx",
  "html", "htm", "css", "scss", "xml", "yml", "yaml", "toml", "txt", "log",
  "pdf", "zip", "gz", "tar", "woff", "woff2", "ttf", "otf", "eot", "map",
]);

function luhnValid(digits) {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (n < 0 || n > 9) return false;
    if (double) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    double = !double;
  }
  return sum % 10 === 0;
}

function allSameDigit(digits) {
  return /^(\d)\1+$/.test(digits);
}

function isSequentialDigits(digits) {
  if (digits.length < 4) return false;
  const up = "012345678901234567890123456789";
  const down = "987654321098765432109876543210";
  return up.includes(digits) || down.includes(digits);
}

function validateEmail(value) {
  const [local, domain] = String(value).toLowerCase().split("@");
  if (!local || !domain) return false;
  if (NON_PERSONAL_EMAIL_LOCALS.has(local)) return false;
  if (NON_PERSONAL_EMAIL_DOMAINS.has(domain)) return false;
  const labels = domain.split(".");
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || tld.length > 24) return false;
  if (FILE_EXTENSION_TLDS.has(tld)) return false;
  if (domain.endsWith(".example")) return false;
  return true;
}

function validatePhone(value) {
  const raw = String(value).trim();
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 9 || digits.length > 15) return false;
  if (allSameDigit(digits) || /(\d)\1{5,}/.test(digits)) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(raw)) return false; // IPv4
  if (/^\d{1,4}(?:\.\d{1,4}){2}$/.test(raw)) return false; // dotted numeric tuple / version
  // Dot-only US phone numbers must be exactly NNN.NNN.NNNN (rejects version tuples like 2024.1234.5678).
  if (/^\d+\.\d+\.\d+$/.test(raw) && !/^\d{3}\.\d{3}\.\d{4}$/.test(raw)) return false;
  return true;
}

function validateSsn(value) {
  const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(String(value));
  if (!m) return false;
  const area = Number(m[1]);
  const group = Number(m[2]);
  const serial = Number(m[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0) return false;
  if (serial === 0) return false;
  return true;
}

function validateKrRrn(value) {
  const m = /^(\d{2})(\d{2})(\d{2})-([1-8])(\d{6})$/.exec(String(value));
  if (!m) return false;
  const yy = Number(m[1]);
  const mm = Number(m[2]);
  const dd = Number(m[3]);
  const genderDigit = Number(m[4]);
  if (mm < 1 || mm > 12 || dd < 1 || dd > 31) return false;
  const year = genderDigit <= 2 || genderDigit >= 5 ? 1900 + yy : 2000 + yy;
  const d = new Date(Date.UTC(year, mm - 1, dd));
  return d.getUTCFullYear() === year && d.getUTCMonth() === mm - 1 && d.getUTCDate() === dd;
}

function validateCard(value) {
  const raw = String(value).trim();
  const digits = raw.replace(/[ -]/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  if (!/^[2-6]/.test(digits)) return false;
  if (allSameDigit(digits) || isSequentialDigits(digits)) return false;
  return luhnValid(digits);
}

function validateUsAddress(value) {
  const m = /^(\d{1,5})\s/.exec(String(value));
  if (m && Number(m[1]) === 0) return false;
  return true;
}

function acceptValue() {
  return true;
}

const RAW_PII_RULES = [
  {
    id: "PII-001",
    type: "EMAIL",
    severity: "medium",
    description: "Email address",
    pattern: "(?i)(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}\\.[A-Za-z0-9-]{2,24}(?:\\.[A-Za-z0-9-]{2,24})?\\b",
    validate: validateEmail,
  },
  {
    id: "PII-002",
    type: "PHONE",
    severity: "medium",
    description: "Phone number (international, US, or Korean format)",
    pattern:
      "(?<![A-Za-z0-9])(?:[+][0-9]{1,3}[ .-]?)?(?:\\([0-9]{2,4}\\)[ .-]?|[0-9]{2,4}[ .-])[0-9]{3,4}[ .-][0-9]{4}(?![A-Za-z0-9])",
    validate: validatePhone,
  },
  {
    id: "PII-003",
    type: "SSN",
    severity: "high",
    description: "US Social Security number",
    pattern: "(?<![0-9A-Za-z-])\\d{3}-\\d{2}-\\d{4}(?![0-9A-Za-z-])",
    validate: validateSsn,
  },
  {
    id: "PII-004",
    type: "KR_RRN",
    severity: "high",
    description: "Korean resident registration number (주민등록번호)",
    pattern: "(?<![0-9A-Za-z-])\\d{6}-[1-8]\\d{6}(?![0-9A-Za-z-])",
    validate: validateKrRrn,
  },
  {
    id: "PII-005",
    type: "CARD",
    severity: "high",
    description: "Payment card number (Luhn-validated)",
    pattern: "(?<![0-9])(?:\\d[ -]?){12,18}\\d(?![0-9])",
    validate: validateCard,
  },
  {
    id: "PII-006",
    type: "ADDRESS",
    severity: "low",
    description: "Street address (US or Korean road address)",
    pattern:
      "(?<![A-Za-z0-9])\\d{1,5}[ \\t]+[A-Z][A-Za-z]+(?:[ \\t]+[A-Z][A-Za-z]+)?(?:[ \\t]+[A-Z][A-Za-z]+)?(?:[ \\t]+[A-Z][A-Za-z]+)?[ \\t]+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace|Ter)\\b\\.?|(?:[가-힣]{2,8}(?:특별시|광역시|도)[ \\t]*)?[가-힣]{2,8}(?:구|군|시)[ \\t]*[가-힣]{2,10}(?:로|길)[ \\t]?\\d{1,4}(?:-\\d{1,4})?",
    validate: validateUsAddress,
  },
  {
    id: "PII-007",
    type: "DOB",
    severity: "medium",
    description: "Labeled date of birth",
    pattern:
      "(?i)(?:date of birth|birth[ \\t]?date|birthday|dob|생년월일)[ \\t]*[:=#]?[ \\t]*\\d{2,4}[-/.]\\d{1,2}[-/.]\\d{1,2}",
    validate: acceptValue,
  },
  {
    id: "PII-008",
    type: "PASSPORT",
    severity: "high",
    description: "Labeled passport number",
    pattern:
      "(?i)(?:passport(?:[ \\t]+(?:no|number|num|#))?|여권[ \\t]?번호)[ \\t]*[:#]?[ \\t]*[A-Z0-9]{6,9}\\b",
    validate: acceptValue,
  },
];

function compilePrivacyRuleSet(rawRules) {
  return Object.freeze(
    rawRules.map((rule) => {
      const compiled = assertLinearSafeRegex(rule.pattern);
      const flags = compiled.flags.includes("g") ? compiled.flags : `${compiled.flags}g`;
      return Object.freeze({
        id: rule.id,
        type: rule.type,
        category: "pii",
        severity: rule.severity || "medium",
        description: rule.description,
        pattern: rule.pattern,
        validate: rule.validate,
        regex: new RegExp(compiled.source, flags),
      });
    }),
  );
}

export const PII_RULES = compilePrivacyRuleSet(RAW_PII_RULES);

export const PII_TYPE_LABELS = Object.freeze({
  EMAIL: "email address",
  PHONE: "phone number",
  SSN: "US SSN",
  KR_RRN: "Korean resident ID",
  CARD: "payment card number",
  ADDRESS: "street address",
  DOB: "date of birth",
  PASSPORT: "passport number",
});

export function piiTypeLabel(type, count = 1) {
  const base = PII_TYPE_LABELS[type] || String(type || "personal data").toLowerCase();
  if (count === 1) return base;
  if (base.endsWith("address")) return base.replace(/address$/, "addresses");
  if (base.endsWith("ss")) return `${base}es`;
  return `${base}s`;
}

// ---------------------------------------------------------------------------
// Masking — raw values never leave this module
// ---------------------------------------------------------------------------

function hashValue(value) {
  return crypto.createHash("sha256").update(String(value), "utf8").digest("hex").slice(0, 16);
}

export function maskPreview(type, rawValue) {
  const value = String(rawValue || "");
  const digits = value.replace(/\D/g, "");
  switch (type) {
    case "EMAIL": {
      const [local = "", domain = ""] = value.split("@");
      const domainParts = domain.split(".");
      const tld = domainParts.length > 1 ? domainParts[domainParts.length - 1] : "";
      return `${local.slice(0, 1)}***@${domain.slice(0, 1)}***${tld ? `.${tld}` : ""}`;
    }
    case "PHONE":
      return `••••${digits.slice(-4)}`;
    case "SSN":
      return `•••-••-${digits.slice(-4)}`;
    case "KR_RRN":
      return "••••••-•••••••";
    case "CARD":
      return `••••${digits.slice(-4)}`;
    case "ADDRESS":
      return `[address · ${value.length} chars]`;
    case "DOB":
      return "••••-••-••";
    case "PASSPORT":
      return `••••${value.slice(-2)}`;
    default:
      return "••••••";
  }
}

/**
 * Scans free text for personal data and returns aggregated, masked findings.
 * Never returns or stores the raw matched value.
 */
export function scanPersonalData(text, { maxChars = MAX_SCAN_CHARS } = {}) {
  const source = typeof text === "string" ? text : text == null ? "" : String(text);
  if (!source.trim()) return { findings: [], total: 0, types: [] };

  const slice = source.length > maxChars ? source.slice(0, maxChars) : source;
  const findings = [];
  let total = 0;

  for (const rule of PII_RULES) {
    rule.regex.lastIndex = 0;
    let count = 0;
    let match;
    let first = null;
    const samples = [];
    const seenPreviews = new Set();

    while ((match = rule.regex.exec(slice)) !== null) {
      const value = match[0];
      if (!value) {
        rule.regex.lastIndex += 1;
        continue;
      }
      let accepted = false;
      try {
        accepted = rule.validate ? rule.validate(value) : true;
      } catch {
        accepted = false;
      }
      if (!accepted) continue;
      count += 1;
      if (!first) {
        first = { preview: maskPreview(rule.type, value), length: value.length, hash: hashValue(value) };
      }
      if (samples.length < 3) {
        const preview = maskPreview(rule.type, value);
        if (!seenPreviews.has(preview)) {
          seenPreviews.add(preview);
          samples.push({ preview, length: value.length, hash: hashValue(value) });
        }
      }
      if (count >= MAX_FINDINGS_PER_RULE) break;
    }

    if (count > 0) {
      findings.push({
        ruleId: rule.id,
        type: rule.type,
        category: "pii",
        severity: rule.severity,
        count,
        preview: first.preview,
        length: first.length,
        hash: first.hash,
        samples,
      });
      total += count;
    }
  }

  return { findings, total, types: findings.map((f) => f.type) };
}

export { MAX_SCAN_CHARS };
