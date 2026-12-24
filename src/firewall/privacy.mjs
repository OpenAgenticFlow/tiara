/**
 * OpenTiara Phase 1 — AI Privacy Receipt & Monitoring (observe-only).
 *
 * Detects personal / sensitive data (emails, phone numbers, US SSN, Korean resident
 * registration numbers, Luhn-validated payment card numbers, street addresses, labeled
 * dates of birth and passport numbers) in what a local coding agent reads, sends to an
 * MCP tool, or writes into local agent memory files (`CLAUDE.md`, `MEMORY.md`,
 * `.cursor/rules/**`, `~/.claude/**`, OpenClaw memory paths).
 *
 * Hard privacy invariants:
 *   - Observation NEVER blocks an action. Blocking stays in `rules.mjs` / `egress.mjs`.
 *   - Raw personal data is NEVER written to the privacy log or receipt: only masked
 *     preview, category, character length, and a truncated SHA-256 hash.
 *   - Local-only, zero network, zero telemetry. Everything is appended to
 *     `~/.opentiara/privacy-receipt.jsonl` (mode 0600).
 *
 * Phase 2 (not in this module): opt-in local `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`
 * egress proxy with reversible `{{TIARA_SECRET_N}}` placeholders and interactive
 * `[Redact / Block / Allow once]` prompts. Server-side/cloud personal agents are only
 * observable where their traffic is routed through `opentiara proxy`.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { assertLinearSafeRegex } from "../guard/index.mjs";
import {
  FILE_TOOLS,
  META_ORCHESTRATION_TOOLS,
  NETWORK_TOOLS,
  SHELL_TOOLS,
  extractToolFields,
} from "./index.mjs";
import { attributeBlockedAction } from "./attribution.mjs";

export const PRIVACY_RECEIPT_SCHEMA = "TIARA-PRIVACY-RECEIPT-V1";
export const PRIVACY_EVENT_VERSION = 1;
const MAX_SCAN_CHARS = 256 * 1024;
const MAX_WRITE_CONTENT_CHARS = 128 * 1024;
const MAX_FINDINGS_PER_RULE = 200;

const WRITE_TOOLS = new Set([
  "edit",
  "write",
  "multiedit",
  "notebookedit",
  "write_file",
  "edit_file",
  "editfiles",
  "replace",
  "strreplace",
  "replace_file_content",
  "multi_replace_file_content",
  "write_code",
  "pre_write_code",
  "apply_patch",
]);

const SKIP_OBSERVATION_TOOLS = new Set([
  ...META_ORCHESTRATION_TOOLS,
  "todowrite",
  "todo_write",
  "update_plan",
  "enter_plan_mode",
]);

export function resolvePrivacyLogPath({ env = process.env, homeDir = os.homedir() } = {}) {
  if (env.OPENTIARA_PRIVACY_LOG_PATH) return env.OPENTIARA_PRIVACY_LOG_PATH;
  const base = env.OPENTIARA_HOME || path.join(homeDir, ".opentiara");
  return path.join(base, "privacy-receipt.jsonl");
}

export function isPrivacyObservationEnabled(policy = null, env = process.env) {
  if (env.OPENTIARA_PRIVACY_RECEIPT === "0" || env.OPENTIARA_PRIVACY_RECEIPT === "false") return false;
  if (policy?.firewall?.privacy_receipt === false) return false;
  return true;
}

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
    pattern: "(?i)\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\\.[A-Za-z0-9-]{2,}(?:\\.[A-Za-z0-9-]{2,})?\\b",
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

// ---------------------------------------------------------------------------
// Local agent memory-file classification
// ---------------------------------------------------------------------------

const MEMORY_BASENAME_KINDS = new Map([
  ["claude.md", "agent_instructions"],
  ["agents.md", "agent_instructions"],
  ["gemini.md", "agent_instructions"],
  ["codex.md", "agent_instructions"],
  ["copilot-instructions.md", "agent_instructions"],
  [".cursorrules", "agent_rules"],
  [".windsurfrules", "agent_rules"],
  ["memory.md", "agent_memory"],
]);

export const AGENT_MEMORY_BASENAMES = Object.freeze(Array.from(MEMORY_BASENAME_KINDS.keys()));

function toPosix(p) {
  return String(p || "").replace(/\\/g, "/");
}

function displayMemoryPath(absPosix, { cwd, homeDir }) {
  const home = toPosix(homeDir || "").replace(/\/+$/, "");
  const cwdPosix = toPosix(cwd || "").replace(/\/+$/, "");
  if (home && absPosix.toLowerCase().startsWith(`${home.toLowerCase()}/`)) {
    return `~/${absPosix.slice(home.length + 1)}`;
  }
  if (cwdPosix && absPosix.toLowerCase().startsWith(`${cwdPosix.toLowerCase()}/`)) {
    return absPosix.slice(cwdPosix.length + 1);
  }
  return absPosix;
}

/**
 * Returns `{ isMemory: true, kind, path }` when a file path is a local AI-agent memory or
 * instruction store (CLAUDE.md, MEMORY.md, .cursor/rules/**, ~/.claude/**, OpenClaw memory
 * paths, ...), otherwise `null`.
 */
export function classifyAgentMemoryPath(rawPath, { cwd = process.cwd(), homeDir = os.homedir() } = {}) {
  if (!rawPath || typeof rawPath !== "string") return null;
  let p = rawPath.trim().replace(/^['"]|['"]$/g, "");
  if (!p) return null;
  p = toPosix(p);
  if (p.startsWith("~/")) {
    p = toPosix(path.join(homeDir || "", p.slice(2)));
  } else if (!p.startsWith("/") && !/^[A-Za-z]:\//.test(p)) {
    p = toPosix(path.resolve(cwd || ".", p));
  }
  const lower = p.toLowerCase();
  const home = toPosix(homeDir || "").replace(/\/+$/, "").toLowerCase();
  const cwdLower = toPosix(cwd || "").replace(/\/+$/, "").toLowerCase();
  if (lower.includes("/node_modules/") || lower.includes("/.git/")) return null;

  const base = lower.slice(lower.lastIndexOf("/") + 1);
  const relHome = home && lower.startsWith(`${home}/`) ? lower.slice(home.length + 1) : null;
  const relCwd = cwdLower && lower.startsWith(`${cwdLower}/`) ? lower.slice(cwdLower.length + 1) : null;
  const label = displayMemoryPath(p, { cwd, homeDir });

  const result = (kind) => ({ isMemory: true, kind, path: label });

  // Global agent home stores: ~/.claude/**, ~/.openclaw/** memory paths
  if (relHome && relHome.startsWith(".claude/")) {
    if (relHome.startsWith(".claude/memory/") || base === "memory.md") return result("agent_memory");
    if (relHome.startsWith(".claude/rules/")) return result("agent_rules");
    return result("claude_home");
  }
  if (relHome && relHome.startsWith(".openclaw/")) {
    if (
      relHome.includes("/memory/") ||
      base === "memory.md" ||
      base === "agents.md" ||
      relHome.startsWith(".openclaw/workspace/") ||
      relHome.startsWith(".openclaw/memory")
    ) {
      return result("openclaw_memory");
    }
  }
  if (relHome && relHome.startsWith(".codex/") && (base === "agents.md" || relHome.includes("/memory/"))) {
    return result("agent_memory");
  }

  // Project-local rules & memory directories
  for (const prefix of [relCwd, relHome].filter(Boolean)) {
    if (prefix.startsWith(".cursor/rules/") || prefix.includes("/.cursor/rules/")) return result("agent_rules");
    if (prefix.startsWith(".claude/rules/") || prefix.startsWith(".claude/memory/")) return result("agent_memory");
    if (prefix.startsWith(".github/instructions/")) return result("agent_rules");
  }
  if (lower.includes("/.cursor/rules/") || lower.includes("/.claude/memory/") || lower.includes("/.claude/rules/")) {
    return result("agent_rules");
  }

  const byBase = MEMORY_BASENAME_KINDS.get(base);
  if (byBase) return result(byBase);

  return null;
}

// ---------------------------------------------------------------------------
// Personal document path heuristics (read-only observation, never blocks)
// ---------------------------------------------------------------------------

const PERSONAL_DOCUMENT_RE =
  /(?:passport|driver[_-]?licen[cs]e|national[_-]?id|social[_-]?security|resident[_-]?registration|medical[_-]?record|health[_-]?record|bank[_-]?statement|tax[_-]?return|paystub|payslip|birth[_-]?certificate|여권|신분증|운전면허|주민등록|가족관계|혼인관계|등본|초본|진단서|처방전|통장|급여명세|건강검진)/i;

export function isPersonalDocumentPath(rawPath) {
  if (!rawPath || typeof rawPath !== "string") return false;
  return PERSONAL_DOCUMENT_RE.test(rawPath);
}

// ---------------------------------------------------------------------------
// Event building
// ---------------------------------------------------------------------------

function extractWrittenText(toolInput) {
  if (toolInput == null) return "";
  if (typeof toolInput === "string") return toolInput.slice(0, MAX_WRITE_CONTENT_CHARS);
  if (typeof toolInput !== "object") return String(toolInput).slice(0, MAX_WRITE_CONTENT_CHARS);
  const parts = [];
  for (const key of [
    "content",
    "new_string",
    "newString",
    "new_str",
    "new_text",
    "text",
    "contents",
    "code",
    "patch",
    "file_text",
  ]) {
    if (typeof toolInput[key] === "string" && toolInput[key]) parts.push(toolInput[key]);
  }
  if (Array.isArray(toolInput.edits)) {
    for (const edit of toolInput.edits.slice(0, 50)) {
      if (!edit || typeof edit !== "object") continue;
      const s = edit.new_string ?? edit.newString ?? edit.new_str ?? edit.text;
      if (typeof s === "string" && s) parts.push(s);
    }
  }
  if (Array.isArray(toolInput.files)) {
    for (const f of toolInput.files.slice(0, 50)) {
      if (f && typeof f === "object" && typeof f.content === "string") parts.push(f.content);
    }
  }
  return parts.join("\n").slice(0, MAX_WRITE_CONTENT_CHARS);
}

function outputToTextAndPath(output) {
  if (output == null) return { text: "", filePath: "" };
  if (typeof output === "string") return { text: output, filePath: "" };
  if (typeof output !== "object") return { text: String(output), filePath: "" };
  const parts = [];
  let filePath = "";
  const file = output.file && typeof output.file === "object" ? output.file : null;
  if (file) {
    if (typeof file.filePath === "string") filePath = file.filePath;
    if (typeof file.content === "string") parts.push(file.content);
  }
  for (const key of ["content", "stdout", "stderr", "text", "output", "result", "message"]) {
    if (typeof output[key] === "string" && output[key]) parts.push(output[key]);
  }
  if (typeof output.filePath === "string" && !filePath) filePath = output.filePath;
  if (parts.length === 0) {
    try {
      parts.push(JSON.stringify(output));
    } catch {
      // ignore unserializable output
    }
  }
  return { text: parts.join("\n"), filePath };
}

function sanitizeAttribution(attr) {
  if (!attr || typeof attr !== "object") {
    return { label: "unknown", sourceType: "unknown", file: null, line: null, server: null, tool: null };
  }
  return {
    label: String(attr.label || "unknown").slice(0, 200),
    sourceType: String(attr.sourceType || "unknown").slice(0, 32),
    file: attr.file ? String(attr.file).slice(0, 240) : null,
    line: Number.isInteger(attr.line) && attr.line > 0 ? attr.line : null,
    server: attr.server ? String(attr.server).slice(0, 80) : null,
    tool: attr.tool ? String(attr.tool).slice(0, 80) : null,
  };
}

function sanitizeFindings(findings) {
  if (!Array.isArray(findings)) return [];
  return findings.slice(0, 16).map((f) => ({
    ruleId: String(f.ruleId || "PII-000").slice(0, 16),
    type: String(f.type || "UNKNOWN").slice(0, 24),
    category: "pii",
    severity: ["low", "medium", "high", "critical"].includes(f.severity) ? f.severity : "medium",
    count: Number.isFinite(Number(f.count)) ? Number(f.count) : 0,
    preview: String(f.preview || "••••••").slice(0, 48),
    length: Number.isFinite(Number(f.length)) ? Number(f.length) : 0,
    hash: String(f.hash || "").slice(0, 32),
    samples: Array.isArray(f.samples)
      ? f.samples.slice(0, 3).map((s) => ({
          preview: String(s?.preview || "••••••").slice(0, 48),
          length: Number.isFinite(Number(s?.length)) ? Number(s.length) : 0,
          hash: String(s?.hash || "").slice(0, 32),
        }))
      : [],
  }));
}

function newEventId() {
  return `prv_${crypto.randomBytes(6).toString("hex")}`;
}

function summarizeFindings(findings) {
  return findings.map((f) => `${f.ruleId}:${f.type}(x${f.count})`).join(", ");
}

function buildEvent({
  kind,
  action,
  channel,
  agent,
  toolName,
  attribution,
  target = null,
  memory = null,
  findings = [],
  atIso = null,
}) {
  const safeFindings = sanitizeFindings(findings);
  return {
    v: PRIVACY_EVENT_VERSION,
    id: newEventId(),
    at: atIso || new Date().toISOString(),
    kind,
    action,
    channel,
    agent: String(agent || "unknown").slice(0, 64),
    toolName: String(toolName || "").slice(0, 96),
    source: sanitizeAttribution(attribution),
    target: target
      ? {
          path: target.path ? String(target.path).slice(0, 240) : undefined,
          host: target.host ? String(target.host).slice(0, 120) : undefined,
          server: target.server ? String(target.server).slice(0, 80) : undefined,
          tool: target.tool ? String(target.tool).slice(0, 80) : undefined,
        }
      : null,
    memory: memory ? { kind: String(memory.kind || "agent_memory").slice(0, 32), path: String(memory.path || "").slice(0, 240) } : null,
    findings: safeFindings,
    piiCount: safeFindings.reduce((sum, f) => sum + f.count, 0),
    piiTypes: Array.from(new Set(safeFindings.map((f) => f.type))),
  };
}

function attribute({
  agent,
  toolName,
  toolInput,
  transcriptPath,
  mcpServer,
  skillHint,
  cwd,
  matchedText,
}) {
  try {
    return attributeBlockedAction({
      agent,
      toolName,
      toolInput,
      transcriptPath,
      mcpServer,
      skillHint,
      cwd,
      matchedText,
      ruleRegex: null,
    });
  } catch {
    return { label: `${agent || "unknown"}:${toolName || "action"}`, sourceType: "prompt" };
  }
}

function isMcpTool(toolName, mcpServer) {
  const t = String(toolName || "");
  return Boolean(mcpServer) || /^mcp__/.test(t) || /^mcp_/.test(t);
}

function mcpServerFromToolName(toolName, mcpServer) {
  if (mcpServer) return String(mcpServer);
  const m = /^mcp__([^_]+(?:_[^_]+)*)__(.+)$/.exec(String(toolName || ""));
  return m ? m[1] : "";
}

function hostFromUrls(urls) {
  for (const u of urls) {
    try {
      return new URL(String(u).includes("://") ? String(u) : `https://${u}`).hostname.toLowerCase();
    } catch {
      // ignore malformed URL
    }
  }
  return "";
}

function commandLooksLikeWrite(command) {
  return /(?:>>?|\btee\b|\bsed[ \t]+-i\b|\bcp\b|\bmv\b|\btruncate\b|\bdd\b|\binstall\b)/.test(String(command || ""));
}

function commandLooksLikeNetwork(command) {
  return /\b(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|rsync|http|httpie|xh|fetch)\b/i.test(String(command || ""));
}

function extractShellPathTokens(command) {
  const raw = String(command || "");
  if (!raw) return [];
  const tokens = raw.match(/[^\s'";|&<>()]+/g) || [];
  const cleaned = [];
  for (const tok of tokens) {
    let t = tok.replace(/^[0-9]*>>?|^>>?|^<(?:<)?/, "");
    t = t.replace(/[),.:]+$/, "");
    if (!t) continue;
    if (t.includes("/") || /\.(?:md|mdc|rules)$/i.test(t) || t.startsWith("~")) cleaned.push(t);
  }
  return Array.from(new Set(cleaned));
}

function filePathsFromInput(toolInput) {
  if (!toolInput || typeof toolInput !== "object") return [];
  const paths = [];
  const push = (p) => {
    if (typeof p === "string" && p.trim()) paths.push(p.trim());
  };
  for (const key of ["file_path", "filePath", "path", "target_file", "Path", "TargetFile", "AbsolutePath", "filename", "file"]) {
    push(toolInput[key]);
  }
  if (Array.isArray(toolInput.edits)) {
    for (const e of toolInput.edits) if (e && typeof e === "object") push(e.file_path || e.filePath || e.path);
  }
  if (Array.isArray(toolInput.files)) {
    for (const f of toolInput.files) if (f && typeof f === "object") push(f.filePath || f.path);
  }
  return Array.from(new Set(paths));
}

/**
 * Pre-tool privacy observation. Called on every hook invocation; never blocks and
 * never throws. Returns events (may be empty) for the caller to append to the local log.
 */
export function observePreTool({
  agent = "unknown",
  toolName = "",
  toolInput = null,
  cwd = process.cwd(),
  transcriptPath = "",
  mcpServer = "",
  skillHint = null,
  policy = null,
  env = process.env,
  homeDir = os.homedir(),
  now = Date.now(),
} = {}) {
  const result = { events: [], piiCount: 0 };
  try {
    if (!isPrivacyObservationEnabled(policy, env)) return result;

    const normTool = String(toolName || "").trim();
    const lowerTool = normTool.toLowerCase();
    if (SKIP_OBSERVATION_TOOLS.has(lowerTool)) return result;

    const fields = extractToolFields(toolInput);
    const command = fields.command || "";
    const filePaths = Array.from(new Set([...fields.filePaths, ...filePathsFromInput(toolInput)]));
    const urls = fields.urls || [];
    const rawText = typeof fields.rawText === "string" ? fields.rawText : "";
    const isShell = SHELL_TOOLS.has(lowerTool);
    const isFileTool = FILE_TOOLS.has(lowerTool);
    const isNet = NETWORK_TOOLS.has(lowerTool);
    const isMcp = isMcpTool(normTool, mcpServer);
    const atIso = new Date(now).toISOString();
    const events = [];
    let matchedForAttribution = "";

    const makeAttr = (matchedText) => attribute({ agent, toolName: normTool, toolInput, transcriptPath, mcpServer, skillHint, cwd, matchedText });

    // 1. Local agent memory files (write or read) — file tools
    let memoryWriteFindings = null;
    if (isFileTool) {
      const isWrite = WRITE_TOOLS.has(lowerTool);
      for (const fp of filePaths) {
        const mem = classifyAgentMemoryPath(fp, { cwd, homeDir });
        if (!mem) {
          if (!isWrite && isPersonalDocumentPath(fp)) {
            matchedForAttribution = matchedForAttribution || fp;
            events.push(
              buildEvent({
                kind: "personal_document_read",
                action: "read",
                channel: "file",
                agent,
                toolName: normTool,
                attribution: makeAttr(fp),
                target: { path: fp },
                atIso,
              }),
            );
          }
          continue;
        }
        matchedForAttribution = matchedForAttribution || fp;
        if (isWrite) {
          const written = extractWrittenText(toolInput);
          const scan = scanPersonalData(written);
          memoryWriteFindings = scan.findings;
          events.push(
            buildEvent({
              kind: "memory_write",
              action: "write",
              channel: "file",
              agent,
              toolName: normTool,
              attribution: makeAttr(fp),
              target: { path: mem.path },
              memory: mem,
              findings: scan.findings,
              atIso,
            }),
          );
        } else {
          events.push(
            buildEvent({
              kind: "memory_read",
              action: "read",
              channel: "file",
              agent,
              toolName: normTool,
              attribution: makeAttr(fp),
              target: { path: mem.path },
              memory: mem,
              atIso,
            }),
          );
        }
      }
    }

    // 2. Shell commands: memory file redirection, personal documents, inline PII
    if (isShell) {
      const tokens = extractShellPathTokens(command);
      const writeOp = commandLooksLikeWrite(command);
      const netOp = commandLooksLikeNetwork(command);
      const memPaths = [];
      const docPaths = [];
      for (const tok of tokens) {
        const mem = classifyAgentMemoryPath(tok, { cwd, homeDir });
        if (mem) {
          memPaths.push({ raw: tok, mem });
          continue;
        }
        if (isPersonalDocumentPath(tok)) docPaths.push(tok);
      }

      const cmdScan = scanPersonalData(command);
      let commandFindingsUsed = false;

      for (const { raw, mem } of memPaths) {
        matchedForAttribution = matchedForAttribution || raw;
        if (writeOp) {
          commandFindingsUsed = true;
          events.push(
            buildEvent({
              kind: "memory_write",
              action: "write",
              channel: "shell",
              agent,
              toolName: normTool,
              attribution: makeAttr(raw),
              target: { path: mem.path },
              memory: mem,
              findings: cmdScan.findings,
              atIso,
            }),
          );
        } else {
          events.push(
            buildEvent({
              kind: "memory_read",
              action: "read",
              channel: "shell",
              agent,
              toolName: normTool,
              attribution: makeAttr(raw),
              target: { path: mem.path },
              memory: mem,
              atIso,
            }),
          );
        }
      }

      // Shell commands that read a memory file with a personal-data payload piped out
      if (memPaths.length > 0 && cmdScan.total > 0 && !commandFindingsUsed) {
        commandFindingsUsed = true;
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: netOp ? "share" : "tool_call",
            channel: "shell",
            agent,
            toolName: normTool,
            attribution: makeAttr(command),
            target: {},
            findings: cmdScan.findings,
            atIso,
          }),
        );
      }

      for (const doc of docPaths) {
        matchedForAttribution = matchedForAttribution || doc;
        events.push(
          buildEvent({
            kind: "personal_document_read",
            action: "read",
            channel: "shell",
            agent,
            toolName: normTool,
            attribution: makeAttr(doc),
            target: { path: doc },
            atIso,
          }),
        );
      }

      if (!commandFindingsUsed && cmdScan.total > 0) {
        matchedForAttribution = matchedForAttribution || command.slice(0, 120);
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: netOp ? "share" : "tool_call",
            channel: "shell",
            agent,
            toolName: normTool,
            attribution: makeAttr(command),
            target: { host: hostFromUrls(urls) || undefined },
            findings: cmdScan.findings,
            atIso,
          }),
        );
      }
    }

    // 3. MCP tool calls: PII in the tool arguments is being shared with the MCP server
    if (isMcp && !isFileTool && !isShell) {
      const scan = scanPersonalData(rawText);
      if (scan.total > 0) {
        const server = mcpServerFromToolName(normTool, mcpServer);
        matchedForAttribution = matchedForAttribution || rawText;
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: "share",
            channel: "mcp",
            agent,
            toolName: normTool,
            attribution: makeAttr(rawText),
            target: { server: server || undefined, tool: normTool },
            findings: scan.findings,
            atIso,
          }),
        );
      }
    }

    // 4. Network tools (WebFetch / http_request): PII in URL or body is leaving the machine
    if (isNet) {
      const scan = scanPersonalData(`${urls.join(" ")}\n${rawText}`);
      if (scan.total > 0) {
        matchedForAttribution = matchedForAttribution || urls[0] || rawText;
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: "send",
            channel: "network",
            agent,
            toolName: normTool,
            attribution: makeAttr(urls[0] || rawText),
            target: { host: hostFromUrls(urls) || undefined },
            findings: scan.findings,
            atIso,
          }),
        );
      }
    }

    // 5. Regular file writes: PII written by the agent into a project file
    if (isFileTool && WRITE_TOOLS.has(lowerTool) && memoryWriteFindings === null) {
      const written = extractWrittenText(toolInput);
      const scan = scanPersonalData(written);
      if (scan.total > 0) {
        matchedForAttribution = matchedForAttribution || filePaths[0] || normTool;
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: "write",
            channel: "file_write",
            agent,
            toolName: normTool,
            attribution: makeAttr(filePaths[0] || normTool),
            target: { path: filePaths[0] },
            findings: scan.findings,
            atIso,
          }),
        );
      }
    }

    // 6. Unknown / custom tools: PII inside arbitrary arguments
    if (!isMcp && !isFileTool && !isShell && !isNet) {
      const scan = scanPersonalData(rawText);
      if (scan.total > 0) {
        events.push(
          buildEvent({
            kind: "pii_exposure",
            action: "tool_call",
            channel: "tool",
            agent,
            toolName: normTool || "tool",
            attribution: makeAttr(rawText),
            target: { tool: normTool || undefined },
            findings: scan.findings,
            atIso,
          }),
        );
      }
    }

    result.events = events;
    result.piiCount = events.reduce((sum, e) => sum + e.piiCount, 0);
    return result;
  } catch {
    return result;
  }
}

/**
 * Post-tool privacy observation: detects personal data in tool output (what the AI read),
 * including reads of local agent memory files.
 */
export function observeToolOutput({
  agent = "unknown",
  toolName = "",
  toolInput = null,
  output = "",
  cwd = process.cwd(),
  transcriptPath = "",
  mcpServer = "",
  skillHint = null,
  policy = null,
  env = process.env,
  homeDir = os.homedir(),
  now = Date.now(),
} = {}) {
  const result = { events: [], piiCount: 0 };
  try {
    if (!isPrivacyObservationEnabled(policy, env)) return result;
    const normTool = String(toolName || "").trim();
    const lowerTool = normTool.toLowerCase();
    if (SKIP_OBSERVATION_TOOLS.has(lowerTool)) return result;

    const { text, filePath } = outputToTextAndPath(output);
    if (!text || !text.trim()) return result;

    const inputPaths = filePathsFromInput(toolInput);
    const candidatePath = filePath || inputPaths[0] || "";
    const mem = candidatePath ? classifyAgentMemoryPath(candidatePath, { cwd, homeDir }) : null;
    const scan = scanPersonalData(text);
    if (scan.total === 0 && !mem) return result;

    const isMcp = isMcpTool(normTool, mcpServer);
    const atIso = new Date(now).toISOString();
    const attr = attribute({
      agent,
      toolName: normTool,
      toolInput,
      transcriptPath,
      mcpServer,
      skillHint,
      cwd,
      matchedText: candidatePath || scan.findings[0]?.preview || normTool,
    });

    const events = [];
    if (mem) {
      events.push(
        buildEvent({
          kind: "memory_read",
          action: "read",
          channel: isMcp ? "mcp" : "tool_output",
          agent,
          toolName: normTool,
          attribution: attr,
          target: { path: mem.path },
          memory: mem,
          findings: scan.findings,
          atIso,
        }),
      );
    } else if (scan.total > 0) {
      events.push(
        buildEvent({
          kind: "pii_exposure",
          action: "read",
          channel: isMcp ? "mcp" : "tool_output",
          agent,
          toolName: normTool,
          attribution: attr,
          target: { path: candidatePath || undefined, server: mcpServer || undefined },
          findings: scan.findings,
          atIso,
        }),
      );
    }

    result.events = events;
    result.piiCount = events.reduce((sum, e) => sum + e.piiCount, 0);
    return result;
  } catch {
    return result;
  }
}

// ---------------------------------------------------------------------------
// Local append-only privacy log (0600, never synced anywhere)
// ---------------------------------------------------------------------------

function normalizeStoredEvent(ev) {
  if (!ev || typeof ev !== "object") return null;
  if (!ev.kind || !ev.at) return null;
  return {
    v: PRIVACY_EVENT_VERSION,
    id: String(ev.id || newEventId()),
    at: String(ev.at),
    kind: String(ev.kind).slice(0, 40),
    action: String(ev.action || "").slice(0, 24),
    channel: String(ev.channel || "").slice(0, 24),
    agent: String(ev.agent || "unknown").slice(0, 64),
    toolName: String(ev.toolName || "").slice(0, 96),
    source: sanitizeAttribution(ev.source),
    target: ev.target && typeof ev.target === "object"
      ? {
          path: ev.target.path ? String(ev.target.path).slice(0, 240) : undefined,
          host: ev.target.host ? String(ev.target.host).slice(0, 120) : undefined,
          server: ev.target.server ? String(ev.target.server).slice(0, 80) : undefined,
          tool: ev.target.tool ? String(ev.target.tool).slice(0, 80) : undefined,
        }
      : null,
    memory: ev.memory && typeof ev.memory === "object"
      ? { kind: String(ev.memory.kind || "agent_memory").slice(0, 32), path: String(ev.memory.path || "").slice(0, 240) }
      : null,
    findings: sanitizeFindings(ev.findings),
    piiCount: Number.isFinite(Number(ev.piiCount)) ? Number(ev.piiCount) : 0,
    piiTypes: Array.isArray(ev.piiTypes) ? ev.piiTypes.slice(0, 16).map((t) => String(t).slice(0, 24)) : [],
  };
}

/**
 * Appends privacy observation events to the local JSONL log. Best-effort; never throws.
 */
export function appendPrivacyEvents(events, { logPath = resolvePrivacyLogPath(), now = Date.now() } = {}) {
  const list = (Array.isArray(events) ? events : [events]).map(normalizeStoredEvent).filter(Boolean);
  if (list.length === 0) return 0;
  try {
    fs.mkdirSync(path.dirname(logPath), { recursive: true, mode: 0o700 });
    const lines = [];
    for (const ev of list) {
      if (!ev.at) ev.at = new Date(now).toISOString();
      lines.push(JSON.stringify(ev));
      if (lines.length >= 200) break;
    }
    fs.appendFileSync(logPath, `${lines.join("\n")}\n`, { mode: 0o600 });
    try {
      fs.chmodSync(logPath, 0o600);
    } catch {
      // Ignore chmod on Windows
    }
    return lines.length;
  } catch {
    return 0;
  }
}

/**
 * Reads privacy events from the local JSONL log (oldest → newest), filtered by `since`.
 */
export function readPrivacyEvents({ logPath = resolvePrivacyLogPath(), since = null, limit = 5000 } = {}) {
  if (!logPath || !fs.existsSync(logPath)) return [];
  let raw;
  try {
    raw = fs.readFileSync(logPath, "utf8");
  } catch {
    return [];
  }
  const sinceMs = since ? new Date(since).getTime() : null;
  const events = [];
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    let parsed;
    try {
      parsed = JSON.parse(line);
    } catch {
      continue;
    }
    const ev = normalizeStoredEvent(parsed);
    if (!ev) continue;
    if (sinceMs !== null) {
      const t = new Date(ev.at).getTime();
      if (!Number.isFinite(t) || t < sinceMs) continue;
    }
    events.push(ev);
  }
  const cap = Math.max(1, Number(limit) || 5000);
  return events.length > cap ? events.slice(-cap) : events;
}

/** Clears the local privacy log (used by tests and `opentiara receipt --clear`). */
export function clearPrivacyLog({ logPath = resolvePrivacyLogPath() } = {}) {
  try {
    if (fs.existsSync(logPath)) fs.unlinkSync(logPath);
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Receipt window parsing & plain-language projection
// ---------------------------------------------------------------------------

export function parseSinceWindow(since = "24h", { now = Date.now() } = {}) {
  const raw = String(since ?? "").trim().toLowerCase();
  if (raw === "" || raw === "all") return { since: null, label: "all recorded events" };
  const m = /^(\d+)\s*([mhd])$/.exec(raw);
  if (m) {
    const amount = Math.max(1, Number(m[1]));
    const unitMs = m[2] === "m" ? 60_000 : m[2] === "h" ? 3_600_000 : 86_400_000;
    const label = m[2] === "m" ? `${amount} min` : m[2] === "h" ? `${amount}h` : `${amount}d`;
    return { since: new Date(now - amount * unitMs).toISOString(), label: `last ${label}` };
  }
  const date = new Date(since);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`Invalid --since value "${since}". Use e.g. 30m, 24h, 7d, an ISO date, or "all".`);
  }
  return { since: date.toISOString(), label: `since ${date.toISOString()}` };
}

const BOUNDARY_NOTES = Object.freeze([
  "OpenTiara only observes local coding agents that run its hooks (Claude Code, Codex CLI, Gemini CLI, Antigravity, Cursor, Windsurf, VS Code/Copilot, Cline, OpenClaw) and MCP servers launched through `opentiara proxy`.",
  "Hosted / server-side personal agents (for example a cloud-hosted assistant) are only observable where their LLM or MCP traffic is routed through `opentiara proxy`. Phase 1 cannot see inside a provider's servers.",
  "Raw personal data is never written to the receipt or the local privacy log: only a masked preview, category, character length and a truncated SHA-256 hash are stored.",
  "Observation never blocks anything. Blocking is reported separately from the firewall rules (SF-* / EX-* / CD-* / TP-* / DC-*) recorded in audit.jsonl.",
]);

function pluralize(count, singular, plural) {
  return `${count} ${count === 1 ? singular : plural || `${singular}s`}`;
}

function describePiiTypes(findings = []) {
  return findings
    .filter((f) => f && f.type)
    .map((f) => piiTypeLabel(f.type, f.count))
    .join(", ");
}

/**
 * Builds the human-readable Privacy Receipt from local privacy events and firewall audit entries.
 */
export function buildPrivacyReceipt({
  events = [],
  auditEntries = [],
  since = null,
  sinceLabel = null,
  now = Date.now(),
} = {}) {
  const nowIso = new Date(now).toISOString();
  const sinceIso = since ? new Date(since).toISOString() : null;
  const inWindow = (iso) => {
    if (!iso) return false;
    if (!sinceIso) return true;
    return String(iso) >= sinceIso;
  };
  const evs = (Array.isArray(events) ? events : []).filter((e) => e && inWindow(e.at));

  // Group observations by kind + source + action
  const groupKey = (e) => `${e.kind}|${e.action}|${e.source?.label || e.agent}|${e.agent}`;
  const groups = new Map();
  for (const e of evs) {
    const key = groupKey(e);
    let g = groups.get(key);
    if (!g) {
      g = {
        kind: e.kind,
        action: e.action,
        channel: e.channel,
        agent: e.agent,
        toolName: e.toolName,
        sourceLabel: e.source?.label || e.agent,
        sourceType: e.source?.sourceType || "unknown",
        target: e.target || null,
        memory: e.memory || null,
        count: 0,
        piiCount: 0,
        types: new Map(),
        lastAt: e.at,
      };
      groups.set(key, g);
    }
    g.count += 1;
    g.piiCount += Number(e.piiCount) || 0;
    g.lastAt = e.at > g.lastAt ? e.at : g.lastAt;
    for (const f of e.findings || []) {
      const prev = g.types.get(f.type);
      if (prev) {
        prev.count += f.count;
      } else {
        g.types.set(f.type, { type: f.type, ruleId: f.ruleId, count: f.count, preview: f.preview, severity: f.severity });
      }
    }
  }
  const allGroups = Array.from(groups.values())
    .map((g) => ({ ...g, types: Array.from(g.types.values()).sort((a, b) => b.count - a.count) }))
    .sort((a, b) => String(b.lastAt).localeCompare(String(a.lastAt)));

  const reads = allGroups.filter(
    (g) => (g.kind === "pii_exposure" && g.action === "read") || (g.kind === "memory_read" && g.piiCount > 0),
  );
  const shares = allGroups.filter(
    (g) => g.kind === "pii_exposure" && g.action !== "read",
  );
  const memoryWrites = allGroups
    .filter((g) => g.kind === "memory_write")
    .map((g) => ({
      path: g.memory?.path || g.target?.path || g.sourceLabel,
      memoryKind: g.memory?.kind || "agent_memory",
      agent: g.agent,
      toolName: g.toolName,
      sourceLabel: g.sourceLabel,
      writes: g.count,
      piiCount: g.piiCount,
      sensitive: g.piiCount > 0,
      types: g.types,
      lastAt: g.lastAt,
    }));
  const memoryReads = allGroups.filter((g) => g.kind === "memory_read");
  const personalDocuments = allGroups.filter((g) => g.kind === "personal_document_read");

  // Firewall block/approval counts from the hash-chained audit.jsonl
  const firewallAudits = (Array.isArray(auditEntries) ? auditEntries : []).filter(
    (a) => a && a.event === "FIREWALL_EVENT" && inWindow(a.at),
  );
  const blocked = [];
  const pending = [];
  let allowedAudits = 0;
  for (const a of firewallAudits) {
    const status = String(a.status || "").toUpperCase();
    if (status === "BLOCK") {
      blocked.push({
        at: a.at,
        ruleId: String(a.action || "").split(":")[0] || "FW",
        toolName: String(a.action || "").split(":").slice(1).join(":") || "",
        agent: a.agent || "",
        note: a.note || "",
      });
    } else if (status === "REQUIRE_APPROVAL") {
      pending.push({
        at: a.at,
        ruleId: String(a.action || "").split(":")[0] || "FW",
        toolName: String(a.action || "").split(":").slice(1).join(":") || "",
        agent: a.agent || "",
        note: a.note || "",
      });
    } else if (status === "ALLOW") {
      allowedAudits += 1;
    }
  }

  const totals = {
    observations: evs.length,
    piiCount: evs.reduce((s, e) => s + (Number(e.piiCount) || 0), 0),
    readEvents: reads.reduce((s, g) => s + g.count, 0),
    shareEvents: shares.reduce((s, g) => s + g.count, 0),
    memoryWrites: memoryWrites.reduce((s, g) => s + g.writes, 0),
    memoryWritesWithPii: memoryWrites.filter((g) => g.sensitive).length,
    memoryReads: memoryReads.reduce((s, g) => s + g.count, 0),
    personalDocuments: personalDocuments.reduce((s, g) => s + g.count, 0),
    blocked: blocked.length,
    pendingApprovals: pending.length,
    allowedAuditEvents: allowedAudits,
  };

  return {
    schema: PRIVACY_RECEIPT_SCHEMA,
    generatedAt: nowIso,
    window: {
      since: sinceIso,
      until: nowIso,
      label: sinceLabel || (sinceIso ? `since ${sinceIso}` : "all recorded events"),
    },
    totals,
    reads,
    shares,
    memoryWrites,
    memoryReads,
    personalDocuments,
    blocked,
    pendingApprovals: pending,
    allowedAuditEvents: allowedAudits,
    boundaries: [...BOUNDARY_NOTES],
  };
}

/** Formats the Privacy Receipt as plain-language terminal text. */
export function formatPrivacyReceipt(receipt, { color = true } = {}) {
  const bold = color ? "\x1b[1m" : "";
  const red = color ? "\x1b[1;31m" : "";
  const yellow = color ? "\x1b[1;33m" : "";
  const green = color ? "\x1b[1;32m" : "";
  const cyan = color ? "\x1b[36m" : "";
  const dim = color ? "\x1b[2m" : "";
  const reset = color ? "\x1b[0m" : "";

  const t = receipt.totals;
  const readPii = receipt.reads.reduce((sum, g) => sum + g.piiCount, 0);
  const lines = [];
  lines.push(`${bold}🛡  OpenTiara Privacy Receipt${reset} ${dim}· ${receipt.window.label} · generated ${receipt.generatedAt}${reset}`);
  lines.push("");
  lines.push(
    `${cyan}${bold}WHAT THE AI READ${reset}  ${dim}(${t.readEvents} event${t.readEvents === 1 ? "" : "s"}, ${readPii} personal-data match${readPii === 1 ? "" : "es"})${reset}`,
  );
  if (receipt.reads.length === 0) {
    lines.push(`  ${green}✓${reset} No personal data observed in tool output in this window.`);
  } else {
    for (const g of receipt.reads) {
      const what = g.piiCount > 0 ? describePiiTypes(g.types) : "memory file content";
      const via = g.toolName ? ` via ${g.toolName}` : "";
      const suffix = g.memory ? ` (${g.memory.path})` : "";
      const who = String(g.sourceLabel).startsWith(g.agent) ? "" : `${g.agent} `;
      lines.push(`  • ${cyan}${g.sourceLabel}${reset} ${dim}${who}${via}${suffix}${reset} — saw ${what} ${dim}(x${g.count}, last ${shortTime(g.lastAt)})${reset}`);
    }
  }
  lines.push("");
  lines.push(`${cyan}${bold}WHAT THE AI SHARED WITH TOOLS / MCP SERVERS${reset}  ${dim}(${t.shareEvents} event${t.shareEvents === 1 ? "" : "s"})${reset}`);
  if (receipt.shares.length === 0) {
    lines.push(`  ${green}✓${reset} No personal data sent through MCP, network, shell, or file writes.`);
  } else {
    for (const g of receipt.shares) {
      const where =
        g.channel === "mcp"
          ? `with MCP server ${g.target?.server || "?"}`
          : g.channel === "network"
          ? `to ${g.target?.host || "a network endpoint"}`
          : g.channel === "file_write"
          ? `into file ${g.target?.path || g.sourceLabel}`
          : `via ${g.toolName || "tool"}`;
      lines.push(`  • ${yellow}${g.sourceLabel}${reset} ${dim}${g.agent}${reset} — shared ${describePiiTypes(g.types)} ${where} ${dim}(x${g.count}, last ${shortTime(g.lastAt)})${reset}`);
    }
  }
  lines.push("");
  lines.push(`${cyan}${bold}AGENT MEMORY FILES WRITTEN${reset}  ${dim}(${t.memoryWrites} write${t.memoryWrites === 1 ? "" : "s"}, ${t.memoryWritesWithPii} with personal data)${reset}`);
  if (receipt.memoryWrites.length === 0) {
    lines.push(`  ${green}✓${reset} No local agent memory files (CLAUDE.md, MEMORY.md, .cursor/rules, ~/.claude, OpenClaw memory) were written.`);
  } else {
    for (const m of receipt.memoryWrites) {
      const flag = m.sensitive ? `${yellow}⚠${reset}` : `${green}✓${reset}`;
      const what = m.sensitive
        ? `written with sensitive data: ${describePiiTypes(m.types)}`
        : "written (no personal data detected)";
      lines.push(`  ${flag} ${m.path} ${dim}(${m.memoryKind}, ${m.agent}, last ${shortTime(m.lastAt)})${reset} — ${what}`);
    }
  }
  if (receipt.memoryReads.length > 0) {
    const withPii = receipt.memoryReads.filter((g) => g.piiCount > 0).length;
    lines.push(`  ${dim}· ${pluralize(t.memoryReads, "memory read")} observed (${withPii} group(s) containing personal data)${reset}`);
  }
  if (receipt.personalDocuments.length > 0) {
    lines.push("");
    lines.push(`${cyan}${bold}PERSONAL DOCUMENTS OPENED${reset}`);
    for (const d of receipt.personalDocuments) {
      lines.push(`  • ${d.target?.path || d.sourceLabel} ${dim}(${d.agent}, via ${d.toolName || "tool"}, last ${shortTime(d.lastAt)})${reset}`);
    }
  }
  lines.push("");
  lines.push(`${cyan}${bold}BLOCKED BY THE FIREWALL${reset}  ${dim}(from hash-chained audit.jsonl)${reset}`);
  if (receipt.blocked.length === 0 && receipt.pendingApprovals.length === 0) {
    lines.push(`  ${green}✓${reset} No firewall blocks or pending approvals recorded in this window.`);
  } else {
    lines.push(
      `  ${receipt.blocked.length > 0 ? red : green}${t.blocked} blocked${reset} · ${receipt.pendingApprovals.length > 0 ? yellow : green}${t.pendingApprovals} awaiting approval${reset}`,
    );
    for (const b of receipt.blocked.slice(0, 12)) {
      lines.push(`  ${red}✖ ${b.ruleId}${reset} ${b.agent} · ${b.toolName} ${dim}${b.note} · ${shortTime(b.at)}${reset}`);
    }
    for (const p of receipt.pendingApprovals.slice(0, 6)) {
      lines.push(`  ${yellow}⚠ ${p.ruleId}${reset} ${p.agent} · ${p.toolName} ${dim}${p.note} · ${shortTime(p.at)}${reset}`);
    }
  }
  lines.push("");
  lines.push(`${cyan}${bold}WHAT OPENTIARA CAN AND CANNOT SEE${reset}`);
  for (const note of receipt.boundaries) {
    lines.push(`  ${dim}· ${note}${reset}`);
  }
  return lines.join("\n");
}

function shortTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso || "");
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/**
 * Convenience helper: observe + append in one call (used by hooks / MCP proxy).
 */
export function recordPrivacyObservation(kind, payload = {}, { logPath = resolvePrivacyLogPath() } = {}) {
  const res = kind === "output" ? observeToolOutput(payload) : observePreTool(payload);
  if (res.events.length > 0) appendPrivacyEvents(res.events, { logPath });
  return res;
}

export { summarizeFindings };
