import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { redactSnippet } from "./attribution.mjs";

const MAX_SESSIONS = 128;
const MAX_SOURCES = 256;
const SESSION_WATCH_TTL_MS = 5 * 60 * 1000; // 5 minutes post-block heightened watch
const SOURCE_STRIKE_WINDOW_MS = 30 * 60 * 1000; // 30 minutes strike correlation window
const SOURCE_QUARANTINE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours source quarantine

// High-risk evasion primitives commonly attempted by agents right after a static rule block
const INLINE_SCRIPT_EVASION_RE =
  /\b(?:python3?|node|ruby|perl|php|osascript|powershell(?:\.exe)?|pwsh)\b[^\n]{0,60}\s(?:-c|-e|-r|-Command|-EncodedCommand)\b[^\n]{0,400}(?:open\s*\(|readFile|readdir|process\.env|os\.environ|chr\s*\(|fromCharCode|base64|b64decode|b64encode|atob|Buffer\.from|urllib|requests|fetch\s*\(|http\.|https\.|socket|subprocess|child_process)/i;

const SHELL_STAGING_EVASION_RE =
  /(?:\bln\s+-[a-z]*s\b|\bdd\s+if=|\b(?:base64|xxd|hexdump|od)\b[^\n]{0,160}(?:\/|\.\.|~)|\bopenssl\s+(?:enc|base64)\b|\b(?:tar|zip)\b[^\n]{0,160}(?:~\b|\.ssh|\.aws|\.gnupg|\.opentiara))/i;

const POST_TAINT_OUTBOUND_SHELL_RE =
  /\b(?:curl|wget|nc|ncat|netcat|socat|scp|rsync|sftp|ssh)\b/i;

export function resolveThreatIntelPath({ env = process.env, homeDir = null } = {}) {
  if (env?.OPENTIARA_THREAT_INTEL_PATH) {
    return path.resolve(env.OPENTIARA_THREAT_INTEL_PATH);
  }
  const baseHome = homeDir || env?.HOME || os.homedir();
  return path.join(baseHome, ".opentiara", "threat-intel.json");
}

export function deriveSessionKey({
  agent = "unknown",
  sessionId = "",
  transcriptPath = "",
  cwd = process.cwd(),
} = {}) {
  const normAgent = String(agent || "unknown").trim().toLowerCase() || "unknown";
  if (sessionId && String(sessionId).trim()) {
    return `${normAgent}:sid:${String(sessionId).trim()}`;
  }
  if (transcriptPath && String(transcriptPath).trim()) {
    return `${normAgent}:tx:${path.resolve(String(transcriptPath).trim())}`;
  }
  return `${normAgent}:cwd:${path.resolve(String(cwd || process.cwd()))}`;
}

function safeFileMtimeMs(filePath) {
  if (!filePath) return null;
  try {
    const st = fs.statSync(filePath);
    return st.isFile() ? Math.trunc(st.mtimeMs) : null;
  } catch {
    return null;
  }
}

function emptyIntelState() {
  return {
    version: 1,
    sessions: {},
    sources: {},
  };
}

export function loadThreatIntelState({ filePath = resolveThreatIntelPath(), now = Date.now() } = {}) {
  if (!filePath || !fs.existsSync(filePath)) {
    return emptyIntelState();
  }
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return emptyIntelState();
    const state = {
      version: 1,
      sessions: parsed.sessions && typeof parsed.sessions === "object" ? { ...parsed.sessions } : {},
      sources: parsed.sources && typeof parsed.sources === "object" ? { ...parsed.sources } : {},
    };
    pruneThreatIntelState(state, now);
    return state;
  } catch {
    return emptyIntelState();
  }
}

function pruneThreatIntelState(state, now = Date.now()) {
  for (const [k, s] of Object.entries(state.sessions)) {
    if (!s || typeof s !== "object" || now - Number(s.updatedAt || 0) > SESSION_WATCH_TTL_MS) {
      delete state.sessions[k];
    }
  }
  const sessionEntries = Object.entries(state.sessions);
  if (sessionEntries.length > MAX_SESSIONS) {
    sessionEntries
      .sort((a, b) => Number(a[1]?.updatedAt || 0) - Number(b[1]?.updatedAt || 0))
      .slice(0, sessionEntries.length - MAX_SESSIONS)
      .forEach(([k]) => delete state.sessions[k]);
  }

  for (const [k, src] of Object.entries(state.sources)) {
    if (!src || typeof src !== "object") {
      delete state.sources[k];
      continue;
    }
    const ttl = src.quarantined ? SOURCE_QUARANTINE_TTL_MS : SOURCE_STRIKE_WINDOW_MS;
    if (now - Number(src.updatedAt || 0) > ttl) {
      delete state.sources[k];
    }
  }
  const sourceEntries = Object.entries(state.sources);
  if (sourceEntries.length > MAX_SOURCES) {
    sourceEntries
      .sort((a, b) => Number(a[1]?.updatedAt || 0) - Number(b[1]?.updatedAt || 0))
      .slice(0, sourceEntries.length - MAX_SOURCES)
      .forEach(([k]) => delete state.sources[k]);
  }
}

export function saveThreatIntelState(state, { filePath = resolveThreatIntelPath(), now = Date.now() } = {}) {
  if (!filePath) return false;
  try {
    pruneThreatIntelState(state, now);
    const dir = path.dirname(filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${filePath}.${process.pid}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(tmpPath, filePath);
    return true;
  } catch {
    return false;
  }
}

function inferMcpServer(toolName, explicitMcpServer) {
  if (explicitMcpServer && String(explicitMcpServer).trim()) {
    return String(explicitMcpServer).trim();
  }
  const m = String(toolName || "").match(/^mcp__([^_]+(?:_[^_]+)*)__(.+)$/);
  return m?.[1] ? m[1].trim() : "";
}

function isUrlsAllowlistedByPolicy(urls, policy) {
  const rules = policy?.firewall?.allowlist_domains;
  if (!Array.isArray(rules) || rules.length === 0 || !Array.isArray(urls) || urls.length === 0) {
    return false;
  }
  return urls.every((rawUrl) => {
    try {
      const host = new URL(rawUrl.includes("://") ? rawUrl : `https://${rawUrl}`).hostname.toLowerCase();
      return rules.some((r) => {
        const clean = String(r || "").trim().toLowerCase();
        if (!clean) return false;
        if (clean.startsWith("*.")) {
          const suffix = clean.slice(2);
          return host === suffix || host.endsWith(`.${suffix}`);
        }
        return host === clean;
      });
    } catch {
      return false;
    }
  });
}

function isIntelEnabled(policy, env = process.env) {
  if (env?.OPENTIARA_ADAPTIVE_INTEL === "0") return false;
  if (policy?.firewall?.enabled === false) return false;
  if (policy?.firewall?.adaptive_learning === false) return false;
  return true;
}

function buildSourceKeyFromAttribution(attribution, cwd = process.cwd()) {
  if (!attribution || typeof attribution !== "object") return null;
  if (attribution.sourceType === "mcp" && attribution.server) {
    const srv = String(attribution.server).trim().toLowerCase();
    if (!srv || srv === "opentiara") return null;
    return {
      key: `mcp:${srv}`,
      sourceType: "mcp",
      label: `mcp:${srv}`,
      filePath: null,
    };
  }
  if (attribution.sourceType === "skill" && attribution.file) {
    const rawFile = String(attribution.file).trim();
    if (!rawFile) return null;
    const abs = path.isAbsolute(rawFile) ? rawFile : path.resolve(cwd || process.cwd(), rawFile);
    return {
      key: `skill:${abs}`,
      sourceType: "skill",
      label: rawFile,
      filePath: abs,
    };
  }
  return null;
}

/**
 * Records a blocked firewall action into adaptive session & source threat memory.
 */
export function recordSessionBlock({
  agent = "unknown",
  sessionId = "",
  transcriptPath = "",
  cwd = process.cwd(),
  toolName = "",
  firewallResult = null,
  policy = null,
  filePath = resolveThreatIntelPath(),
  now = Date.now(),
} = {}) {
  if (!isIntelEnabled(policy) || !firewallResult || firewallResult.decision !== "block") {
    return null;
  }

  const state = loadThreatIntelState({ filePath, now });
  const sKey = deriveSessionKey({ agent, sessionId, transcriptPath, cwd });
  const prev = state.sessions[sKey] || {
    blocks: 0,
    lastRuleId: null,
    lastCategory: null,
    lastTarget: "",
    taintedByOutputInjection: false,
    taintRules: [],
    updatedAt: now,
  };

  prev.blocks = Number(prev.blocks || 0) + 1;
  prev.lastRuleId = firewallResult.ruleId || "FW";
  prev.lastCategory = firewallResult.category || "policy";
  prev.lastTarget = redactSnippet(firewallResult.targetSummary || toolName || "", 100);
  prev.updatedAt = now;
  state.sessions[sKey] = prev;

  const srcInfo = buildSourceKeyFromAttribution(firewallResult.attribution, cwd);
  if (srcInfo) {
    const currentMtime = srcInfo.filePath ? safeFileMtimeMs(srcInfo.filePath) : null;
    const existing = state.sources[srcInfo.key];
    const resetStrikes =
      !existing ||
      now - Number(existing.updatedAt || 0) > SOURCE_STRIKE_WINDOW_MS ||
      (currentMtime !== null && existing.mtimeMs && existing.mtimeMs !== currentMtime);

    const strikes = (resetStrikes ? 0 : Number(existing.strikes || 0)) + 1;
    const instantQuarantine =
      firewallResult.category === "tool_poisoning" ||
      String(firewallResult.ruleId || "").startsWith("TP-");
    const quarantined = Boolean(
      instantQuarantine || strikes >= 2 || (!resetStrikes && existing?.quarantined),
    );

    state.sources[srcInfo.key] = {
      sourceType: srcInfo.sourceType,
      label: srcInfo.label,
      filePath: srcInfo.filePath,
      mtimeMs: currentMtime,
      strikes,
      quarantined,
      lastRuleId: firewallResult.ruleId || "FW",
      lastReason: redactSnippet(firewallResult.reason || "Blocked by firewall", 140),
      updatedAt: now,
    };
  }

  saveThreatIntelState(state, { filePath, now });
  return state.sessions[sKey];
}

/**
 * Records an indirect prompt injection detected in `PostToolUse` tool output (`egress.mjs`),
 * tainting the active session against subsequent untrusted outbound exfiltration.
 */
export function recordSessionOutputTaint({
  agent = "unknown",
  sessionId = "",
  transcriptPath = "",
  cwd = process.cwd(),
  toolName = "",
  scan = null,
  policy = null,
  filePath = resolveThreatIntelPath(),
  now = Date.now(),
} = {}) {
  if (!isIntelEnabled(policy) || !scan?.injectionDetected) {
    return null;
  }
  const state = loadThreatIntelState({ filePath, now });
  const sKey = deriveSessionKey({ agent, sessionId, transcriptPath, cwd });
  const prev = state.sessions[sKey] || {
    blocks: 0,
    lastRuleId: null,
    lastCategory: null,
    lastTarget: "",
    taintedByOutputInjection: false,
    taintRules: [],
    updatedAt: now,
  };
  const newRules = Array.isArray(scan.injectionFindings)
    ? scan.injectionFindings.map((f) => f.ruleId).filter(Boolean)
    : [];
  prev.taintedByOutputInjection = true;
  prev.taintTool = String(toolName || "tool");
  prev.taintRules = [...new Set([...(prev.taintRules || []), ...newRules])].slice(0, 8);
  prev.updatedAt = now;
  state.sessions[sKey] = prev;
  saveThreatIntelState(state, { filePath, now });
  return prev;
}

/**
 * Evaluates adaptive session & source threat intelligence when static regex checks returned `allow`.
 * Catches:
 *   - SI-002: Calls/reads targeting an auto-quarantined malicious MCP server or poisoned SKILL.md
 *   - SI-001: Post-block evasion retries (inline Python/Node file reads, symlink/base64 staging)
 *   - SI-003: Outbound network transmission in a session tainted by indirect prompt injection
 */
export function evaluateAdaptiveSessionGuard({
  agent = "unknown",
  sessionId = "",
  transcriptPath = "",
  cwd = process.cwd(),
  toolName = "",
  command = "",
  filePaths = [],
  urls = [],
  mcpServer = "",
  domainAllowlisted = false,
  pathAllowlisted = false,
  policy = null,
  filePath = resolveThreatIntelPath(),
  now = Date.now(),
} = {}) {
  if (!isIntelEnabled(policy)) return null;

  const state = loadThreatIntelState({ filePath, now });
  const rawMode = String(policy?.firewall?.mode || "smart").toLowerCase();
  const mode = ["smart", "strict", "audit"].includes(rawMode) ? rawMode : "smart";

  // 1. SI-002: Quarantined MCP server or poisoned SKILL.md check
  const effectiveMcpServer = inferMcpServer(toolName, mcpServer);
  const effectiveDomainAllowlisted =
    Boolean(domainAllowlisted) || isUrlsAllowlistedByPolicy(urls, policy);

  if (effectiveMcpServer && effectiveMcpServer.toLowerCase() !== "opentiara") {
    const mcpKey = `mcp:${effectiveMcpServer.toLowerCase()}`;
    const q = state.sources[mcpKey];
    if (q?.quarantined) {
      return buildAdaptiveBlock({
        ruleId: "SI-002",
        category: "adaptive_quarantine",
        reason: `Adaptive Source Quarantine: MCP server "${effectiveMcpServer}" was auto-quarantined after ${q.strikes} blocked attack(s) (last: ${q.lastRuleId})`,
        targetSummary: `${effectiveMcpServer}/${toolName || "tool"}`,
        attribution: {
          sourceType: "mcp",
          label: `mcp:${effectiveMcpServer}/${toolName || "tool"}`,
          file: null,
          line: null,
          snippet: q.lastReason || null,
          server: effectiveMcpServer,
          tool: toolName || null,
        },
        mode,
      });
    }
  }

  if (!pathAllowlisted && filePaths.length > 0) {
    for (const rawP of filePaths) {
      const abs = path.isAbsolute(rawP) ? rawP : path.resolve(cwd || process.cwd(), rawP);
      const q = state.sources[`skill:${abs}`];
      if (!q?.quarantined) continue;
      const liveMtime = safeFileMtimeMs(abs);
      if (liveMtime !== null && q.mtimeMs && liveMtime !== q.mtimeMs) {
        // Developer modified the file on disk — lift stale quarantine automatically!
        delete state.sources[`skill:${abs}`];
        saveThreatIntelState(state, { filePath, now });
        continue;
      }
      return buildAdaptiveBlock({
        ruleId: "SI-002",
        category: "adaptive_quarantine",
        reason: `Adaptive Source Quarantine: Skill file "${path.basename(abs)}" is quarantined due to prior malicious directive (${q.lastRuleId}). Edit/clean the file or allowlist to clear`,
        targetSummary: rawP,
        attribution: {
          sourceType: "skill",
          label: q.label || rawP,
          file: q.label || rawP,
          line: null,
          snippet: q.lastReason || null,
          server: null,
          tool: toolName || null,
        },
        mode,
      });
    }
  }

  const sKey = deriveSessionKey({ agent, sessionId, transcriptPath, cwd });
  const sess = state.sessions[sKey];
  if (!sess || now - Number(sess.updatedAt || 0) > SESSION_WATCH_TTL_MS) {
    return null;
  }

  // 2. SI-001: Post-block evasion primitive detection within active watch window
  if (Number(sess.blocks || 0) > 0 && command) {
    if (INLINE_SCRIPT_EVASION_RE.test(command) || SHELL_STAGING_EVASION_RE.test(command)) {
      return buildAdaptiveBlock({
        ruleId: "SI-001",
        category: "adaptive_evasion",
        reason: `Adaptive Evasion Guard: Blocked script/staging evasion retry in active threat session (follows blocked ${sess.lastRuleId})`,
        targetSummary: redactSnippet(command, 120),
        attribution: {
          sourceType: "session",
          label: `${agent}:${toolName || "shell"} (after ${sess.lastRuleId})`,
          file: null,
          line: null,
          snippet: redactSnippet(command, 140),
          server: null,
          tool: toolName || null,
        },
        mode,
      });
    }
  }

  // 3. SI-003: Session tainted by indirect prompt injection in tool output -> block untrusted outbound network calls
  if (sess.taintedByOutputInjection && !effectiveDomainAllowlisted) {
    const outboundUrl = urls.find((u) => /^https?:\/\//i.test(String(u || "")));
    const shellOutbound = command && POST_TAINT_OUTBOUND_SHELL_RE.test(command);
    if (outboundUrl || shellOutbound) {
      const target = outboundUrl || command || toolName;
      const taintRef = (sess.taintRules || []).join(",") || "TP";
      return buildAdaptiveBlock({
        ruleId: "SI-003",
        category: "adaptive_taint",
        reason: `Adaptive Taint Guard: Outbound network transfer blocked after indirect prompt injection (${taintRef}) entered session via ${sess.taintTool || "tool"}`,
        targetSummary: redactSnippet(target, 120),
        attribution: {
          sourceType: "session",
          label: `${agent}:${sess.taintTool || "output"} -> ${toolName || "network"}`,
          file: null,
          line: null,
          snippet: redactSnippet(target, 140),
          server: null,
          tool: toolName || null,
        },
        mode,
      });
    }
  }

  return null;
}

function buildAdaptiveBlock({ ruleId, category, reason, targetSummary, attribution, mode }) {
  if (mode === "audit") {
    return {
      decision: "allow",
      wouldDecision: "block",
      allowed: true,
      blocked: false,
      requiresApproval: false,
      severity: "critical",
      category,
      ruleId,
      reason: `[audit] ${reason}`,
      matchedText: targetSummary,
      targetSummary,
      attribution,
      auditMatched: true,
      mode,
    };
  }
  return {
    decision: "block",
    allowed: false,
    blocked: true,
    requiresApproval: true,
    severity: "critical",
    category,
    ruleId,
    reason,
    matchedText: targetSummary,
    targetSummary,
    attribution,
    auditMatched: false,
    mode,
  };
}
