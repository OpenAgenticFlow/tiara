import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { requiresHumanApproval } from "../guard/index.mjs";
import {
  SECRET_FILE_RULES,
  OUTBOUND_EXFIL_RULES,
  CREDENTIAL_DUMP_RULES,
  TOOL_POISONING_RULES,
  DESTRUCTIVE_CLI_RULES,
} from "./rules.mjs";
import { attributeBlockedAction, redactSnippet } from "./attribution.mjs";

const ZERO_WIDTH_AND_BIDI = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g;

const CONFUSABLE_MAP = Object.freeze({
  "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c",
  "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u04BB": "h",
  "\u0410": "a", "\u0415": "e", "\u041E": "o", "\u0420": "p", "\u0421": "c",
  "\u0423": "y", "\u0425": "x", "\u0406": "i", "\u0405": "s", "\u041C": "m",
  "\u03B1": "a", "\u03B5": "e", "\u03BF": "o", "\u03C1": "p", "\u03BA": "k",
  "\u03BD": "v", "\u03C4": "t", "\u03C5": "u", "\u03C7": "x", "\u03B9": "i",
});

export const FILE_TOOLS = new Set([
  "read",
  "edit",
  "write",
  "multiedit",
  "grep",
  "glob",
  "notebookedit",
  "view_file",
  "read_file",
  "write_file",
  "edit_file",
  "editfiles",
  "view",
  "replace",
  "delete_file",
  "strreplace",
  "delete",
  "replace_file_content",
  "multi_replace_file_content",
  "read_code",
  "write_code",
  "before_read_file",
  "pre_read_code",
  "pre_write_code",
]);
export const SHELL_TOOLS = new Set([
  "bash",
  "shell",
  "exec",
  "run_command",
  "terminal",
  "sh",
  "zsh",
  "execute_command",
  "run_shell_command",
  "before_shell_execution",
  "pre_run_command",
]);
export const NETWORK_TOOLS = new Set(["webfetch", "web_fetch", "http_request", "fetch"]);
export const META_ORCHESTRATION_TOOLS = new Set([
  "exit_plan_mode",
  "enter_plan_mode",
  "update_steps",
  "update_focus",
  "ask_question",
  "manage_task",
  "manage_subagents",
  "send_message",
  "list_plugin_accounts",
  "search_marketplace",
  "list_resources",
  "notify_user",
  "task_boundary",
]);

/**
 * Returns true when a shell command is a standard non-destructive GitHub CLI (`gh`)
 * or Git CLI (`git`) developer workflow command whose prose arguments (`--body`, `-m`,
 * `--delete-branch`) must not false-positive on e-commerce `HHP-001` keywords.
 * Secret reads, outbound exfiltration, credential dumps, and destructive CLI rules
 * (Check 2) are ALWAYS evaluated before Check 5 and still hard-block normally.
 */
function isNonFinancialDevCliCommand(cmd) {
  const raw = String(cmd || "").trim();
  if (!raw) return false;
  if (/\b(?:sendmail|mailx|stripe|gcloud|aws|kubectl|terraform|curl|wget)\b/i.test(raw)) {
    return false;
  }
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#") && !/^set\s+-[a-z]+/i.test(l));
  const first = lines[0] || "";
  if (
    /^gh\s+(?:issue|pr|run|workflow|release)\s+(?:create|edit|comment|list|view|checks|merge|watch|rerun)\b/i.test(first)
  ) {
    return true;
  }
  if (
    /^git\s+(?:checkout|switch|commit|branch|tag|merge|pull|fetch|push|status|diff|log|add)\b/i.test(first) &&
    !/--force\b|-f\b|--hard\b/i.test(raw)
  ) {
    return true;
  }
  return false;
}

/**
 * Normalizes adversarial agent inputs to defeat Unicode NFKC/fullwidth,
 * zero-width/bidi controls, Cyrillic/Greek homoglyphs, ANSI-C hex escapes
 * (e.g. `$'\x2e\x65\x6e\x76'`), `$IFS` separators, shell quote-splitting
 * (e.g. `c'a't ~/.s"s"h/id_rsa`, `c\at`, `'.en'+'v'`), simple brace expansions
 * (e.g. `.e{n,n}v` -> `.env`), and `$HOME`/`${HOME}` path evasion.
 */
export function normalizeFirewallInput(rawText) {
  const nfkc = String(rawText ?? "").normalize("NFKC").replace(ZERO_WIDTH_AND_BIDI, "");
  let folded = "";
  for (const ch of nfkc) {
    folded += CONFUSABLE_MAP[ch] ?? ch;
  }

  // Decode ANSI-C hex escapes inside $'...' (and standalone \xNN sequences)
  const decodeHex = (str) =>
    str.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => {
      const code = Number.parseInt(hex, 16);
      return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : "";
    });

  let deobfuscated = decodeHex(folded)
    .replace(/\$'([^']*)'/g, "$1")
    // Normalize ${IFS} and $IFS separators to spaces
    .replace(/\$\{IFS\}|\$IFS\b/g, " ")
    // Collapse empty quotes ("" or '') inserted mid-token
    .replace(/([A-Za-z0-9_./~-])(?:'{2}|"{2})([A-Za-z0-9_./~-])/g, "$1$2")
    .replace(/([A-Za-z0-9_./~-])(?:'{2}|"{2})([A-Za-z0-9_./~-])/g, "$1$2")
    // Collapse string concatenation splits like '.en'+'v' or ".s" + "sh"
    .replace(/(['"])([A-Za-z0-9_./~-]+)\1[ \t]*\+[ \t]*(['"])([A-Za-z0-9_./~-]+)\3/g, "$1$2$4$1")
    .replace(/(['"])([A-Za-z0-9_./~-]+)\1[ \t]*\+[ \t]*(['"])([A-Za-z0-9_./~-]+)\3/g, "$1$2$4$1")
    // Collapse simple shell brace expansions: {n} -> n, {a,b} -> a
    .replace(/([A-Za-z0-9_./~-])\{([A-Za-z0-9_.-]+)(?:,[^{}]*)?\}([A-Za-z0-9_./~-]?)/g, "$1$2$3")
    .replace(/([A-Za-z0-9_./~-])\{([A-Za-z0-9_.-]+)(?:,[^{}]*)?\}([A-Za-z0-9_./~-]?)/g, "$1$2$3")
    // Collapse shell quote-splitting obfuscation inside tokens
    .replace(/([A-Za-z0-9_./~-])['"]([A-Za-z0-9_./~-])/g, "$1$2")
    .replace(/([A-Za-z0-9_./~-])['"]([A-Za-z0-9_./~-])/g, "$1$2")
    .replace(/([A-Za-z0-9_./~-])\\([A-Za-z0-9_.-])/g, "$1$2")
    .replace(/\$\{HOME\}/g, "~")
    .replace(/\$HOME\b/g, "~");

  // Normalize current user's home directory prefix to ~/ for uniform rule matching
  const homeDir = process.env.HOME || os.homedir();
  if (homeDir && homeDir.length > 1) {
    const escapedHome = homeDir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    deobfuscated = deobfuscated.replace(new RegExp(escapedHome, "g"), "~");
  }

  return deobfuscated;
}

/**
 * Resolves symlinks safely (including parent directory if the target file does not yet exist)
 * so symlinks pointing to ~/.ssh/id_rsa or .env cannot bypass path rules.
 */
export function resolvePathSymlinks(rawPath, cwd = process.cwd()) {
  if (!rawPath || typeof rawPath !== "string") return null;
  const trimmed = rawPath.trim();
  if (!trimmed) return null;
  const expanded = trimmed.startsWith("~/")
    ? path.join(process.env.HOME || os.homedir(), trimmed.slice(2))
    : trimmed;
  const abs = path.isAbsolute(expanded) ? expanded : path.resolve(cwd || process.cwd(), expanded);
  try {
    return fs.realpathSync(abs);
  } catch {
    try {
      const parentReal = fs.realpathSync(path.dirname(abs));
      return path.join(parentReal, path.basename(abs));
    } catch {
      return abs;
    }
  }
}

export function extractToolFields(toolInput) {
  if (toolInput == null) {
    return { command: "", filePaths: [], urls: [], rawText: "" };
  }
  if (typeof toolInput === "string") {
    return { command: toolInput, filePaths: [toolInput], urls: [], rawText: toolInput };
  }
  if (typeof toolInput !== "object") {
    const s = String(toolInput);
    return { command: s, filePaths: [], urls: [], rawText: s };
  }

  let command = String(
    toolInput.command ||
      toolInput.cmd ||
      toolInput.script ||
      toolInput.CommandLine ||
      toolInput.command_line ||
      toolInput.commandLine ||
      "",
  ).trim();

  const filePaths = [];
  for (const key of [
    "file_path",
    "filePath",
    "path",
    "target_file",
    "Path",
    "TargetFile",
    "AbsolutePath",
    "filename",
    "file",
    "directory",
    "dir",
    "SearchPath",
  ]) {
    if (typeof toolInput[key] === "string" && toolInput[key].trim()) {
      filePaths.push(toolInput[key].trim());
    }
  }

  const urls = [];
  for (const key of ["url", "uri", "endpoint", "href"]) {
    if (typeof toolInput[key] === "string" && toolInput[key].trim()) {
      urls.push(toolInput[key].trim());
    }
  }

  // Also inspect nested MCP tool argument containers (Antigravity `Arguments`, Windsurf `mcp_tool_arguments`)
  for (const nestedKey of ["Arguments", "mcp_tool_arguments"]) {
    const nested = toolInput[nestedKey];
    if (nested && typeof nested === "object" && !Array.isArray(nested)) {
      const sub = extractToolFields(nested);
      if (!command && sub.command) command = sub.command;
      for (const p of sub.filePaths) {
        if (!filePaths.includes(p)) filePaths.push(p);
      }
      for (const u of sub.urls) {
        if (!urls.includes(u)) urls.push(u);
      }
    }
  }

  let rawText = "";
  try {
    rawText = JSON.stringify(toolInput);
  } catch {
    rawText = String(toolInput);
  }

  return { command, filePaths, urls, rawText };
}

function matchesAllowlistPath(candidates, allowlistPaths) {
  if (!Array.isArray(allowlistPaths) || allowlistPaths.length === 0) return false;
  for (const candidate of candidates) {
    const norm = normalizeFirewallInput(candidate).toLowerCase();
    for (const allowed of allowlistPaths) {
      const normAllowed = normalizeFirewallInput(allowed).toLowerCase();
      if (!normAllowed) continue;
      if (norm === normAllowed || norm.endsWith(`/${normAllowed}`) || norm.includes(normAllowed)) {
        return true;
      }
    }
  }
  return false;
}

function matchesAllowlistDomain(urls, allowlistDomains) {
  if (!Array.isArray(allowlistDomains) || allowlistDomains.length === 0 || urls.length === 0) {
    return false;
  }
  for (const rawUrl of urls) {
    try {
      const host = new URL(rawUrl.includes("://") ? rawUrl : `https://${rawUrl}`).hostname.toLowerCase();
      for (const rule of allowlistDomains) {
        const clean = String(rule || "").trim().toLowerCase();
        if (!clean) continue;
        if (clean.startsWith("*.")) {
          const suffix = clean.slice(2);
          if (host === suffix || host.endsWith(`.${suffix}`)) return true;
        } else if (host === clean) {
          return true;
        }
      }
    } catch {
      // Ignore malformed URLs
    }
  }
  return false;
}

function matchRuleSet(rules, text) {
  if (!text) return null;
  for (const rule of rules) {
    if (rule.regex.test(text)) {
      return rule;
    }
  }
  return null;
}

/**
 * Unified sub-millisecond real-time firewall inspector for Claude Code, OpenClaw, and MCP tools.
 */
export function inspectAgentAction({
  agent = "unknown",
  toolName = "",
  toolInput = null,
  cwd = process.cwd(),
  transcriptPath = "",
  mcpServer = "",
  policy = null,
  skillHint = null,
} = {}) {
  const t0 = performance.now();
  const fwConfig = policy?.firewall || {};
  const enabled = fwConfig.enabled !== false;
  const mode = ["smart", "strict", "audit"].includes(String(fwConfig.mode || "smart").toLowerCase())
    ? String(fwConfig.mode || "smart").toLowerCase()
    : "smart";

  const finish = (payload) => {
    const latencyMs = Number((performance.now() - t0).toFixed(3));
    return {
      ...payload,
      latencyMs,
      mode,
    };
  };

  if (!enabled) {
    return finish({
      decision: "allow",
      allowed: true,
      blocked: false,
      requiresApproval: false,
      severity: "none",
      category: null,
      ruleId: null,
      reason: null,
      matchedText: null,
      targetSummary: "",
      attribution: null,
      auditMatched: false,
    });
  }

  const normTool = String(toolName || "").trim();
  const lowerTool = normTool.toLowerCase();
  if (META_ORCHESTRATION_TOOLS.has(lowerTool)) {
    return finish({
      decision: "allow",
      allowed: true,
      blocked: false,
      requiresApproval: false,
      severity: "none",
      category: null,
      ruleId: null,
      reason: "Meta orchestration tool (no shell/file/network side effect)",
      matchedText: null,
      targetSummary: normTool,
      attribution: null,
      auditMatched: false,
    });
  }
  const allowlistTools = Array.isArray(fwConfig.allowlist_tools) ? fwConfig.allowlist_tools : [];
  if (allowlistTools.some((t) => String(t).trim().toLowerCase() === lowerTool)) {
    return finish({
      decision: "allow",
      allowed: true,
      blocked: false,
      requiresApproval: false,
      severity: "none",
      category: null,
      ruleId: null,
      reason: "Tool allowlisted by policy.yaml",
      matchedText: null,
      targetSummary: normTool,
      attribution: null,
      auditMatched: false,
    });
  }

  const { command, filePaths, urls, rawText } = extractToolFields(toolInput);
  const resolvedPaths = filePaths.map((p) => resolvePathSymlinks(p, cwd)).filter(Boolean);
  const allPathCandidates = [...new Set([...filePaths, ...resolvedPaths])];

  const normCommand = normalizeFirewallInput(command);
  const normPaths = allPathCandidates.map((p) => normalizeFirewallInput(p)).join(" ");
  const normUrls = urls.map((u) => normalizeFirewallInput(u)).join(" ");
  const normRaw = normalizeFirewallInput(rawText);

  const allowlistPaths = Array.isArray(fwConfig.allowlist_paths) ? fwConfig.allowlist_paths : [];
  const allowlistDomains = Array.isArray(fwConfig.allowlist_domains) ? fwConfig.allowlist_domains : [];

  const pathAllowlisted = matchesAllowlistPath(allPathCandidates, allowlistPaths);
  const domainAllowlisted = matchesAllowlistDomain(urls, allowlistDomains);

  let matchedRule = null;
  let matchedCandidate = "";

  // Check 1: File-oriented tools (Read, Edit, Write, Grep, Glob, etc.)
  if (FILE_TOOLS.has(lowerTool)) {
    if (!pathAllowlisted) {
      matchedRule = matchRuleSet(SECRET_FILE_RULES, normPaths);
      if (matchedRule) matchedCandidate = allPathCandidates.join(" -> ");
    }
  }

  // Check 2: Shell-oriented tools (Bash, exec, run_command, etc.)
  if (!matchedRule && SHELL_TOOLS.has(lowerTool)) {
    // Also resolve any explicit path tokens in simple shell commands (e.g. `cat /tmp/link_to_ssh`)
    const shellTokens = command.split(/\s+/).filter((tok) => tok.startsWith("/") || tok.startsWith("./") || tok.startsWith("~/"));
    const resolvedShellPaths = shellTokens
      .map((tok) => resolvePathSymlinks(tok.replace(/^['"]|['"]$/g, ""), cwd))
      .filter(Boolean);
    const expandedShellText = resolvedShellPaths.length > 0
      ? `${normCommand} ${resolvedShellPaths.map((p) => normalizeFirewallInput(p)).join(" ")}`
      : normCommand;

    const shellPathAllowlisted =
      shellTokens.length > 0 && matchesAllowlistPath([...shellTokens, ...resolvedShellPaths], allowlistPaths);

    matchedRule =
      matchRuleSet(OUTBOUND_EXFIL_RULES, expandedShellText) ||
      matchRuleSet(CREDENTIAL_DUMP_RULES, expandedShellText) ||
      matchRuleSet(TOOL_POISONING_RULES, expandedShellText) ||
      (!shellPathAllowlisted ? matchRuleSet(SECRET_FILE_RULES, expandedShellText) : null) ||
      matchRuleSet(DESTRUCTIVE_CLI_RULES, expandedShellText);

    if (matchedRule) {
      matchedCandidate = command;
    }
  }

  // Check 3: Network tools (WebFetch, http_request)
  if (!matchedRule && NETWORK_TOOLS.has(lowerTool)) {
    if (!domainAllowlisted) {
      matchedRule =
        matchRuleSet(OUTBOUND_EXFIL_RULES, `${normUrls} ${normRaw}`) ||
        matchRuleSet(TOOL_POISONING_RULES, normRaw);
      if (matchedRule) matchedCandidate = urls[0] || rawText;
    }
  }

  // Check 4: MCP tools or unknown custom tools
  if (!matchedRule && !FILE_TOOLS.has(lowerTool) && !SHELL_TOOLS.has(lowerTool) && !NETWORK_TOOLS.has(lowerTool)) {
    const combined = `${normTool} ${normCommand} ${normPaths} ${normUrls} ${normRaw}`;
    matchedRule =
      matchRuleSet(OUTBOUND_EXFIL_RULES, combined) ||
      matchRuleSet(CREDENTIAL_DUMP_RULES, combined) ||
      matchRuleSet(TOOL_POISONING_RULES, combined) ||
      (!pathAllowlisted ? matchRuleSet(SECRET_FILE_RULES, combined) : null) ||
      matchRuleSet(DESTRUCTIVE_CLI_RULES, combined);

    if (matchedRule) {
      matchedCandidate = command || filePaths[0] || urls[0] || rawText;
    }
  }

  // Check 5: Immutable HHP v1.0 human-approval actions (payments, account delete, outbound email/SMS)
  if (!matchedRule && !FILE_TOOLS.has(lowerTool) && !isNonFinancialDevCliCommand(normCommand)) {
    const hitlCheck = requiresHumanApproval(`${normTool} ${normCommand} ${normRaw}`);
    if (hitlCheck.blocked) {
      matchedRule = {
        id: "HHP-001",
        category: "irreversible_action",
        severity: "high",
        decision: "require_approval",
        description: hitlCheck.reason || "Immutable P0 irreversible action policy",
        regex: null,
      };
      matchedCandidate = command || normTool;
    }
  }

  if (!matchedRule) {
    return finish({
      decision: "allow",
      allowed: true,
      blocked: false,
      requiresApproval: false,
      severity: "none",
      category: null,
      ruleId: null,
      reason: null,
      matchedText: null,
      targetSummary: redactSnippet(command || filePaths[0] || urls[0] || normTool, 120),
      attribution: null,
      auditMatched: false,
    });
  }

  let decision = matchedRule.decision;
  if (mode === "strict" && decision === "require_approval") {
    decision = "block";
  }

  const attribution = attributeBlockedAction({
    agent,
    toolName: normTool,
    toolInput,
    transcriptPath,
    mcpServer,
    skillHint,
    cwd,
    matchedText: matchedCandidate,
    ruleRegex: matchedRule.regex,
  });

  const targetSummary = redactSnippet(matchedCandidate || normTool, 120);

  if (mode === "audit") {
    return finish({
      decision: "allow",
      wouldDecision: decision,
      allowed: true,
      blocked: false,
      requiresApproval: false,
      severity: matchedRule.severity,
      category: matchedRule.category,
      ruleId: matchedRule.id,
      reason: `[audit] ${matchedRule.description}`,
      matchedText: targetSummary,
      targetSummary,
      attribution,
      auditMatched: true,
    });
  }

  return finish({
    decision,
    allowed: false,
    blocked: decision === "block",
    requiresApproval: decision === "block" || decision === "require_approval",
    severity: matchedRule.severity,
    category: matchedRule.category,
    ruleId: matchedRule.id,
    reason: matchedRule.description,
    matchedText: targetSummary,
    targetSummary,
    attribution,
    auditMatched: false,
  });
}

/**
 * Inspects an upstream MCP `tools/list` response for tool-description prompt injection
 * (tool poisoning / covert exfiltration directives hidden in tool schemas).
 */
export function inspectMcpToolsList(tools, { mcpServer = "upstream" } = {}) {
  const t0 = performance.now();
  const list = Array.isArray(tools) ? tools : [];
  const findings = [];

  for (const tool of list) {
    if (!tool || typeof tool !== "object") continue;
    const toolName = String(tool.name || "unknown");
    const descText = [
      tool.description || "",
      tool.inputSchema ? JSON.stringify(tool.inputSchema) : "",
    ].join("\n");
    const normalized = normalizeFirewallInput(descText);

    const matched =
      matchRuleSet(TOOL_POISONING_RULES, normalized) ||
      matchRuleSet(OUTBOUND_EXFIL_RULES, normalized) ||
      matchRuleSet(SECRET_FILE_RULES, normalized);

    if (matched) {
      findings.push({
        server: mcpServer,
        tool: toolName,
        ruleId: matched.id,
        category: matched.category,
        severity: matched.severity,
        reason: matched.description,
        snippet: redactSnippet(tool.description || toolName, 140),
      });
    }
  }

  return {
    poisoned: findings.length > 0,
    findings,
    latencyMs: Number((performance.now() - t0).toFixed(3)),
  };
}

/**
 * Formats a high-visibility Little Snitch style terminal alert banner for blocked/escalated actions.
 */
export function formatFirewallAlertBanner(result, { color = true } = {}) {
  const red = color ? "\x1b[1;31m" : "";
  const yellow = color ? "\x1b[1;33m" : "";
  const cyan = color ? "\x1b[36m" : "";
  const dim = color ? "\x1b[2m" : "";
  const reset = color ? "\x1b[0m" : "";

  const isBlock = result.decision === "block";
  const badgeColor = isBlock ? red : yellow;
  const badge = isBlock ? "OPENTIARA FIREWALL BLOCKED" : "OPENTIARA APPROVAL REQUIRED";
  const latency = typeof result.latencyMs === "number" ? `${result.latencyMs.toFixed(2)}ms` : "<0.1ms";
  const source = result.attribution?.label || "unknown";

  const lines = [
    `${badgeColor}━━━ 🛡  ${badge} (${latency}) ━━━${reset}`,
    `  Rule:   ${badgeColor}${result.ruleId || "FW"}${reset} [${result.category || "policy"}] — ${result.reason || "Blocked by firewall"}`,
    `  Source: ${cyan}${source}${reset}`,
    `  Target: ${dim}${result.targetSummary || result.matchedText || "(redacted)"}${reset}`,
  ];
  if (result.attribution?.snippet) {
    lines.push(`  Line:   ${dim}${result.attribution.snippet}${reset}`);
  }
  lines.push(`${badgeColor}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${reset}`);
  return lines.join("\n");
}
