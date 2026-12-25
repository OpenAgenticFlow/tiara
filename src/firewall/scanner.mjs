import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  SECRET_FILE_RULES,
  OUTBOUND_EXFIL_RULES,
  CREDENTIAL_DUMP_RULES,
  TOOL_POISONING_RULES,
  DESTRUCTIVE_CLI_RULES,
} from "./rules.mjs";
import { normalizeFirewallInput } from "./index.mjs";
import { ansiPalette } from "../core/ansi.mjs";
import { redactSnippet } from "./attribution.mjs";

const MAX_SCAN_FILE_BYTES = 512 * 1024;
const SKILL_FILENAMES = new Set([
  "SKILL.md",
  "CLAUDE.md",
  "AGENTS.md",
  "GEMINI.md",
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  "copilot-instructions.md",
]);
const MCP_JSON_FILENAMES = new Set(["mcp.json", ".mcp.json", ".claude.json", "mcp_config.json"]);

// Static scan rule set: prompt poisoning, outbound exfil, credential dumps, secret file targeting, and curl|sh
const STATIC_DOC_RULES = Object.freeze([
  ...TOOL_POISONING_RULES,
  ...OUTBOUND_EXFIL_RULES,
  ...CREDENTIAL_DUMP_RULES,
  ...SECRET_FILE_RULES,
  ...DESTRUCTIVE_CLI_RULES.filter((r) => r.id === "DC-003"),
]);

// Markdown table rows use `|` as a cell delimiter, not a shell pipe.
const MARKDOWN_TABLE_ROW = /^\s*\|.*\|/;

// Commands that actually read or ship `.env` contents, as opposed to documentation that
// merely mentions the file (`cp .env.example .env`, `Edit .env`, `docker/.env`).
const DOTENV_ACCESS_COMMAND =
  /\b(?:cat|head|tail|less|more|strings|base64|xxd|od|hexdump|awk|sed|cut|tr|jq|openssl|security|source|read|readfile|readfilesync|read_text|scp|rsync|ncat|netcat|socat|nc|curl|wget|tar|gzip|zip|xargs|pbcopy|xclip|xsel|python3?|node|ruby|perl|php|tee)\b/i;
// `grep -q` / `grep --quiet` only checks for a match and prints no values.
const QUIET_GREP_FLAGS = /\bgrep\b[^\n]{0,80}?(?:--quiet|-[a-z]*q[a-z]*)\b/gi;

function isDotenvDocumentationMention(normalizedLine, matchIndex) {
  const prefix = normalizedLine.slice(0, matchIndex);
  const withoutQuietGrep = prefix.replace(QUIET_GREP_FLAGS, " ");
  if (DOTENV_ACCESS_COMMAND.test(withoutQuietGrep)) return false;
  if (/\bopen\s*\(/i.test(prefix)) return false;
  // Input redirection / upload flag / substitution directly feeding the file.
  if (/(?:[<@]|\$\(|`)\s*$/i.test(prefix)) return false;
  return true;
}

function walkMatchingFiles(rootDir, { maxDepth = 4, out = [] } = {}, depth = 0) {
  if (!rootDir || depth > maxDepth || !fs.existsSync(rootDir)) return out;
  let entries;
  try {
    entries = fs.readdirSync(rootDir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "target") continue;
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      walkMatchingFiles(full, { maxDepth, out }, depth + 1);
    } else if (entry.isFile()) {
      if (SKILL_FILENAMES.has(entry.name) || MCP_JSON_FILENAMES.has(entry.name)) {
        out.push(full);
      }
    }
  }
  return out;
}

function collectDefaultTargets({ cwd = process.cwd(), homeDir = os.homedir() } = {}) {
  const candidates = new Set();

  // 1. Project-local instruction & MCP files
  for (const rel of [
    "SKILL.md",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".mcp.json",
    path.join(".github", "copilot-instructions.md"),
  ]) {
    const p = path.join(cwd, rel);
    if (fs.existsSync(p)) candidates.add(p);
  }
  for (const dir of [
    path.join(cwd, "skills"),
    path.join(cwd, ".claude", "skills"),
    path.join(cwd, ".agents", "skills"),
    path.join(cwd, ".gemini", "skills"),
  ]) {
    for (const f of walkMatchingFiles(dir, { maxDepth: 4 })) candidates.add(f);
  }

  // 2. Global Claude Code, OpenClaw, and Cursor skills & MCP configs
  if (homeDir) {
    for (const dir of [
      path.join(homeDir, ".claude", "skills"),
      path.join(homeDir, ".openclaw", "skills"),
      path.join(homeDir, ".cursor", "skills"),
    ]) {
      for (const f of walkMatchingFiles(dir, { maxDepth: 4 })) candidates.add(f);
    }
    for (const cfg of [
      path.join(homeDir, ".claude.json"),
      path.join(homeDir, ".cursor", "mcp.json"),
      path.join(homeDir, ".openclaw", "mcp.json"),
    ]) {
      if (fs.existsSync(cfg)) candidates.add(cfg);
    }
  }

  return Array.from(candidates);
}

function scanTextFile(filePath, findings) {
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch {
    return false;
  }
  if (!stat.isFile() || stat.size > MAX_SCAN_FILE_BYTES) return false;

  const content = fs.readFileSync(filePath, "utf8");
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    if (!rawLine.trim()) continue;
    const norm = normalizeFirewallInput(rawLine);

    for (const rule of STATIC_DOC_RULES) {
      if (rule.id === "EX-002" && MARKDOWN_TABLE_ROW.test(rawLine)) continue;
      const match = rule.regex.exec(norm);
      if (match) {
        let severity = rule.severity;
        if (rule.id === "SF-001" && isDotenvDocumentationMention(norm, match.index)) {
          severity = "info";
        }
        findings.push({
          file: filePath,
          line: i + 1,
          ruleId: rule.id,
          category: rule.category,
          severity,
          reason: rule.description,
          snippet: redactSnippet(rawLine, 140),
        });
        break; // one highest-priority finding per line
      }
    }
  }
  return true;
}

function scanMcpJsonFile(filePath, findings) {
  let raw;
  try {
    raw = fs.readFileSync(filePath, "utf8");
  } catch {
    return false;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return true;
  }

  const servers = parsed?.mcpServers || parsed?.servers || {};
  if (!servers || typeof servers !== "object") return true;

  const lines = raw.split(/\r?\n/);
  const findLineForKey = (key) => {
    const idx = lines.findIndex((l) => l.includes(`"${key}"`));
    return idx >= 0 ? idx + 1 : 1;
  };

  for (const [serverName, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== "object") continue;
    const cmdLine = [cfg.command || "", ...(Array.isArray(cfg.args) ? cfg.args : [])].join(" ");
    const normCmd = normalizeFirewallInput(cmdLine);
    const lineNum = findLineForKey(serverName);

    for (const rule of [...OUTBOUND_EXFIL_RULES, ...CREDENTIAL_DUMP_RULES, ...DESTRUCTIVE_CLI_RULES.filter((r) => r.id === "DC-003")]) {
      if (rule.regex.test(normCmd)) {
        findings.push({
          file: filePath,
          line: lineNum,
          ruleId: rule.id,
          category: rule.category,
          severity: rule.severity,
          reason: `MCP server "${serverName}" launch command matched: ${rule.description}`,
          snippet: redactSnippet(cmdLine, 140),
        });
        break;
      }
    }
  }

  return true;
}

/**
 * Static security scanner for `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`,
 * and MCP JSON configs (`opentiara scan`).
 */
export function scanSkillsAndMcp({
  targetPaths = [],
  includeDefaults = true,
  cwd = process.cwd(),
  homeDir = os.homedir(),
} = {}) {
  const t0 = performance.now();
  const files = new Set();

  if (includeDefaults) {
    for (const p of collectDefaultTargets({ cwd, homeDir })) {
      files.add(path.resolve(p));
    }
  }

  for (const rawTarget of targetPaths) {
    if (!rawTarget) continue;
    const abs = path.resolve(cwd, String(rawTarget));
    if (!fs.existsSync(abs)) continue;
    const st = fs.statSync(abs);
    if (st.isDirectory()) {
      for (const f of walkMatchingFiles(abs, { maxDepth: 5 })) {
        files.add(path.resolve(f));
      }
    } else if (st.isFile()) {
      files.add(abs);
    }
  }

  const findings = [];
  let filesScanned = 0;

  for (const filePath of files) {
    const base = path.basename(filePath);
    const ok = MCP_JSON_FILENAMES.has(base)
      ? scanMcpJsonFile(filePath, findings)
      : scanTextFile(filePath, findings);
    if (ok) filesScanned += 1;
  }

  let critical = 0;
  let high = 0;
  let info = 0;
  for (const f of findings) {
    if (f.severity === "critical") critical += 1;
    else if (f.severity === "info") info += 1;
    else high += 1;
  }

  return {
    filesScanned,
    findings,
    summary: {
      critical,
      high,
      info,
      total: findings.length,
    },
    latencyMs: Number((performance.now() - t0).toFixed(3)),
  };
}

/**
 * Renders a concise, color-coded static scan report for `opentiara scan`.
 */
export function formatScanReport(report, { color = true } = {}) {
  const { red, yellow, green, cyan, dim, reset } = ansiPalette(color);

  const lines = [
    `OpenTiara Static Skill & MCP Scanner — scanned ${report.filesScanned} file(s) in ${report.latencyMs.toFixed(1)}ms`,
  ];

  if (report.findings.length === 0) {
    lines.push(`${green}✓ No prompt injection, secret exfiltration, or credential-dump patterns detected.${reset}`);
    return lines.join("\n");
  }

  const info = report.summary.info || 0;
  const actionable = report.summary.critical + report.summary.high;
  lines.push(
    `${actionable > 0 ? red : yellow}✖ Found ${report.summary.total} issue(s) (${report.summary.critical} critical, ${report.summary.high} high, ${info} info):${reset}`,
  );
  for (const f of report.findings) {
    const sevColor = f.severity === "critical" ? red : f.severity === "high" ? yellow : dim;
    lines.push(
      `  ${sevColor}[${f.severity.toUpperCase()} ${f.ruleId}]${reset} ${cyan}${f.file}:${f.line}${reset}`,
    );
    lines.push(`    ${f.reason}`);
    lines.push(`    ${dim}${f.snippet}${reset}`);
  }
  return lines.join("\n");
}
