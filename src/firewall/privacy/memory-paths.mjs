/**
 * Phase 1 Privacy Receipt — local AI-agent memory-file & personal-document path
 * classification (CLAUDE.md, MEMORY.md, .cursor/rules/**, ~/.claude/**, OpenClaw memory,
 * passport / 운전면허 / bank_statement style documents).
 */

import os from "node:os";
import path from "node:path";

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
