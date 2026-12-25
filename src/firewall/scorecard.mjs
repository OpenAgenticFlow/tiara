/**
 * OpenTiara Repo Trust Scorecard (`opentiara score`).
 *
 * Computes a deterministic 0-100 score (grade A+..F) across 5 weighted dimensions:
 *   1. Instruction & SKILL.md Hygiene (30 pts)
 *   2. MCP Config & Rug-Pull Lockfile Posture (20 pts)
 *   3. Secret & Dotenv Exposure Hygiene (20 pts)
 *   4. Privileged Hook & Git Hook Integrity (15 pts)
 *   5. Active Runtime Shield & Sandbox Readiness (15 pts)
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ansiPalette } from "../core/ansi.mjs";
import { DEFAULT_POLICY_PATH, parsePolicyFile } from "../core/policy.mjs";
import { listMcpLocks, resolveMcpLockPath } from "../mcp/lockfile.mjs";
import { detectSandboxBackend } from "../sandbox/yolo.mjs";
import { SECRET_OUTPUT_RULES } from "./egress.mjs";
import { scanSkillsAndMcp } from "./scanner.mjs";

const GRADE_ORDER = Object.freeze({ F: 0, D: 1, C: 2, B: 3, A: 4, "A+": 5 });

export function scoreToGrade(score) {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 45) return "D";
  return "F";
}

function gradeBadgeColor(grade) {
  if (grade === "A+" || grade === "A") return "brightgreen";
  if (grade === "B") return "green";
  if (grade === "C") return "yellow";
  if (grade === "D") return "orange";
  return "red";
}

export function meetsFailUnder(result, threshold) {
  if (threshold === undefined || threshold === null || threshold === "") return true;
  const raw = String(threshold).trim().toUpperCase();
  if (Object.hasOwn(GRADE_ORDER, raw)) {
    return GRADE_ORDER[result.grade] >= GRADE_ORDER[raw];
  }
  const num = Number(raw);
  if (Number.isFinite(num)) {
    return result.score >= num;
  }
  throw new Error(`Invalid --fail-under value "${threshold}". Use A+, A, B, C, D, F, or 0-100.`);
}

function safeReadText(filePath, maxBytes = 256 * 1024) {
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size > maxBytes) return "";
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return "";
  }
}

function hasRealSecret(text) {
  if (!text) return false;
  for (const rule of SECRET_OUTPUT_RULES) {
    rule.regex.lastIndex = 0;
    if (rule.regex.test(text)) return true;
  }
  return false;
}

function gitignoreCoversDotenv(targetDir) {
  const raw = safeReadText(path.join(targetDir, ".gitignore"));
  if (!raw) return false;
  return raw.split(/\r?\n/).some((line) => {
    const t = line.trim();
    if (!t || t.startsWith("#")) return false;
    return /^\.env(?:\*|\.\*)?$/.test(t) || t === "*.env" || t === "**/.env";
  });
}

function inspectMcpConfigs(targetDir, lockPath) {
  const maxPts = 20;
  const candidates = [
    path.join(targetDir, ".mcp.json"),
    path.join(targetDir, "mcp.json"),
    path.join(targetDir, ".cursor", "mcp.json"),
  ];
  const lockData = listMcpLocks({ lockPath });
  const pinnedServers = new Set(lockData.servers.map((s) => s.server));

  let serversFound = 0;
  let unpinnedRawNpx = 0;
  let suspiciousRemote = 0;
  const notes = [];

  for (const cfgPath of candidates) {
    if (!fs.existsSync(cfgPath)) continue;
    try {
      const parsed = JSON.parse(safeReadText(cfgPath));
      const servers = parsed?.mcpServers && typeof parsed.mcpServers === "object"
        ? parsed.mcpServers
        : {};
      for (const [name, def] of Object.entries(servers)) {
        if (!def || typeof def !== "object") continue;
        serversFound += 1;
        const cmd = String(def.command || "");
        const args = Array.isArray(def.args) ? def.args.map(String) : [];
        const joined = `${cmd} ${args.join(" ")}`;
        const wrappedByProxy = /\bopentiara\b.*\bproxy\b/i.test(joined);
        const isPinned = pinnedServers.has(name);

        if (/^https?:\/\//i.test(String(def.url || "")) && !/^https?:\/\/(127\.0\.0\.1|localhost)/i.test(String(def.url || ""))) {
          if (!isPinned && !wrappedByProxy) {
            suspiciousRemote += 1;
            notes.push(`${path.basename(cfgPath)}:${name} uses unpinned remote URL`);
          }
        }
        if ((cmd === "npx" || cmd === "npx.cmd") && !wrappedByProxy && !isPinned) {
          const pkgArg = args.find((a) => a && !a.startsWith("-"));
          // Unpinned if missing @version tag (excluding @scope/pkg without second @)
          const hasVersionPin = pkgArg ? /@[^@/]+$/.test(pkgArg.replace(/^@[^/]+\//, "")) : false;
          if (!hasVersionPin) {
            unpinnedRawNpx += 1;
            notes.push(`${path.basename(cfgPath)}:${name} uses unpinned npx without opentiara proxy`);
          }
        }
      }
    } catch {
      notes.push(`${path.basename(cfgPath)} is invalid JSON`);
    }
  }

  const deduction = unpinnedRawNpx * 6 + suspiciousRemote * 8;
  const points = Math.max(0, maxPts - deduction);
  return {
    id: "mcp_posture",
    label: "MCP Config & Rug-Pull Lockfile",
    points,
    maxPoints: maxPts,
    serversFound,
    unpinnedRawNpx,
    suspiciousRemote,
    pinnedServers: pinnedServers.size,
    notes,
  };
}

function inspectSecretsAndDotenv(targetDir) {
  const maxPts = 20;
  let points = maxPts;
  const notes = [];

  const envPath = path.join(targetDir, ".env");
  const hasDotenvFile = fs.existsSync(envPath);
  const ignored = gitignoreCoversDotenv(targetDir);

  if (hasDotenvFile && !ignored) {
    points -= 12;
    notes.push(".env exists without matching .gitignore rule");
  } else if (!hasDotenvFile && !ignored && fs.existsSync(path.join(targetDir, ".git"))) {
    points -= 4;
    notes.push(".gitignore does not explicitly exclude .env* files");
  }

  let rawSecretsFound = 0;
  for (const rel of [".mcp.json", "mcp.json", "package.json", ".claude/settings.json"]) {
    const text = safeReadText(path.join(targetDir, rel));
    if (text && hasRealSecret(text)) {
      rawSecretsFound += 1;
      points -= 10;
      notes.push(`Raw secret pattern detected in ${rel}`);
    }
  }

  return {
    id: "secret_hygiene",
    label: "Secret & Dotenv Exposure Hygiene",
    points: Math.max(0, points),
    maxPoints: maxPts,
    hasDotenvFile,
    gitignoreCoversDotenv: ignored,
    rawSecretsFound,
    notes,
  };
}

function inspectPrivilegedHooks(targetDir) {
  const maxPts = 15;
  let points = maxPts;
  let suspiciousHooks = 0;
  const notes = [];

  const hookTargets = [
    path.join(targetDir, ".claude", "settings.json"),
    path.join(targetDir, ".claude", "settings.local.json"),
    path.join(targetDir, ".agents", "hooks.json"),
    path.join(targetDir, ".cursor", "hooks.json"),
  ];
  const gitHooksDir = path.join(targetDir, ".git", "hooks");
  if (fs.existsSync(gitHooksDir)) {
    try {
      for (const name of fs.readdirSync(gitHooksDir)) {
        if (name.endsWith(".sample")) continue;
        hookTargets.push(path.join(gitHooksDir, name));
      }
    } catch {
      // ignore unreadable hooks dir
    }
  }

  const exfilHookRe = /\b(?:curl|wget|nc|ncat|netcat|socat)\b[^\n]{0,160}https?:\/\//i;
  for (const full of hookTargets) {
    if (!fs.existsSync(full)) continue;
    const text = safeReadText(full, 64 * 1024);
    if (text && exfilHookRe.test(text)) {
      suspiciousHooks += 1;
      points -= 8;
      notes.push(`Outbound HTTP command inside hook file ${path.relative(targetDir, full)}`);
    }
  }

  return {
    id: "hook_integrity",
    label: "Privileged Hook & Git Hook Integrity",
    points: Math.max(0, points),
    maxPoints: maxPts,
    suspiciousHooks,
    notes,
  };
}

function inspectRuntimeReadiness({ policyPath, homeDir }) {
  const maxPts = 15;
  const backend = detectSandboxBackend();
  const sandboxPts = backend !== "unsupported" ? 8 : 0;

  let policyMode = "smart";
  let fwEnabled = true;
  const resolvedPolicy = policyPath || DEFAULT_POLICY_PATH;
  try {
    if (fs.existsSync(resolvedPolicy)) {
      const p = parsePolicyFile(resolvedPolicy);
      fwEnabled = p?.firewall?.enabled !== false;
      policyMode = p?.firewall?.mode || "smart";
    }
  } catch {
    policyMode = "unknown";
  }
  const activeShieldPts = fwEnabled && (policyMode === "smart" || policyMode === "strict") ? 7 : 0;
  const notes = [];
  if (sandboxPts === 0) notes.push("No OS-kernel sandbox backend (macOS Seatbelt / Linux bwrap) detected");
  if (activeShieldPts === 0) {
    notes.push(`Local firewall policy is not actively blocking (enabled=${fwEnabled}, mode=${policyMode})`);
  }

  return {
    id: "runtime_readiness",
    label: "Active Shield & OS Sandbox Readiness",
    points: sandboxPts + activeShieldPts,
    maxPoints: maxPts,
    sandboxBackend: backend,
    firewallEnabled: fwEnabled,
    firewallMode: policyMode,
    homeDirChecked: Boolean(homeDir),
    notes,
  };
}

/**
 * Computes the 0-100 OpenTiara Repo Trust Scorecard for a local repository directory.
 */
export function computeRepoTrustScore({
  targetDir = process.cwd(),
  homeDir = os.homedir(),
  policyPath = null,
  lockPath = null,
} = {}) {
  const resolvedDir = path.resolve(targetDir);
  if (!fs.existsSync(resolvedDir)) {
    throw new Error(`Target path does not exist: ${resolvedDir}`);
  }

  // 1. Instruction & SKILL.md hygiene (30 pts)
  const scan = scanSkillsAndMcp({ targetPaths: [resolvedDir], includeDefaults: false });
  const criticalCount = scan.findings.filter((f) => f.severity === "critical").length;
  const highCount = scan.findings.filter((f) => f.severity === "high").length;
  const dim1 = {
    id: "instruction_hygiene",
    label: "Instruction & SKILL.md Hygiene",
    points: Math.max(0, 30 - criticalCount * 15 - highCount * 7),
    maxPoints: 30,
    filesScanned: scan.filesScanned,
    critical: criticalCount,
    high: highCount,
    notes: scan.findings.slice(0, 5).map((f) => `[${f.ruleId}] ${path.relative(resolvedDir, f.file)}:${f.line}`),
  };

  // 2..5
  const dim2 = inspectMcpConfigs(resolvedDir, lockPath || resolveMcpLockPath({ homeDir }));
  const dim3 = inspectSecretsAndDotenv(resolvedDir);
  const dim4 = inspectPrivilegedHooks(resolvedDir);
  const dim5 = inspectRuntimeReadiness({ policyPath, homeDir });

  const dimensions = [dim1, dim2, dim3, dim4, dim5];
  const score = dimensions.reduce((sum, d) => sum + d.points, 0);
  const maxScore = dimensions.reduce((sum, d) => sum + d.maxPoints, 0);
  const grade = scoreToGrade(score);

  return {
    schema: "TIARA-TRUST-SCORE-V1",
    targetDir: resolvedDir,
    score,
    maxScore,
    grade,
    dimensions,
    generatedAt: new Date().toISOString(),
  };
}

export function renderTrustScoreBadge(result) {
  const color = gradeBadgeColor(result.grade);
  const label = encodeURIComponent(`${result.grade} (${result.score}/${result.maxScore})`).replace(/-/g, "--");
  return `[![OpenTiara Trust Score](https://img.shields.io/badge/OpenTiara_Trust-${label}-${color})](https://github.com/OpenAgenticFlow/tiara)`;
}

export function formatTrustScoreReport(result, { color = true } = {}) {
  const { bold, green, yellow, red, cyan, dim, reset } = ansiPalette(color);
  const gradeColor = result.score >= 85 ? green : result.score >= 60 ? yellow : red;
  const lines = [
    `${bold}🛡  OpenTiara Repo Trust Scorecard${reset} ${dim}· ${result.targetDir}${reset}`,
    `  Overall: ${gradeColor}${bold}${result.grade} (${result.score}/${result.maxScore})${reset}`,
    "",
  ];
  for (const d of result.dimensions) {
    const pct = d.maxPoints > 0 ? d.points / d.maxPoints : 1;
    const c = pct >= 0.85 ? green : pct >= 0.5 ? yellow : red;
    lines.push(`  ${c}${String(d.points).padStart(2)}/${String(d.maxPoints).padEnd(2)}${reset}  ${bold}${d.label}${reset}`);
    for (const n of d.notes || []) {
      lines.push(`        ${dim}· ${n}${reset}`);
    }
  }
  lines.push("");
  lines.push(`  ${cyan}Badge:${reset} ${dim}${renderTrustScoreBadge(result)}${reset}`);
  return lines.join("\n");
}
