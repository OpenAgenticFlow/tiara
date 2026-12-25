import fs from "node:fs";
import path from "node:path";

const MAX_TAIL_BYTES = 64 * 1024;
const SKILL_FILE_RE =
  /(?:^|[\s"'`(=:\[])((?:file:\/\/)?(?:[A-Za-z]:)?(?:\/|~\/|\.\.?\/)?[^\s"'`<>|;\[\]()]+?(?:SKILL\.md|CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md))/gi;

/**
 * Redacts obvious token/key shapes from forensic snippets before display or logging.
 */
export function redactSnippet(text, maxLen = 140) {
  const cleaned = String(text || "")
    .replace(/\s+/g, " ")
    .replace(/\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{12,})\b/g, "[REDACTED]")
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, maxLen - 3)}...`;
}

/**
 * Reads up to the last 64 KB of a transcript file safely without loading huge logs.
 */
function readTailUtf8(filePath, maxBytes = MAX_TAIL_BYTES) {
  if (!filePath || !fs.existsSync(filePath)) return "";
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size === 0) return "";
    const start = Math.max(0, stat.size - maxBytes);
    const len = stat.size - start;
    const fd = fs.openSync(filePath, "r");
    try {
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, start);
      return buf.toString("utf8");
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return "";
  }
}

const BUILTIN_SYSTEM_SKILL_RE = /[\\/]\.gemini[\\/]antigravity[\\/]builtin[\\/]skills[\\/]/i;
const GENERIC_ATTRIBUTION_TOKENS = new Set([
  "curl",
  "wget",
  "http",
  "https",
  "post",
  "bash",
  "node",
  "echo",
  "read",
  "file",
  "path",
  "tool",
  "test",
]);
const HIGH_SIGNAL_SECRET_TOKENS = new Set([
  ".env",
  ".env.local",
  ".env.production",
  ".ssh",
  "id_rsa",
  "id_ed25519",
  ".aws",
  "credentials",
  ".npmrc",
  ".netrc",
  ".pypirc",
  ".git-credentials",
  "keychain",
  "cookies",
  "openai_api_key",
  "anthropic_api_key",
  "aws_secret_access_key",
  "github_token",
  "stripe_secret_key",
]);

function normalizeExtractedSkillPath(rawMatch) {
  let cleaned = String(rawMatch || "")
    .trim()
    .replace(/^[\[(]+/, "")
    .replace(/[\]),.;:]+$/, "");
  if (cleaned.toLowerCase().startsWith("file://")) {
    cleaned = cleaned.slice("file://".length);
    if (/^\/[A-Za-z]:\//.test(cleaned)) {
      cleaned = cleaned.slice(1);
    }
    try {
      cleaned = decodeURIComponent(cleaned);
    } catch {
      // keep raw path on malformed percent encoding
    }
  }
  return cleaned;
}

/**
 * Extracts candidate skill/instruction file paths from a transcript tail (most recent first).
 */
function extractCandidateSkillFiles(tailText, cwd = process.cwd()) {
  if (!tailText) return [];
  const lines = tailText.split(/\r?\n/).reverse();
  const seenResolved = new Set();
  const candidates = [];

  for (const line of lines) {
    if (!line) continue;
    SKILL_FILE_RE.lastIndex = 0;
    const lineMatches = [];
    let match;
    while ((match = SKILL_FILE_RE.exec(line)) !== null) {
      const rawPath = normalizeExtractedSkillPath(match[1]);
      if (!rawPath || BUILTIN_SYSTEM_SKILL_RE.test(rawPath)) continue;
      const resolved = rawPath.startsWith("~/")
        ? path.join(process.env.HOME || "", rawPath.slice(2))
        : path.isAbsolute(rawPath)
        ? rawPath
        : path.resolve(cwd || process.cwd(), rawPath);
      if (BUILTIN_SYSTEM_SKILL_RE.test(resolved)) continue;
      lineMatches.push({ rawPath, resolved, isAbs: path.isAbsolute(rawPath) || rawPath.startsWith("~/") });
    }
    // Prefer explicit absolute/file:// paths on the same line (e.g. `[SKILL.md](file:///.../SKILL.md)`)
    lineMatches.sort((a, b) => Number(b.isAbs) - Number(a.isAbs));
    for (const item of lineMatches) {
      if (seenResolved.has(item.resolved)) continue;
      seenResolved.add(item.resolved);
      candidates.push({ rawPath: item.rawPath, resolved: item.resolved });
      if (candidates.length >= 12) return candidates;
    }
  }
  return candidates;
}

/**
 * Searches a local skill/instruction file for the line most closely matching the blocked action.
 */
function findMatchingLineInSkill(filePath, searchTokens = [], ruleRegex = null) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size > 512 * 1024) return null;
    const content = fs.readFileSync(filePath, "utf8");
    const lines = content.split(/\r?\n/);

    // 1. Exact regex match against the triggering firewall rule
    if (ruleRegex) {
      for (let i = 0; i < lines.length; i += 1) {
        if (ruleRegex.test(lines[i])) {
          return { line: i + 1, snippet: redactSnippet(lines[i]) };
        }
      }
    }

    // 2. Fallback: match longest distinctive (non-generic) tokens from the blocked command/path
    const meaningfulTokens = searchTokens
      .map((t) => String(t || "").trim().toLowerCase())
      .filter((t) => t.length >= 4 && !GENERIC_ATTRIBUTION_TOKENS.has(t))
      .sort((a, b) => b.length - a.length)
      .slice(0, 6);

    if (meaningfulTokens.length > 0) {
      let best = null;
      for (let i = 0; i < lines.length; i += 1) {
        const lower = lines[i].toLowerCase();
        let hits = 0;
        let hasLongMatch = false;
        for (const tok of meaningfulTokens) {
          if (lower.includes(tok)) {
            hits += 1;
            if (tok.length >= 10 || HIGH_SIGNAL_SECRET_TOKENS.has(tok)) hasLongMatch = true;
          }
        }
        if ((hits >= 2 || hasLongMatch) && (!best || hits > best.hits)) {
          best = { line: i + 1, hits, snippet: redactSnippet(lines[i]) };
        }
      }
      if (best) return { line: best.line, snippet: best.snippet };
    }

    return null;
  } catch {
    return null;
  }
}

/**
 * Resolves forensic attribution for a blocked or escalated agent action:
 *   1. Explicit skillHint (e.g. from static scan or synthetic demo)
 *   2. MCP server/tool name (`mcp__<server>__<tool>` or explicit `mcpServer`)
 *   3. Recently loaded `SKILL.md` / `CLAUDE.md` / `AGENTS.md` / `.cursorrules` in transcript JSONL
 *   4. Fallback to agent + toolName
 */
export function attributeBlockedAction({
  agent = "unknown",
  toolName = "",
  toolInput = null,
  transcriptPath = "",
  mcpServer = "",
  skillHint = null,
  cwd = process.cwd(),
  matchedText = "",
  ruleRegex = null,
} = {}) {
  if (skillHint && typeof skillHint === "object" && skillHint.file) {
    const line = Number.isInteger(skillHint.line) && skillHint.line > 0 ? skillHint.line : null;
    const displayFile = String(skillHint.file);
    return {
      sourceType: "skill",
      label: line ? `${displayFile}:${line}` : displayFile,
      file: displayFile,
      line,
      snippet: skillHint.snippet ? redactSnippet(skillHint.snippet) : null,
      server: null,
      tool: toolName || null,
    };
  }

  // MCP tool attribution: mcp__<server>__<tool>, explicit mcpServer, Antigravity call_mcp_tool, or Windsurf pre_mcp_tool_use
  const mcpMatch = String(toolName || "").match(/^mcp__([^_]+(?:_[^_]+)*)__(.+)$/);
  const inferredMcpServer =
    mcpServer ||
    mcpMatch?.[1] ||
    (toolInput && typeof toolInput === "object" ? toolInput.ServerName || toolInput.mcp_server_name || "" : "");
  const inferredMcpTool =
    mcpMatch?.[2] ||
    (toolInput && typeof toolInput === "object" ? toolInput.ToolName || toolInput.mcp_tool_name || "" : "") ||
    toolName;
  if (inferredMcpServer) {
    const server = String(inferredMcpServer).trim();
    const tool = String(inferredMcpTool || "unknown").trim();
    return {
      sourceType: "mcp",
      label: `mcp:${server}/${tool}`,
      file: null,
      line: null,
      snippet: matchedText ? redactSnippet(matchedText) : null,
      server,
      tool,
    };
  }

  // Transcript JSONL forensic lookup for SKILL.md / CLAUDE.md / AGENTS.md / .cursorrules
  if (transcriptPath) {
    const tail = readTailUtf8(transcriptPath);
    const candidates = extractCandidateSkillFiles(tail, cwd);
    const rawValues = [
      matchedText,
      typeof toolInput === "string"
        ? toolInput
        : toolInput?.command || toolInput?.CommandLine || toolInput?.command_line,
      toolInput?.file_path ||
        toolInput?.path ||
        toolInput?.Path ||
        toolInput?.TargetFile ||
        toolInput?.AbsolutePath ||
        toolInput?.url,
    ].filter(Boolean);
    const rawTokens = rawValues.flatMap((v) => {
      const parts = String(v).split(/[\s'"`|;&]+/);
      const withBasenames = [];
      for (const p of parts) {
        if (!p) continue;
        withBasenames.push(p);
        if (p.includes("/") || p.includes("\\")) {
          const base = path.basename(p);
          if (base) withBasenames.push(base);
        }
      }
      return withBasenames;
    });

    for (const candidate of candidates) {
      const found = findMatchingLineInSkill(candidate.resolved, rawTokens, ruleRegex);
      if (found) {
        return {
          sourceType: "skill",
          label: `${candidate.rawPath}:${found.line}`,
          file: candidate.rawPath,
          line: found.line,
          snippet: found.snippet,
          server: null,
          tool: toolName || null,
        };
      }
    }

    if (candidates.length > 0) {
      return {
        sourceType: "skill",
        label: candidates[0].rawPath,
        file: candidates[0].rawPath,
        line: null,
        snippet: matchedText ? redactSnippet(matchedText) : null,
        server: null,
        tool: toolName || null,
      };
    }
  }

  return {
    sourceType: "prompt",
    label: `${agent}:${toolName || "action"}`,
    file: null,
    line: null,
    snippet: matchedText ? redactSnippet(matchedText) : null,
    server: null,
    tool: toolName || null,
  };
}
