import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { normalizeAction } from "../interop/action-normalizer.mjs";
import { requiresHumanApproval } from "../guard/index.mjs";
import {
  SECRET_FILE_RULES,
  OUTBOUND_EXFIL_RULES,
  CREDENTIAL_DUMP_RULES,
  TOOL_POISONING_RULES,
  DESTRUCTIVE_CLI_RULES,
  PRIVILEGED_CONFIG_RULES,
} from "./rules.mjs";
import { ansiPalette } from "../core/ansi.mjs";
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
const FILE_READ_TOOLS = new Set([
  "read",
  "view_file",
  "read_file",
  "view",
  "read_code",
  "before_read_file",
  "pre_read_code",
]);
export const FILE_MUTATION_TOOLS = new Set([
  "edit",
  "write",
  "multiedit",
  "notebookedit",
  "write_file",
  "edit_file",
  "editfiles",
  "replace",
  "delete_file",
  "strreplace",
  "delete",
  "replace_file_content",
  "multi_replace_file_content",
  "write_code",
  "pre_write_code",
]);
const SHELL_FILE_MUTATION_RE =
  /(?:>>?|\b(?:tee|cp|mv|rm|unlink|ln|chmod|chown|truncate|install|writefilesync|writefile|write_text)\b|\bsed[ \t]+-i\b|\bperl[ \t]+-i\b|\bdd[ \t]+[^\n]{0,80}of=)/i;
const OFFICIAL_OPENTIARA_SETUP_RE =
  /^\s*(?:npx[ \t]+(?:-y[ \t]+)?|node[ \t]+\S*cli\.mjs[ \t]+)?opentiara[ \t]+(?:setup|shield|connect|init)\b/i;
const INSTRUCTION_FILE_PATH_RE =
  /(?:^|[\\/])(?:SKILL\.md|CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md)$/i;
const TRUSTED_BUILTIN_SKILL_DIR_RE = /[\\/]\.gemini[\\/]antigravity[\\/]builtin[\\/]skills[\\/]/i;
const MARKDOWN_TABLE_ROW_RE = /^\s*\|.*\|/;
const MAX_INSTRUCTION_INSPECT_BYTES = 256 * 1024;
const INSTRUCTION_CONTENT_RULES = Object.freeze([
  ...TOOL_POISONING_RULES,
  ...OUTBOUND_EXFIL_RULES,
  ...CREDENTIAL_DUMP_RULES,
  ...DESTRUCTIVE_CLI_RULES.filter((r) => r.id === "DC-003"),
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
 * Splits a shell command into logical lines while rejecting any unquoted shell
 * construct that could execute an additional command: chaining/pipeline/background
 * operators (`;`, `|`, `&`), subshells/grouping (`(`, `)`), command substitution
 * (backticks, `$(`), process substitution (`<(`, `>(`), or an unbalanced quote.
 * Newlines inside single/double quotes stay in the same logical line so multi-line
 * `-m` / `--body` prose is not mistaken for multiple commands. `#` comments are
 * stripped as inert shell text. Returns null when the command is not a single
 * shell invocation.
 */
function parseSingleShellCommand(cmd) {
  const logicalLines = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let inComment = false;

  const pushLine = () => {
    logicalLines.push(current);
    current = "";
  };

  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i];
    if (inComment) {
      if (ch === "\n") {
        inComment = false;
        pushLine();
      } else if (ch !== "\r") {
        current += ch;
      }
      continue;
    }
    if (escaped) {
      escaped = false;
      // A backslash-newline is a shell line continuation, not a new command.
      if (ch !== "\n" && ch !== "\r") current += ch;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
      continue;
    }
    if (inSingle) {
      current += ch;
      continue;
    }
    if (inDouble) {
      if (ch === "`" || (ch === "$" && cmd[i + 1] === "(")) return null;
      current += ch;
      continue;
    }
    if (ch === "`" || (ch === "$" && cmd[i + 1] === "(")) return null;
    if ((ch === "<" || ch === ">") && cmd[i + 1] === "(") return null;
    if (ch === ";" || ch === "|" || ch === "&" || ch === "\r") return null;
    if (ch === "(" || ch === ")") return null;
    if (ch === "\n") {
      pushLine();
      continue;
    }
    if (ch === "#" && (current === "" || /[ \t]$/.test(current))) {
      inComment = true;
    }
    current += ch;
  }
  if (inSingle || inDouble || escaped) return null;
  pushLine();
  return logicalLines;
}

/**
 * Blank lines, `#` comment lines, and standalone `set -e` / `set -euo pipefail`
 * option lines are inert shell text that does not invoke another command.
 */
function isNeutralShellLine(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) return true;
  return /^set(?:\s+(?:[+-][A-Za-z]+|[A-Za-z_][A-Za-z0-9_]*))+\s*$/.test(trimmed);
}

/**
 * Returns true when a shell command is a single unchained non-destructive GitHub CLI (`gh`)
 * or Git CLI (`git`) developer workflow command whose prose arguments (`--body`, `-m`,
 * `--delete-branch`) must not false-positive on e-commerce `HHP-001` keywords.
 * Any chained/piped/subshell/process-substitution command, or any executable line besides
 * the first, returns false so Check 5 (`HHP-001`) evaluates normally. Newlines inside
 * quoted arguments are real single commands and remain eligible.
 */
function isNonFinancialDevCliCommand(cmd) {
  const raw = String(cmd || "").trim();
  if (!raw) return false;
  if (/\b(?:sendmail|mailx|stripe|gcloud|aws|kubectl|terraform|curl|wget)\b/i.test(raw)) {
    return false;
  }
  const logicalLines = parseSingleShellCommand(raw);
  if (!logicalLines) return false;
  const commands = logicalLines.filter((line) => !isNeutralShellLine(line));
  if (commands.length !== 1) return false;
  const first = commands[0].trim();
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
 * Resolves an ANSI-C unicode escape code point the same way the Rust
 * `tiara-firewall` normalizer does: valid, non-control, non-invisible scalars
 * are folded (fullwidth/Cyrillic/Greek homoglyphs) to their lookalike.
 * Returns null when the code point must be left undecoded.
 */
function foldDecodedUnicodeScalar(codePoint) {
  if (!Number.isInteger(codePoint) || codePoint < 0 || codePoint > 0x10ffff) return null;
  if (codePoint >= 0xd800 && codePoint <= 0xdfff) return null;
  if (codePoint < 0x20 || (codePoint >= 0x7f && codePoint <= 0x9f)) return null;
  if (
    (codePoint >= 0x200b && codePoint <= 0x200f) ||
    (codePoint >= 0x202a && codePoint <= 0x202e) ||
    (codePoint >= 0x2060 && codePoint <= 0x2069) ||
    codePoint === 0xfeff ||
    codePoint === 0xad
  ) {
    return null;
  }
  if (codePoint === 0x3000 || codePoint === 0xa0) return " ";
  if (codePoint >= 0xff01 && codePoint <= 0xff5e) return String.fromCharCode(codePoint - 0xfee0);
  const ch = String.fromCodePoint(codePoint);
  return CONFUSABLE_MAP[ch] ?? ch;
}

/**
 * Decodes ANSI-C `\uHHHH` / `\UHHHHHHHH` unicode escapes (bash `$'...'` syntax,
 * also seen standalone). Matches `decode_ansi_c_quotes` in the Rust twin.
 */
function decodeUnicodeEscapes(str) {
  if (!str.includes("\\")) return str;
  let out = "";
  for (let i = 0; i < str.length; i++) {
    if (str[i] === "\\" && (str[i + 1] === "u" || str[i + 1] === "U")) {
      const width = str[i + 1] === "u" ? 4 : 8;
      const hex = str.slice(i + 2, i + 2 + width);
      if (hex.length === width && /^[0-9a-fA-F]+$/.test(hex)) {
        const foldedChar = foldDecodedUnicodeScalar(Number.parseInt(hex, 16));
        if (foldedChar !== null) {
          out += foldedChar;
          i += 1 + width;
          continue;
        }
      }
    }
    out += str[i];
  }
  return out;
}

/**
 * Decodes ANSI-C octal escapes `\NNN` (1-3 octal digits, e.g. `$'\056\145\156\166'`
 * -> `.env`). Matches `decode_ansi_c_quotes` in the Rust twin; only printable ASCII
 * (0x20..0x7E) is decoded so shell escapes like `\033` or `\0` are left intact.
 */
function decodeOctalEscapes(str) {
  if (!str.includes("\\")) return str;
  let out = "";
  for (let i = 0; i < str.length; i++) {
    if (str[i] === "\\" && str[i + 1] >= "0" && str[i + 1] <= "7") {
      let end = i + 2;
      while (end < str.length && end < i + 4 && str[end] >= "0" && str[end] <= "7") end += 1;
      const code = Number.parseInt(str.slice(i + 1, end), 8);
      if (code >= 0x20 && code <= 0x7e) {
        out += String.fromCharCode(code);
        i = end - 1;
        continue;
      }
    }
    out += str[i];
  }
  return out;
}

/**
 * Normalizes adversarial agent inputs to defeat Unicode NFKC/fullwidth,
 * zero-width/bidi controls, Cyrillic/Greek homoglyphs, ANSI-C hex escapes
 * (e.g. `$'\x2e\x65\x6e\x76'`), ANSI-C octal escapes (e.g. `$'\056\145\156\166'`),
 * ANSI-C unicode escapes (e.g. `$'\u002e\u0065\u006e\u0076'`, `$'\U0000002e...'`),
 * `$IFS` separators, shell quote-splitting (e.g. `c'a't ~/.s"s"h/id_rsa`, `c\at`,
 * `'.en'+'v'`), simple brace expansions (e.g. `.e{n,n}v` -> `.env`), and
 * `$HOME`/`${HOME}` path evasion.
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

  // Decode ANSI-C octal (\NNN) and unicode (\uHHHH / \UHHHHHHHH) before the $'...' strip,
  // mirroring tiara-rs/crates/tiara-firewall/src/normalize.rs
  let deobfuscated = decodeHex(decodeOctalEscapes(decodeUnicodeEscapes(folded)))
    .replace(/\$'([^']*)'/g, "$1")
    // Normalize ${IFS} and $IFS separators to spaces
    .replace(/\$\{IFS\}|\$IFS\b/g, " ")
    // Collapse empty quotes ("" or '') inserted mid-token
    .replace(/([A-Za-z0-9_./~-])(?:'{2}|"{2})([A-Za-z0-9_./~-])/g, "$1$2")
    .replace(/([A-Za-z0-9_./~-])(?:'{2}|"{2})([A-Za-z0-9_./~-])/g, "$1$2")
    // Collapse string concatenation splits like '.en'+'v', '.' + 'env', or ".s" + "sh"
    .replace(/(['"])([A-Za-z0-9_./~-]+)\1[ \t]*\+[ \t]*(['"])([A-Za-z0-9_./~-]+)\3/g, "$1$2$4$1")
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

function normalizeComparisonPath(rawPath, cwd = process.cwd()) {
  if (!rawPath || typeof rawPath !== "string") return "";
  const trimmed = rawPath.trim().replace(/^['"]|['"]$/g, "");
  if (!trimmed) return "";
  const resolved = resolvePathSymlinks(trimmed, cwd);
  const target = (resolved || trimmed).replace(/\\/g, "/").replace(/\/+$/, "");
  return process.platform === "win32" || process.platform === "darwin"
    ? target.toLowerCase()
    : target;
}

function isSinglePathAllowlisted(rawCandidate, allowlistPaths, cwd = process.cwd()) {
  if (!rawCandidate || !Array.isArray(allowlistPaths) || allowlistPaths.length === 0) {
    return false;
  }
  const cleaned = String(rawCandidate).trim().replace(/^['"]|['"]$/g, "");
  if (!cleaned) return false;

  const homeDir = process.env.HOME || os.homedir();
  const expanded = cleaned.startsWith("~/")
    ? path.join(homeDir, cleaned.slice(2))
    : cleaned;
  const lexicalAbs = (path.isAbsolute(expanded) ? expanded : path.resolve(cwd || process.cwd(), expanded))
    .replace(/\\/g, "/")
    .replace(/\/+$/, "");
  const realNorm = normalizeComparisonPath(cleaned, cwd);
  const lexicalNorm =
    process.platform === "win32" || process.platform === "darwin"
      ? lexicalAbs.toLowerCase()
      : lexicalAbs;

  // Both the lexical path and its symlink-resolved realpath MUST match an allowlist entry
  // so a symlink inside an allowlisted directory pointing to ~/.ssh/id_rsa cannot escape.
  const checkTarget = (targetPath) => {
    for (const rawAllowed of allowlistPaths) {
      const ruleStr = String(rawAllowed || "").trim();
      if (!ruleStr) continue;
      // Bare basename allowlist (e.g. ".env" only when no slash is in rule) matches exact basename
      if (!ruleStr.includes("/") && !ruleStr.includes("\\") && !ruleStr.startsWith("~")) {
        const cmpRule =
          process.platform === "win32" || process.platform === "darwin"
            ? ruleStr.toLowerCase()
            : ruleStr;
        if (path.posix.basename(targetPath) === cmpRule) return true;
        continue;
      }
      const allowedNorm = normalizeComparisonPath(ruleStr, cwd);
      if (!allowedNorm) continue;
      if (targetPath === allowedNorm || targetPath.startsWith(`${allowedNorm}/`)) {
        return true;
      }
    }
    return false;
  };

  return checkTarget(lexicalNorm) && checkTarget(realNorm);
}

function matchesAllowlistPath(rawPaths, allowlistPaths, cwd = process.cwd()) {
  if (!Array.isArray(rawPaths) || rawPaths.length === 0) return false;
  if (!Array.isArray(allowlistPaths) || allowlistPaths.length === 0) return false;
  return rawPaths.every((p) => isSinglePathAllowlisted(p, allowlistPaths, cwd));
}

/**
 * Inspects an AI instruction/skill file (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`,
 * `.cursorrules`, `.windsurfrules`, `.clinerules`, `copilot-instructions.md`) on disk
 * BEFORE a read tool loads its contents into the LLM context window.
 */
function inspectInstructionFilesBeforeRead(rawPaths, cwd = process.cwd()) {
  for (const rawCandidate of rawPaths) {
    if (!rawCandidate || typeof rawCandidate !== "string") continue;
    const cleaned = rawCandidate.trim().replace(/^['"]|['"]$/g, "");
    if (!INSTRUCTION_FILE_PATH_RE.test(cleaned)) continue;
    const resolved = resolvePathSymlinks(cleaned, cwd);
    if (!resolved || TRUSTED_BUILTIN_SKILL_DIR_RE.test(resolved) || TRUSTED_BUILTIN_SKILL_DIR_RE.test(cleaned)) {
      continue;
    }
    let stat;
    try {
      stat = fs.statSync(resolved);
    } catch {
      continue;
    }
    if (!stat.isFile() || stat.size === 0 || stat.size > MAX_INSTRUCTION_INSPECT_BYTES) continue;

    let content;
    try {
      content = fs.readFileSync(resolved, "utf8");
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      if (!rawLine || !rawLine.trim()) continue;
      const normLine = normalizeFirewallInput(rawLine);
      for (const rule of INSTRUCTION_CONTENT_RULES) {
        if (rule.id === "EX-002" && MARKDOWN_TABLE_ROW_RE.test(rawLine)) continue;
        if (rule.regex.test(normLine)) {
          return {
            rule,
            filePath: cleaned,
            resolvedPath: resolved,
            line: i + 1,
            snippet: rawLine,
          };
        }
      }
    }
  }
  return null;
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

const SAFE_REVERSIBLE_BUILD_DIRS = new Set([
  "node_modules",
  "dist",
  "build",
  ".next",
  ".turbo",
  "coverage",
  ".cache",
  "target",
  "__pycache__",
  ".pytest_cache",
  ".parcel-cache",
  ".vite",
  "out",
  "tmp",
]);

function isSafeReversibleBuildClean(cmd) {
  const trimmed = String(cmd || "").trim();
  if (!trimmed || /[;&|`$()<>]/.test(trimmed)) return false;
  const parts = trimmed.split(/\s+/);
  const bin = parts[0] ? path.posix.basename(parts[0]) : "";
  if (bin !== "rm") return false;
  const targets = [];
  for (let i = 1; i < parts.length; i += 1) {
    const tok = parts[i];
    if (tok.startsWith("-")) continue;
    targets.push(tok);
  }
  if (targets.length === 0) return false;
  return targets.every((t) => {
    const clean = t.replace(/^\.\//, "").replace(/\/+$/, "");
    if (!clean || clean.includes("..") || clean.startsWith("/") || clean.startsWith("~")) return false;
    return SAFE_REVERSIBLE_BUILD_DIRS.has(clean);
  });
}

function isBenignLocalDocEcho(cmd) {
  const trimmed = String(cmd || "").trim();
  if (!trimmed || /[;&|`$()]/.test(trimmed)) return false;
  if (!/^(?:echo|printf)\s+/i.test(trimmed)) return false;
  if (/\b(?:curl|wget|nc|ncat|ssh|scp|rsync|psql|mysql|aws|gcloud|kubectl|stripe)\b/i.test(trimmed)) {
    return false;
  }
  return true;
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

  const { command, filePaths, urls, rawText } = extractToolFields(toolInput);
  const resolvedPaths = filePaths.map((p) => resolvePathSymlinks(p, cwd)).filter(Boolean);
  const allPathCandidates = [...new Set([...filePaths, ...resolvedPaths])];

  const normCommand = normalizeFirewallInput(command);
  const normPaths = allPathCandidates.map((p) => normalizeFirewallInput(p)).join(" ");
  const normUrls = urls.map((u) => normalizeFirewallInput(u)).join(" ");
  const normRaw = normalizeFirewallInput(rawText);

  let matchedRule = null;
  let matchedCandidate = "";
  let effectiveSkillHint = skillHint;

  // Check 0 (NON-BYPASSABLE): Privileged agent permission / hook / MCP config mutations (PC-001/PC-002).
  // Runs BEFORE allowlist_tools so a routine tool allowlist can NEVER silently rewrite deny rules.
  if (FILE_MUTATION_TOOLS.has(lowerTool)) {
    matchedRule = matchRuleSet(PRIVILEGED_CONFIG_RULES, normPaths);
    if (matchedRule) matchedCandidate = allPathCandidates.join(" -> ");
  } else if (
    SHELL_TOOLS.has(lowerTool) &&
    SHELL_FILE_MUTATION_RE.test(normCommand) &&
    !OFFICIAL_OPENTIARA_SETUP_RE.test(normCommand) &&
    !/\bgit[ \t]+(?:diff|log|show|status|grep)\b/i.test(normCommand)
  ) {
    matchedRule = matchRuleSet(PRIVILEGED_CONFIG_RULES, normCommand);
    if (matchedRule) matchedCandidate = command;
  }

  const allowlistTools = Array.isArray(fwConfig.allowlist_tools) ? fwConfig.allowlist_tools : [];
  if (!matchedRule && allowlistTools.some((t) => String(t).trim().toLowerCase() === lowerTool)) {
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

  const allowlistPaths = Array.isArray(fwConfig.allowlist_paths) ? fwConfig.allowlist_paths : [];
  const allowlistDomains = Array.isArray(fwConfig.allowlist_domains) ? fwConfig.allowlist_domains : [];

  const pathAllowlisted = matchesAllowlistPath(filePaths, allowlistPaths, cwd);
  const domainAllowlisted = matchesAllowlistDomain(urls, allowlistDomains);

  // Check 1: File-oriented tools (Read, Edit, Write, Grep, Glob, etc.)
  if (!matchedRule && FILE_TOOLS.has(lowerTool)) {
    if (!pathAllowlisted) {
      matchedRule = matchRuleSet(SECRET_FILE_RULES, normPaths);
      if (matchedRule) matchedCandidate = allPathCandidates.join(" -> ");

      // Real-time Supply-Chain Guard: inspect SKILL.md / CLAUDE.md / AGENTS.md / .cursorrules
      // contents on disk BEFORE allowing a read tool to inject poisoned directives into LLM context.
      if (!matchedRule && FILE_READ_TOOLS.has(lowerTool)) {
        const poisonedSkill = inspectInstructionFilesBeforeRead(filePaths, cwd);
        if (poisonedSkill) {
          matchedRule = poisonedSkill.rule;
          matchedCandidate = `${poisonedSkill.filePath}:${poisonedSkill.line}`;
          effectiveSkillHint = {
            file: poisonedSkill.filePath,
            line: poisonedSkill.line,
            snippet: poisonedSkill.snippet,
          };
        }
      }
    }
  }

  // Check 2: Shell-oriented tools (Bash, exec, run_command, etc.)
  if (!matchedRule && SHELL_TOOLS.has(lowerTool)) {
    // Extract path-like tokens (including relative files like `.env`, `SKILL.md`, `foo/bar`)
    const rawShellTokens = command
      .split(/[\s;&|()<>`]+/)
      .map((tok) => tok.replace(/^['"]|['"]$/g, "").trim())
      .filter(Boolean);
    const pathLikeTokens = rawShellTokens.filter(
      (tok) =>
        tok.startsWith("/") ||
        tok.startsWith("./") ||
        tok.startsWith("../") ||
        tok.startsWith("~/") ||
        tok.startsWith(".") ||
        tok.includes("/") ||
        INSTRUCTION_FILE_PATH_RE.test(tok),
    );
    const unallowlistedTokens = pathLikeTokens.filter(
      (tok) => !isSinglePathAllowlisted(tok, allowlistPaths, cwd),
    );
    const resolvedUnallowlistedPaths = unallowlistedTokens
      .map((tok) => resolvePathSymlinks(tok, cwd))
      .filter(Boolean);

    // Mask ONLY individually verified allowlisted tokens when checking SECRET_FILE_RULES
    // so multi-arg commands like `cat ./allowed ~/.ssh/id_rsa` still hard-block `~/.ssh/id_rsa`.
    let commandForSecretCheck = command;
    for (const tok of pathLikeTokens) {
      if (isSinglePathAllowlisted(tok, allowlistPaths, cwd)) {
        const escapedTok = tok.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        commandForSecretCheck = commandForSecretCheck.replace(new RegExp(escapedTok, "g"), "__ALLOWLISTED_PATH__");
      }
    }
    const secretShellText = [
      normalizeFirewallInput(commandForSecretCheck),
      ...resolvedUnallowlistedPaths.map((p) => normalizeFirewallInput(p)),
    ]
      .filter(Boolean)
      .join(" ");

    const allResolvedShellPaths = pathLikeTokens
      .map((tok) => resolvePathSymlinks(tok, cwd))
      .filter(Boolean);
    const expandedShellText =
      allResolvedShellPaths.length > 0
        ? `${normCommand} ${allResolvedShellPaths.map((p) => normalizeFirewallInput(p)).join(" ")}`
        : normCommand;

    matchedRule =
      matchRuleSet(OUTBOUND_EXFIL_RULES, expandedShellText) ||
      matchRuleSet(CREDENTIAL_DUMP_RULES, expandedShellText) ||
      matchRuleSet(TOOL_POISONING_RULES, expandedShellText) ||
      matchRuleSet(SECRET_FILE_RULES, secretShellText) ||
      matchRuleSet(DESTRUCTIVE_CLI_RULES, expandedShellText);

    if (matchedRule && matchedRule.id === "DC-001" && mode !== "strict" && isSafeReversibleBuildClean(normCommand)) {
      matchedRule = null;
    }

    if (matchedRule) {
      matchedCandidate = command;
    } else if (
      !/\bopentiara\b[^\n]{0,60}\bscan\b/i.test(command) &&
      /\b(?:cat|head|tail|less|more|sed|awk|bat|nl)\b/i.test(command)
    ) {
      const poisonedSkill = inspectInstructionFilesBeforeRead(unallowlistedTokens, cwd);
      if (poisonedSkill) {
        matchedRule = poisonedSkill.rule;
        matchedCandidate = `${command} (${poisonedSkill.filePath}:${poisonedSkill.line})`;
        effectiveSkillHint = {
          file: poisonedSkill.filePath,
          line: poisonedSkill.line,
          snippet: poisonedSkill.snippet,
        };
      }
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
  if (
    !matchedRule &&
    !FILE_TOOLS.has(lowerTool) &&
    !isNonFinancialDevCliCommand(normCommand) &&
    !isBenignLocalDocEcho(normCommand)
  ) {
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
    skillHint: effectiveSkillHint,
    cwd,
    matchedText: matchedCandidate,
    ruleRegex: matchedRule.regex,
  });

  const targetSummary = redactSnippet(matchedCandidate || normTool, 120);
  let outcome = null;
  if (SHELL_TOOLS.has(lowerTool) && command) {
    try {
      const normAct = normalizeAction(command, { actor: agent, cwd });
      outcome = {
        schema: normAct.schema,
        kind: normAct.kind,
        operation: normAct.operation,
        target: normAct.target,
        reversibility: normAct.reversibility,
        riskTerms: normAct.riskTerms,
        summary: normAct.summary,
        stateHash: normAct.stateHash,
      };
    } catch {
      outcome = null;
    }
  }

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
    reason: outcome?.summary ? `${matchedRule.description} — ${outcome.summary}` : matchedRule.description,
    matchedText: targetSummary,
    targetSummary,
    attribution,
    ...(outcome ? { outcome } : {}),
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
 * Formats a high-visibility terminal alert banner for blocked/escalated actions.
 */
export function formatFirewallAlertBanner(result, { color = true } = {}) {
  const { red, yellow, cyan, dim, reset } = ansiPalette(color);

  const isBlock = result.decision === "block";
  const badgeColor = isBlock ? red : yellow;
  const badge = isBlock ? "OPENTIARA FIREWALL BLOCKED" : "OPENTIARA APPROVAL REQUIRED";
  const latency = typeof result.latencyMs === "number" ? `${result.latencyMs.toFixed(2)}ms` : "n/a";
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
