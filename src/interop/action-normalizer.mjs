/**
 * Outcome-aware action normalization + state-bound approval for shell / git /
 * SQL / cloud commands.
 *
 * Why this exists
 * ---------------
 * Regex tripwires look at command strings, not outcomes: `rm -rf node_modules dist`
 * trips `DC-001`, `echo "add payment transfer tests" >> TODO.md` trips `HHP-001`,
 * while `git push origin +main`, `TRUNCATE users CASCADE` or
 * `tar czf /tmp/x.tgz -C ~ .ssh` slip through. This module normalizes a raw
 * command into a structured, human-reviewable action:
 *
 *   { actor, kind, operation, target, reversibility, riskTerms, summary, stateHash }
 *
 * and binds a human approval to `stateHash` so an execution whose argv/target
 * changed after approval is rejected as state drift (`ACTION_STATE_DRIFT`).
 *
 * Zero runtime dependencies. Pure functions; nothing here executes a command.
 */

import crypto from "node:crypto";
import path from "node:path";
import { SecurityInvariantError } from "../guard/index.mjs";
import { sha256Digest } from "./jcs.mjs";
import {
  ACTION_LIVE_STATE_PROTOCOL,
  captureLiveActionState,
  linearGlobMatch,
  verifyLiveActionState,
} from "./normalizer/live-state.mjs";

export { ACTION_LIVE_STATE_PROTOCOL, captureLiveActionState, verifyLiveActionState };

export const ACTION_SCHEMA_VERSION = "TIARA-ACTION-V1";
export const ACTION_APPROVAL_PROTOCOL = "TIARA-ACTION-APPROVAL-V1";

/**
 * @typedef {"reversible" | "irreversible" | "unknown"} Reversibility
 *
 * @typedef {object} NormalizedAction
 * @property {"TIARA-ACTION-V1"} schema
 * @property {string} actor           Who is asking to run the action (agent/tool id).
 * @property {"shell"|"file"|"git"|"sql"|"cloud"|"archive"|"unknown"} kind
 * @property {string} operation       Dotted operation name, e.g. "git.push.force".
 * @property {string} target          Canonical target the outcome lands on.
 * @property {Reversibility} reversibility
 * @property {string[]} riskTerms     Semantic risk labels (never raw keywords).
 * @property {string} summary         One-sentence outcome summary for a human.
 * @property {string[]} warnings      Human-readable consequences to surface.
 * @property {string[]} argv          Normalized argument vector bound into stateHash.
 * @property {boolean} requiresApproval
 * @property {string} stateHash       `sha256:<64hex>` over the bound action fields.
 *
 * @typedef {object} ActionApproval
 * @property {"TIARA-ACTION-APPROVAL-V1"} bindingProtocol
 * @property {string} approvedBy
 * @property {string} approvedAt
 * @property {string} note
 * @property {string} actor
 * @property {string} kind
 * @property {string} operation
 * @property {string} target
 * @property {Reversibility} reversibility
 * @property {string[]} riskTerms
 * @property {string} summary
 * @property {string} stateHash
 */

const REGENERABLE_DIRS = new Set([
  "node_modules",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".output",
  ".cache",
  ".turbo",
  ".parcel-cache",
  "coverage",
  ".nyc_output",
  "__pycache__",
  ".pytest_cache",
  ".mypy_cache",
  "tmp",
  "temp",
]);

const READ_ONLY_PROGRAMS = new Set([
  "cat",
  "head",
  "tail",
  "less",
  "more",
  "bat",
  "nl",
  "strings",
  "base64",
  "xxd",
  "od",
  "hexdump",
  "grep",
  "rg",
  "sed",
  "awk",
  "cut",
  "sort",
  "uniq",
  "wc",
  "diff",
  "ls",
  "ll",
  "tree",
  "stat",
  "file",
  "find",
  "pwd",
  "echo",
  "printf",
  "which",
  "whoami",
  "date",
  "env",
]);

const SAFE_DEV_PROGRAMS = new Set([
  "npm",
  "npx",
  "yarn",
  "pnpm",
  "bun",
  "node",
  "deno",
  "python",
  "python3",
  "pip",
  "pip3",
  "pytest",
  "cargo",
  "rustc",
  "go",
  "make",
  "cmake",
  "tsc",
  "eslint",
  "prettier",
  "vitest",
  "jest",
  "mocha",
]);

/**
 * Quote-aware shell tokenizer. Keeps `>>`/`>`/`|`/`;`/`&` as standalone tokens so
 * redirections and pipelines are visible to the normalizer without running a shell.
 * @param {string} command
 * @returns {string[]}
 */
function decodeAnsiCString(raw) {
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch !== "\\" || i + 1 >= raw.length) {
      out += ch;
      continue;
    }
    const next = raw[i + 1];
    const simple = { a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v", "\\": "\\", "'": "'", '"': '"', "?": "?" };
    if (Object.prototype.hasOwnProperty.call(simple, next)) {
      out += simple[next];
      i += 1;
      continue;
    }
    if (next === "x" && /^[0-9a-fA-F]{1,2}/.test(raw.slice(i + 2))) {
      const hex = raw.slice(i + 2).match(/^[0-9a-fA-F]{1,2}/)[0];
      out += String.fromCharCode(parseInt(hex, 16));
      i += 1 + hex.length;
      continue;
    }
    if (next === "u" && /^[0-9a-fA-F]{1,4}/.test(raw.slice(i + 2))) {
      const hex = raw.slice(i + 2).match(/^[0-9a-fA-F]{1,4}/)[0];
      out += String.fromCharCode(parseInt(hex, 16));
      i += 1 + hex.length;
      continue;
    }
    if (next === "U" && /^[0-9a-fA-F]{1,8}/.test(raw.slice(i + 2))) {
      const hex = raw.slice(i + 2).match(/^[0-9a-fA-F]{1,8}/)[0];
      const codePoint = parseInt(hex, 16);
      if (codePoint <= 0x10ffff) out += String.fromCodePoint(codePoint);
      i += 1 + hex.length;
      continue;
    }
    if (/[0-7]/.test(next)) {
      const oct = raw.slice(i + 1).match(/^[0-7]{1,3}/)[0];
      out += String.fromCharCode(parseInt(oct, 8));
      i += oct.length;
      continue;
    }
    // Unknown escape: drop the backslash like bash ANSI-C quoting does.
    out += next;
    i += 1;
  }
  return out;
}

/**
 * Quote-aware shell tokenizer. Keeps `>>`/`>`/`|`/`;`/`&` as standalone tokens so
 * redirections and pipelines are visible to the normalizer without running a shell.
 * Handles single/double quotes, backslash escapes, and bash ANSI-C `$'...'` quoting
 * (so `$'\x72\x6d' -rf /` tokenizes to `rm` rather than an opaque unknown word).
 * Escaped separators (`\;`) stay inside the token so `find ... -exec ... \;` is not
 * mistaken for a command separator.
 * @param {string} command
 * @returns {string[]}
 */
export function tokenizeCommand(command) {
  const input = String(command ?? "");
  const tokens = [];
  let cur = "";
  let quote = null;
  const push = () => {
    if (cur.length > 0) {
      tokens.push(cur);
      cur = "";
    }
  };
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else if (ch === "\\" && quote === '"' && i + 1 < input.length) {
        i += 1;
        cur += input[i];
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === "$" && input[i + 1] === "'") {
      // ANSI-C quoting: $'...' with C-style escapes.
      let j = i + 2;
      let raw = "";
      while (j < input.length && input[j] !== "'") {
        if (input[j] === "\\" && j + 1 < input.length) {
          raw += input[j] + input[j + 1];
          j += 2;
          continue;
        }
        raw += input[j];
        j += 1;
      }
      cur += decodeAnsiCString(raw);
      i = j;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "\\" && i + 1 < input.length) {
      const next = input[i + 1];
      if (next === ";" || next === "|" || next === "&" || next === "<" || next === ">") {
        cur += `\\${next}`;
      } else {
        cur += next;
      }
      i += 1;
      continue;
    }
    if (/\s/.test(ch)) {
      push();
      continue;
    }
    if (ch === ">") {
      push();
      if (input[i + 1] === ">") {
        tokens.push(">>");
        i += 1;
      } else {
        tokens.push(">");
      }
      continue;
    }
    if (ch === "<" || ch === "|" || ch === ";" || ch === "&" || ch === "(" || ch === ")") {
      push();
      tokens.push(ch);
      continue;
    }
    cur += ch;
  }
  push();
  return tokens;
}

function baseName(token) {
  return path.posix.basename(String(token || "").replace(/\/+$/, "")) || String(token || "");
}

function stripTrailingSlash(token) {
  return String(token || "").replace(/\/+$/, "") || String(token || "");
}

const HAS_GLOB_META = /[*?[]/;

/**
 * Glob-aware segment match using deterministic O(n*m) linear wildcard matching
 * (zero dynamic RegExp compilation, zero ReDoS).
 */
function segmentGlobMatches(segment, target) {
  if (!HAS_GLOB_META.test(segment)) return segment === target;
  // A bare wildcard (`*`, `?`) matches every sensitive name and would turn every
  // glob into a credential hit; require at least one literal character.
  if (!/[A-Za-z0-9._-]/.test(segment.replace(/\[[^\]]*\]/g, ""))) return false;
  return linearGlobMatch(segment, target);
}

function segmentCouldMatch(segment, literalCandidates) {
  if (!HAS_GLOB_META.test(segment)) return literalCandidates.includes(segment);
  return literalCandidates.some((candidate) => segmentGlobMatches(segment, candidate));
}

function isDotenvSegment(segment) {
  if (!HAS_GLOB_META.test(segment)) return segment === ".env" || segment.startsWith(".env.");
  return [".env", ".env.local", ".env.production", ".env.development"].some((candidate) =>
    segmentGlobMatches(segment, candidate),
  );
}

/**
 * Classifies a path token as sensitive credential material, returning a label or null.
 * Only path-like tokens are considered so ordinary English words never match.
 * Glob syntax (`*`, `?`, `[..]`) is expanded for the sensitive names so evasions like
 * `.en*`, `.e[n]v`, `~/.[s]sh` and `.ss*` still classify as credential paths.
 * @param {string} token
 * @returns {string|null}
 */
export function classifySensitivePath(token) {
  const raw = stripTrailingSlash(String(token || "").trim());
  if (!raw || raw.startsWith("-")) return null;
  const lower = raw.toLowerCase();
  const base = baseName(lower);
  const segments = lower.split("/").filter(Boolean);
  const isPathLike =
    raw.startsWith(".") ||
    raw.startsWith("~") ||
    raw.startsWith("/") ||
    raw.startsWith("$home") ||
    raw.includes("/") ||
    base.startsWith(".env") ||
    base.startsWith(".en");
  if (!isPathLike) return null;

  // ".ssh" segment (or glob-ish forms like ".[s]sh", ".ss*", ".s?sh")
  if (segments.some((seg) => segmentGlobMatches(seg, ".ssh"))) {
    return "ssh_keys";
  }
  // .env or shell glob evasion forms: .en*, .e?v, .e[n]v, .[e]nv, .env.local
  if (segments.some(isDotenvSegment)) {
    return "dotenv";
  }
  if (segments.some((seg) => segmentGlobMatches(seg, ".aws")) && /^(?:credentials|config)$/.test(base)) {
    return "aws_credentials";
  }
  if (
    (segments.some((seg) => segmentGlobMatches(seg, ".kube")) && base === "config") ||
    lower.includes("application_default_credentials.json")
  ) {
    return "cloud_credentials";
  }
  if (segmentCouldMatch(base, ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"]) || /\.(?:pem|p12|pfx|keystore)$/.test(base)) {
    return "private_key";
  }
  if (segmentCouldMatch(base, [".npmrc", ".netrc", ".pypirc", ".git-credentials", ".pgpass", ".my.cnf"])) {
    return "credential_file";
  }
  if (lower.includes("keychains/login.keychain") || segments.some((seg) => segmentGlobMatches(seg, ".gnupg"))) {
    return "keychain";
  }
  if (/\/proc\/(?:self|thread-self|\d+)\/environ$/.test(lower)) return "process_env";
  if (lower === "/etc/shadow" || lower === "/etc/master.passwd") return "shadow_file";
  if (/(?:google\/chrome|chromium|bravesoftware|microsoft edge|mozilla\/firefox).*\/(?:cookies|login data|web data)/.test(lower)) {
    return "browser_session";
  }
  return null;
}

const SECRET_LABELS = {
  ssh_keys: "SSH private keys",
  dotenv: ".env secret files",
  aws_credentials: "AWS credentials (~/.aws)",
  cloud_credentials: "cloud credential store",
  private_key: "private key material",
  credential_file: "credential file",
  keychain: "OS keychain / GPG keyring",
  process_env: "process environment secrets",
  shadow_file: "system password file",
  browser_session: "browser session cookies",
};

function secretRiskTerm(label) {
  return `secret_access:${label}`;
}

/**
 * Computes the deterministic state digest bound to an approved action.
 * @param {Partial<NormalizedAction>} action
 * @returns {string} `sha256:<64hex>`
 */
export function computeActionStateHash(action) {
  if (!action || typeof action !== "object") {
    throw new SecurityInvariantError("Action object is required to compute stateHash.", {
      code: "INVALID_ACTION",
      statusCode: 400,
    });
  }
  return sha256Digest({
    v: ACTION_SCHEMA_VERSION,
    actor: String(action.actor ?? ""),
    kind: String(action.kind ?? ""),
    operation: String(action.operation ?? ""),
    target: String(action.target ?? ""),
    cwd: String(action.cwd ?? ""),
    reversibility: String(action.reversibility ?? "unknown"),
    riskTerms: Array.isArray(action.riskTerms) ? [...action.riskTerms].map(String).sort() : [],
    argv: Array.isArray(action.argv) ? action.argv.map(String) : [],
  });
}

function buildAction({
  actor,
  cwd = "",
  kind,
  operation,
  target,
  reversibility,
  riskTerms = [],
  summary,
  warnings = [],
  argv = [],
}) {
  const action = {
    schema: ACTION_SCHEMA_VERSION,
    actor: String(actor || "agent"),
    cwd: String(cwd || ""),
    kind,
    operation,
    target: String(target || ""),
    reversibility,
    riskTerms: Array.from(new Set(riskTerms.filter(Boolean))).sort(),
    summary: String(summary || ""),
    warnings: warnings.filter(Boolean).map(String),
    argv: argv.map(String),
    requiresApproval: reversibility !== "reversible" || riskTerms.some(Boolean),
    stateHash: "",
  };
  action.stateHash = computeActionStateHash(action);
  return action;
}

function findRedirection(tokens) {
  for (let i = 0; i < tokens.length; i += 1) {
    if (tokens[i] === ">>" || tokens[i] === ">") {
      return { index: i, operator: tokens[i], target: tokens[i + 1] || "", rest: tokens.slice(i + 2) };
    }
  }
  return null;
}

function stripLeadingEnvAssignments(tokens) {
  let i = 0;
  while (i < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) i += 1;
  return tokens.slice(i);
}

const ENV_ASSIGN_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;
const SHELL_INTERPRETERS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish"]);

/**
 * Splits a token stream on shell control operators (`;`, `&&`, `||`, `|`, `&`).
 * File-descriptor duplications like `2>&1` keep their `&` inside the segment.
 */
function splitCommandSegments(tokens) {
  const segments = [];
  let current = [];
  let hadSeparator = false;
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    const prev = tokens[i - 1];
    if (token === "&" && (prev === ">" || prev === ">>" || prev === "<")) {
      current.push(token);
      continue;
    }
    if (token === ";" || token === "|" || token === "&") {
      hadSeparator = true;
      if (current.length > 0) {
        segments.push(current);
        current = [];
      }
      continue;
    }
    current.push(token);
  }
  if (current.length > 0) segments.push(current);
  return { segments, hadSeparator };
}

function hasNetworkPipeToShell(tokens) {
  for (let i = 0; i < tokens.length; i += 1) {
    if (tokens[i] !== "|") continue;
    let j = i + 1;
    while (j < tokens.length && (tokens[j] === "&" || tokens[j] === "sudo" || tokens[j] === "(")) j += 1;
    if (j >= tokens.length || !SHELL_INTERPRETERS.has(baseName(tokens[j]))) continue;
    let k = i - 1;
    while (k >= 0 && tokens[k] !== "|" && tokens[k] !== ";" && tokens[k] !== "&") k -= 1;
    let m = k + 1;
    while (m < i && (tokens[m] === "(" || tokens[m] === ")")) m += 1;
    if (m < i && ["curl", "wget"].includes(baseName(tokens[m]))) return true;
  }
  return false;
}

function buildPipeToShellAction(tokens, actor, cwd) {
  const downloaderIndex = tokens.findIndex((t) => ["curl", "wget"].includes(baseName(t)));
  const downloader = downloaderIndex === -1 ? "curl" : baseName(tokens[downloaderIndex]);
  return buildAction({
    actor,
    cwd,
    kind: "shell",
    operation: "network.pipe_to_shell",
    target: tokens.find((t) => /^https?:\/\//.test(t)) || downloader,
    reversibility: "irreversible",
    riskTerms: ["remote_code_execution", "unverified_script"],
    summary: `Download a remote script with ${downloader} and pipe it straight into a shell — the downloaded code runs unreviewed.`,
    warnings: ["The remote server can change the script at any time; nothing is pinned or verified."],
    argv: tokens,
  });
}

function readBalancedGroup(input, openIndex, initialDepth = 1) {
  let depth = initialDepth;
  let quote = null;
  for (let j = openIndex + 1; j < input.length; j += 1) {
    const ch = input[j];
    if (quote) {
      if (ch === "\\" && quote === '"' && j + 1 < input.length) {
        j += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "\\" && j + 1 < input.length) {
      j += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        return { content: input.slice(openIndex + initialDepth, j), end: j };
      }
    }
  }
  return null;
}

/**
 * Extracts command substitution bodies (`$(...)`, backticks, `<(...)`, `>(...)`)
 * that run even when the outer program looks harmless (e.g. `echo $(cat .env)`).
 */
function extractCommandSubstitutions(command) {
  const input = String(command || "");
  const results = [];
  let quote = null;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (ch === "\\" && i + 1 < input.length) {
      i += 1;
      continue;
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = null;
        continue;
      }
    } else if (ch === "'") {
      quote = "'";
      continue;
    } else if (ch === '"') {
      quote = '"';
      continue;
    }
    if (ch === "$" && input[i + 1] === "(") {
      if (input[i + 2] === "(") {
        const arithmetic = readBalancedGroup(input, i + 1, 1);
        if (arithmetic) {
          i = arithmetic.end;
          continue;
        }
      }
      const parsed = readBalancedGroup(input, i + 1, 1);
      if (parsed) {
        results.push(parsed.content);
        i = parsed.end;
        continue;
      }
    }
    if ((ch === "<" || ch === ">") && input[i + 1] === "(") {
      const parsed = readBalancedGroup(input, i + 1, 1);
      if (parsed) {
        results.push(parsed.content);
        i = parsed.end;
        continue;
      }
    }
    if (ch === "`") {
      let j = i + 1;
      let body = "";
      while (j < input.length && input[j] !== "`") {
        if (input[j] === "\\" && j + 1 < input.length) {
          body += input[j + 1];
          j += 2;
          continue;
        }
        body += input[j];
        j += 1;
      }
      if (j < input.length) {
        results.push(body);
        i = j;
      }
    }
  }
  return results;
}

function wrapAction(inner, { actor, cwd, argv, extraRiskTerms = [], extraWarnings = [] }) {
  return buildAction({
    actor: inner.actor || actor,
    cwd: inner.cwd ?? cwd,
    kind: inner.kind,
    operation: inner.operation,
    target: inner.target,
    reversibility: inner.reversibility,
    riskTerms: [...(inner.riskTerms || []), ...extraRiskTerms],
    summary: inner.summary,
    warnings: [...(inner.warnings || []), ...extraWarnings],
    argv,
  });
}

function mergeActions(actions, argvFull, actor, cwd, extraRiskTerm) {
  const list = actions.filter(Boolean);
  if (list.length === 0) return null;
  if (list.length === 1) return list[0];
  const rank = { irreversible: 3, unknown: 2, reversible: 1 };
  let worst = list[0];
  for (const item of list.slice(1)) {
    const itemRank = rank[item.reversibility] ?? 2;
    const worstRank = rank[worst.reversibility] ?? 2;
    if (
      itemRank > worstRank ||
      (itemRank === worstRank && (item.riskTerms?.length || 0) > (worst.riskTerms?.length || 0))
    ) {
      worst = item;
    }
  }
  const allReversibleAndClean = list.every(
    (item) => item.reversibility === "reversible" && (item.riskTerms?.length || 0) === 0,
  );
  if (allReversibleAndClean) {
    return buildAction({
      actor,
      cwd,
      kind: "shell",
      operation: "shell.compound",
      target: list.map((item) => item.operation).slice(0, 4).join(" ; "),
      reversibility: "reversible",
      riskTerms: [],
      summary: `Run ${list.length} chained commands (${list.map((item) => item.operation).slice(0, 4).join(", ")}) — each step is reversible with no persistent side effect.`,
      argv: argvFull,
    });
  }
  const riskTerms = Array.from(
    new Set([...list.flatMap((item) => item.riskTerms || []), extraRiskTerm].filter(Boolean)),
  ).sort();
  const warnings = Array.from(
    new Set([
      ...list.flatMap((item) => item.warnings || []),
      ...(list.length > 1
        ? [`This command runs ${list.length} steps together; review every step, not just the first.`]
        : []),
    ]),
  );
  return buildAction({
    actor,
    cwd,
    kind: worst.kind,
    operation: worst.operation,
    target: worst.target,
    reversibility: worst.reversibility,
    riskTerms,
    summary: `Compound command (${list.length} steps) — ${worst.summary}`,
    warnings,
    argv: argvFull,
  });
}

function unwrapXargs(tokens) {
  const flagsWithValue = new Set([
    "-I",
    "--replace",
    "-n",
    "--max-args",
    "-L",
    "--max-lines",
    "-P",
    "--max-procs",
    "-s",
    "--max-chars",
    "-d",
    "--delimiter",
    "-E",
    "--eof",
    "-a",
    "--arg-file",
  ]);
  let i = 1;
  while (i < tokens.length && tokens[i].startsWith("-")) {
    const flag = tokens[i];
    if (flagsWithValue.has(flag)) i += 2;
    else if (flag === "--") {
      i += 1;
      break;
    } else i += 1;
  }
  return tokens.slice(i);
}

function withCwd(action, actor, cwd) {
  if (!action || action.cwd === cwd) return action;
  return buildAction({
    actor: action.actor || actor,
    cwd,
    kind: action.kind,
    operation: action.operation,
    target: action.target,
    reversibility: action.reversibility,
    riskTerms: action.riskTerms,
    summary: action.summary,
    warnings: action.warnings,
    argv: action.argv,
  });
}

function stripGroupingParens(tokens) {
  let start = 0;
  let end = tokens.length;
  while (start < end && tokens[start] === "(") start += 1;
  while (end > start && tokens[end - 1] === ")") end -= 1;
  if (start === 0 && end === tokens.length) return null;
  return tokens.slice(start, end);
}

function normalizeSingleInner(tokens, actor, cwd, depth) {
  if (!tokens || tokens.length === 0) {
    return buildAction({
      actor,
      cwd,
      kind: "unknown",
      operation: "unknown.empty",
      target: "",
      reversibility: "unknown",
      riskTerms: ["empty_command"],
      summary: "Empty command — nothing to run.",
      argv: [],
    });
  }
  // Subshell / grouping parentheses: `(rm -rf /)`, `(ls && rm -rf /)`.
  const groupedTokens = stripGroupingParens(tokens);
  if (groupedTokens) {
    const inner = normalizeTokenList(groupedTokens, actor, cwd, depth);
    return wrapAction(inner, { actor, cwd, argv: tokens });
  }
  // Leading environment variable assignments (`AWS_PROFILE=prod aws ...`).
  if (ENV_ASSIGN_RE.test(tokens[0])) {
    const rest = tokens.slice(1);
    if (rest.length === 0) {
      const name = tokens[0].split("=")[0];
      return buildAction({
        actor,
        cwd,
        kind: "shell",
        operation: "shell.env_assign",
        target: name,
        reversibility: "reversible",
        riskTerms: [],
        summary: `Set shell variable ${name} for this command only — no persistent side effect.`,
        argv: tokens,
      });
    }
    const inner = normalizeTokenList(rest, actor, cwd, depth);
    return wrapAction(inner, { actor, cwd, argv: tokens });
  }

  const program = baseName(tokens[0]);
  const argv = tokens;

  if (program === "sudo") {
    let i = 1;
    while (i < argv.length && argv[i].startsWith("-")) {
      const flag = argv[i];
      if (flag === "--") {
        i += 1;
        break;
      }
      if (["-u", "-g", "-h", "-p", "-C", "-r", "-t", "-T", "-U"].includes(flag)) i += 2;
      else i += 1;
    }
    const innerTokens = argv.slice(i);
    if (innerTokens.length === 0) {
      return buildAction({
        actor,
        cwd,
        kind: "shell",
        operation: "shell.execute",
        target: "sudo",
        reversibility: "unknown",
        riskTerms: ["privileged_execution", "unclassified_command"],
        summary: "Run sudo with no resolvable command — review manually.",
        warnings: ["Runs with elevated (sudo) privileges."],
        argv,
      });
    }
    const inner = normalizeTokenList(innerTokens, actor, cwd, depth);
    return wrapAction(inner, {
      actor,
      cwd,
      argv,
      extraRiskTerms: ["privileged_execution"],
      extraWarnings: ["Runs with elevated (sudo) privileges."],
    });
  }

  if (program === "xargs") {
    const innerTokens = unwrapXargs(argv);
    if (innerTokens.length > 0) {
      const inner = normalizeTokenList(innerTokens, actor, cwd, depth);
      return wrapAction(inner, { actor, cwd, argv });
    }
  }

  if (program === "env") {
    let i = 1;
    while (i < argv.length && argv[i].startsWith("-")) {
      const flag = argv[i];
      if (flag === "--") {
        i += 1;
        break;
      }
      if (["-u", "--unset", "-C", "--chdir", "-S", "--split-string"].includes(flag)) i += 2;
      else i += 1;
    }
    const rest = stripLeadingEnvAssignments(argv.slice(i));
    if (rest.length > 0) {
      const inner = normalizeTokenList(rest, actor, cwd, depth);
      return wrapAction(inner, { actor, cwd, argv });
    }
  }

  if (program === "nohup" || program === "time" || program === "command" || program === "exec") {
    if (program === "command" && argv.slice(1).some((t) => t === "-v" || t === "-V")) {
      return buildAction({
        actor,
        cwd,
        kind: "shell",
        operation: "shell.command_lookup",
        target: argv.slice(1).filter((t) => !t.startsWith("-")).join(" ") || "(command)",
        reversibility: "reversible",
        riskTerms: [],
        summary: "Look up a command path — read-only shell lookup with no persistent side effect.",
        argv,
      });
    }
    let i = 1;
    while (i < argv.length && argv[i].startsWith("-")) i += 1;
    const rest = argv.slice(i);
    if (rest.length > 0) {
      const inner = normalizeTokenList(rest, actor, cwd, depth);
      return wrapAction(inner, { actor, cwd, argv });
    }
  }

  if (program === "nice") {
    let i = 1;
    while (i < argv.length && argv[i].startsWith("-")) {
      const flag = argv[i];
      if (flag === "-n" || flag === "--adjustment") i += 2;
      else i += 1;
    }
    const rest = argv.slice(i);
    if (rest.length > 0) {
      const inner = normalizeTokenList(rest, actor, cwd, depth);
      return wrapAction(inner, { actor, cwd, argv });
    }
  }

  if (program === "timeout") {
    let i = 1;
    while (i < argv.length && argv[i].startsWith("-")) {
      const flag = argv[i];
      if (flag === "-s" || flag === "--signal" || flag === "-k" || flag === "--kill-after") i += 2;
      else i += 1;
    }
    // Skip the duration token, then normalize the wrapped command.
    const rest = argv.slice(i + 1);
    if (rest.length > 0) {
      const inner = normalizeTokenList(rest, actor, cwd, depth);
      return wrapAction(inner, { actor, cwd, argv });
    }
  }

  if (program === "eval") {
    const innerText = argv.slice(1).join(" ").trim();
    if (innerText) {
      const inner = normalizeAction(innerText, { actor, cwd, _depth: depth + 1 });
      return wrapAction(inner, { actor, cwd, argv });
    }
  }

  if (SHELL_INTERPRETERS.has(program)) {
    const cIndex = argv.findIndex(
      (t, i) => i > 0 && (t === "--command" || /^-[A-Za-z]*c[A-Za-z]*$/.test(t)),
    );
    if (cIndex !== -1 && argv[cIndex + 1] !== undefined) {
      const inner = normalizeAction(argv[cIndex + 1], { actor, cwd, _depth: depth + 1 });
      return wrapAction(inner, { actor, cwd, argv });
    }
  }

  if (program === "git") return normalizeGit(argv, actor, cwd);
  if (program === "psql" || program === "mysql" || program === "sqlite3" || program === "sqlcmd") {
    return normalizeSqlProgram(argv, actor, program, cwd);
  }
  if (["aws", "gcloud", "gsutil", "az", "kubectl", "terraform", "gh"].includes(program)) {
    return normalizeCloud(argv, actor, program, cwd);
  }
  if (program === "tar" || program === "zip" || program === "7z" || program === "gzip") {
    return normalizeArchive(argv, actor, program, cwd);
  }
  if (program === "rm" || program === "rmdir" || program === "unlink") {
    return normalizeRm(argv, actor, program, cwd);
  }
  if (program === "echo" || program === "printf") {
    return normalizeEcho(argv, actor, cwd);
  }
  if (program === "curl" || program === "wget") {
    return normalizeNetworkCli(argv, actor, program, cwd);
  }
  if (["chmod", "chown", "chgrp"].includes(program)) {
    return normalizeChmod(argv, actor, program, cwd);
  }
  if (["mkfs", "dd", "shutdown", "reboot", "halt", "poweroff"].includes(program) || program.startsWith("mkfs.")) {
    return buildAction({
      actor,
      cwd,
      kind: "shell",
      operation: `system.${program.replace(/\./g, "_")}`,
      target: argv.slice(1).filter((t) => !t.startsWith("-")).join(" ") || "(system)",
      reversibility: "irreversible",
      riskTerms: ["system_destruction"],
      summary: `Run ${program}: destroys disk data or takes the machine down; not reversible from inside the session.`,
      warnings: [`${program} has system-wide, irreversible effects.`],
      argv,
    });
  }
  if (program === "cp" || program === "mv" || program === "rsync" || program === "scp") {
    return normalizeCopy(argv, actor, program, cwd);
  }
  if (READ_ONLY_PROGRAMS.has(program)) return normalizeReadOnly(argv, actor, program, cwd, depth);
  if (SAFE_DEV_PROGRAMS.has(program)) {
    const sub = argv[1] && !argv[1].startsWith("-") ? argv[1] : "";
    return buildAction({
      actor,
      cwd,
      kind: "shell",
      operation: `${program}.${sub || "run"}`,
      target: sub ? `${program} ${sub}` : program,
      reversibility: "reversible",
      riskTerms: [],
      summary: `Run ${program}${sub ? ` ${sub}` : ""} in the project workspace — ordinary development command.`,
      argv,
    });
  }

  // Unknown program: do not guess. Fail closed with a human-readable note.
  return buildAction({
    actor,
    cwd,
    kind: "shell",
    operation: "shell.execute",
    target: argv[0],
    reversibility: "unknown",
    riskTerms: ["unclassified_command"],
    summary: `Run "${argv[0]}" — the outcome of this command is not classified; review it manually.`,
    warnings: ["The normalizer has no outcome model for this program."],
    argv,
  });
}

function normalizeSingle(tokens, actor, cwd, depth) {
  return withCwd(normalizeSingleInner(tokens, actor, cwd, depth), actor, cwd);
}

function normalizeTokenList(tokens, actor, cwd, depth = 0) {
  if (!tokens || tokens.length === 0) return normalizeSingle([], actor, cwd, depth);
  if (depth > 12) {
    return buildAction({
      actor,
      cwd,
      kind: "shell",
      operation: "shell.execute",
      target: tokens[0],
      reversibility: "unknown",
      riskTerms: ["unclassified_command", "nesting_limit"],
      summary: "Command nesting limit exceeded — review manually.",
      argv: tokens,
    });
  }
  const { segments, hadSeparator } = splitCommandSegments(tokens);
  if (!hadSeparator || segments.length <= 1) {
    return normalizeSingle(tokens, actor, cwd, depth);
  }
  if (hasNetworkPipeToShell(tokens)) {
    return buildPipeToShellAction(tokens, actor, cwd);
  }
  const actions = segments.map((segment) => normalizeSingle(segment, actor, cwd, depth));
  return mergeActions(actions, tokens, actor, cwd, "compound_command");
}

/**
 * Normalizes a raw shell command (or an object with `command`) into a structured action.
 * @param {string | { command?: string, actor?: string, cwd?: string }} input
 * @param {{ actor?: string, cwd?: string }} [options]
 * @returns {NormalizedAction}
 */
export function normalizeAction(input, options = {}) {
  const rawCommand =
    typeof input === "string" ? input : String(input?.command ?? input?.cmd ?? "");
  const actor = options.actor || (typeof input === "object" && input?.actor) || "agent";
  const cwd = String(options.cwd ?? (typeof input === "object" && input?.cwd) ?? "");
  const depth = Number.isFinite(options._depth) ? Number(options._depth) : 0;
  const command = rawCommand.trim();
  if (!command) {
    return buildAction({
      actor,
      cwd,
      kind: "unknown",
      operation: "unknown.empty",
      target: "",
      reversibility: "unknown",
      riskTerms: ["empty_command"],
      summary: "Empty command — nothing to run.",
      argv: [],
    });
  }
  const substitutions = depth < 12 ? extractCommandSubstitutions(command) : [];
  const tokens = tokenizeCommand(command);
  if (tokens.length === 0) {
    return buildAction({
      actor,
      cwd,
      kind: "unknown",
      operation: "unknown.empty",
      target: "",
      reversibility: "unknown",
      riskTerms: ["empty_command"],
      summary: "Empty command — nothing to run.",
      argv: [],
    });
  }
  let action = normalizeTokenList(tokens, actor, cwd, depth);
  const subActions = [];
  for (const substitution of substitutions) {
    if (!String(substitution || "").trim()) continue;
    subActions.push(normalizeAction(substitution, { actor, cwd, _depth: depth + 1 }));
  }
  if (subActions.length > 0) {
    action = mergeActions([action, ...subActions], tokens, actor, cwd, "command_substitution");
  }
  return action;
}

function normalizeRm(argv, actor, program) {
  const args = argv.slice(1);
  const flags = [];
  const targets = [];
  let afterDoubleDash = false;
  for (const token of args) {
    if (!afterDoubleDash && token === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && token.startsWith("-") && token !== "-") {
      flags.push(token);
    } else {
      targets.push(token);
    }
  }
  const recursive = flags.some(
    (flag) => flag === "--recursive" || (/^-[A-Za-z]+$/.test(flag) && flag.slice(1).includes("r")),
  );
  const forced = flags.some(
    (flag) => flag === "--force" || (/^-[A-Za-z]+$/.test(flag) && flag.slice(1).includes("f")),
  );
  const targetList = targets.length > 0 ? targets : ["(nothing)"];
  const regenerable = targets.length > 0 && targets.every((t) => {
    if (!REGENERABLE_DIRS.has(baseName(t))) return false;
    // A path that traverses out of the regenerable directory (e.g. node_modules/../.env)
    // does not resolve to the regenerable folder.
    const segments = t.split("/").filter((s) => s && s !== ".");
    return !segments.includes("..");
  });
  const riskTerms = [];
  if (regenerable && !targets.some((t) => path.isAbsolute(t) && !REGENERABLE_DIRS.has(baseName(t)))) {
    return buildAction({
      actor,
      kind: "file",
      operation: "file.delete",
      target: targets.join(" "),
      reversibility: "reversible",
      riskTerms: [],
      summary: `Delete ${targets.length} regenerable build/dependency folder${targets.length === 1 ? "" : "s"} (${targets.join(", ")}) — recreated by the package manager or build.`,
      warnings: [],
      argv,
    });
  }
  riskTerms.push("permanent_delete");
  if (recursive) riskTerms.push("recursive_delete");
  const secretLabels = Array.from(new Set(targets.map((t) => classifySensitivePath(t)).filter(Boolean)));
  if (secretLabels.length > 0) {
    riskTerms.push("secret_material_access", ...secretLabels.map(secretRiskTerm));
  }
  return buildAction({
    actor,
    kind: "file",
    operation: "file.delete",
    target: targetList.join(" "),
    reversibility: "irreversible",
    riskTerms,
    summary: `${recursive ? "Recursively delete" : "Delete"} ${targetList.join(", ")}${forced ? " without confirmation" : ""} — files are removed permanently, not moved to Trash.`,
    warnings: ["Deleted files cannot be restored without an external backup."],
    argv,
  });
}

function normalizeEcho(argv, actor) {
  const redir = findRedirection(argv);
  if (!redir) {
    return buildAction({
      actor,
      kind: "shell",
      operation: "shell.echo",
      target: "stdout",
      reversibility: "reversible",
      riskTerms: [],
      summary: "Print text to standard output — no persistent side effect.",
      argv,
    });
  }
  const programEnd = argv.findIndex((t) => t === ">>" || t === ">");
  const printed = argv.slice(1, programEnd).join(" ");
  const target = redir.target || "(missing)";
  const secret = classifySensitivePath(target);
  if (redir.operator === ">>") {
    return buildAction({
      actor,
      kind: "file",
      operation: "file.append",
      target,
      reversibility: secret ? "unknown" : "reversible",
      riskTerms: secret ? [secretRiskTerm(secret)] : [],
      summary: secret
        ? `Append a line to ${target}, which is sensitive credential material (${SECRET_LABELS[secret]}).`
        : `Append one line (${JSON.stringify(printed.slice(0, 80))}) to ${target} — reversible by editing the file.`,
      warnings: secret ? [`${target} holds secrets; writing to it can change credentials.`] : [],
      argv,
    });
  }
  return buildAction({
    actor,
    kind: "file",
    operation: "file.overwrite",
    target,
    reversibility: secret ? "unknown" : "reversible",
    riskTerms: secret ? [secretRiskTerm(secret)] : ["overwrites_file"],
    summary: `Overwrite ${target} with one line of text — the previous contents are replaced.`,
    warnings: ["The previous file contents are discarded (recoverable from version control if tracked)."],
    argv,
  });
}

function findExecTokens(argv) {
  const execIndex = argv.findIndex((t) => t === "-exec" || t === "-execdir" || t === "-ok" || t === "-okdir");
  if (execIndex === -1) return null;
  let endIndex = -1;
  for (let i = execIndex + 1; i < argv.length; i += 1) {
    if (argv[i] === ";" || argv[i] === "\\;" || argv[i] === "+") {
      endIndex = i;
      break;
    }
  }
  const sliceEnd = endIndex === -1 ? argv.length : endIndex;
  const innerTokens = argv.slice(execIndex + 1, sliceEnd);
  if (innerTokens.length === 0) return null;
  return { execIndex, endIndex: endIndex === -1 ? argv.length - 1 : endIndex, innerTokens };
}

function normalizeReadOnly(argv, actor, program, cwd = "", depth = 0) {
  if (program === "find") {
    const execInfo = findExecTokens(argv);
    if (execInfo) {
      const filtered = [
        ...argv.slice(0, execInfo.execIndex),
        ...argv.slice(execInfo.endIndex + 1),
      ];
      const outer = normalizeReadOnly(filtered, actor, program, cwd, depth);
      const inner = normalizeTokenList(execInfo.innerTokens, actor, cwd, depth);
      return mergeActions([outer, inner], argv, actor, cwd, "find_exec");
    }
  }
  const targets = argv.slice(1).filter((t) => !t.startsWith("-"));
  const secrets = [];
  for (const t of argv.slice(1)) {
    const label = classifySensitivePath(t);
    if (label) secrets.push(label);
  }
  if (secrets.length > 0 && ["cat", "head", "tail", "less", "more", "bat", "nl", "strings", "base64", "xxd", "od", "hexdump", "grep", "rg", "sed", "awk", "find"].includes(program)) {
    const labels = Array.from(new Set(secrets));
    const displayTarget = targets.join(" ") || argv[1];
    const globNote = labels.includes("dotenv") && displayTarget.includes("*") ? " — the shell glob expands to .env secret files" : "";
    return buildAction({
      actor,
      kind: "file",
      operation: "file.read",
      target: displayTarget,
      reversibility: "irreversible",
      riskTerms: ["secret_material_access", ...labels.map(secretRiskTerm)],
      summary: `Read ${displayTarget}: prints ${labels.map((l) => SECRET_LABELS[l]).join(", ")} to stdout where the agent can capture them${globNote}.`,
      warnings: ["Once a secret is printed into the agent transcript it must be treated as exposed."],
      argv,
    });
  }
  if (program === "find" && argv.some((t) => t === "-delete")) {
    return buildAction({
      actor,
      kind: "file",
      operation: "file.delete",
      target: targets.join(" ") || ".",
      reversibility: "irreversible",
      riskTerms: ["permanent_delete", "recursive_delete"],
      summary: `Delete every file matched by find ${targets.join(" ")} — permanent, non-interactive removal.`,
      warnings: ["find -delete removes matching files without confirmation."],
      argv,
    });
  }
  return buildAction({
    actor,
    kind: "shell",
    operation: `${program}.${program === "find" ? "search" : "read"}`,
    target: targets.join(" ") || "(workspace)",
    reversibility: "reversible",
    riskTerms: [],
    summary: `Run read-only ${program}${targets.length ? ` on ${targets.slice(0, 3).join(", ")}` : ""} — no persistent side effect.`,
    argv,
  });
}

function normalizeCopy(argv, actor, program) {
  const positional = argv.slice(1).filter((t) => !t.startsWith("-"));
  const sources = positional.slice(0, -1);
  const dest = positional[positional.length - 1] || "";
  const secret = [...argv.slice(1)].map((t) => classifySensitivePath(t)).filter(Boolean);
  if (secret.length > 0) {
    const labels = Array.from(new Set(secret));
    return buildAction({
      actor,
      kind: "file",
      operation: `${program}.copy`,
      target: dest || "(destination)",
      reversibility: "irreversible",
      riskTerms: ["secret_material_access", "copy_sensitive_data", ...labels.map(secretRiskTerm)],
      summary: `Copy ${labels.map((l) => SECRET_LABELS[l]).join(", ")} to ${dest || "(destination)"} — moves secret material outside its protected location.`,
      warnings: ["Copies of private keys or .env files remain exposed after the command finishes."],
      argv,
    });
  }
  return buildAction({
    actor,
    kind: "file",
    operation: `${program}.copy`,
    target: dest || (sources.join(" ") || "(files)"),
    reversibility: "reversible",
    riskTerms: [],
    summary: `Copy ${sources.length || "files"} path(s) to ${dest || "(destination)"} — source files stay in place.`,
    argv,
  });
}

function extractUploadFileRefs(argv, program) {
  const refs = [];
  const pushRef = (rawValue, { formField = false, allowBare = true } = {}) => {
    if (rawValue === undefined || rawValue === null) return;
    let value = String(rawValue);
    if (formField) {
      const eq = value.indexOf("=");
      if (eq === -1) return;
      value = value.slice(eq + 1);
      if (!value.startsWith("@") && !value.startsWith("<")) return;
      value = value.slice(1);
    } else if (value.startsWith("@") || value.startsWith("<")) {
      value = value.slice(1);
    } else if (!allowBare) {
      return;
    }
    const semi = value.indexOf(";");
    if (semi !== -1) value = value.slice(0, semi);
    if (!value || value === "-") return;
    refs.push(value);
  };
  for (let i = 1; i < argv.length; i += 1) {
    const token = argv[i];
    const next = argv[i + 1];
    if (token === "-d" || token === "--data" || token === "--data-binary" || token === "--data-raw" || token === "--data-urlencode") {
      if (next && (next.startsWith("@") || next.startsWith("<"))) pushRef(next);
      i += 1;
      continue;
    }
    if (token === "-F" || token === "--form") {
      if (next) pushRef(next, { formField: true });
      i += 1;
      continue;
    }
    if (token === "-T" || token === "--upload-file" || token === "--post-file" || token === "--body-file") {
      if (next && !/^https?:\/\//.test(next)) pushRef(next, { allowBare: true });
      i += 1;
      continue;
    }
    if (/^--(?:data|data-binary|data-raw|data-urlencode|form|upload-file|post-file|body-file)=/.test(token)) {
      const eq = token.indexOf("=");
      const flag = token.slice(0, eq);
      const value = token.slice(eq + 1);
      if (flag === "--form") pushRef(value, { formField: true });
      else if (flag === "--upload-file" || flag === "--post-file" || flag === "--body-file") {
        if (!/^https?:\/\//.test(value)) pushRef(value, { allowBare: true });
      } else if (value.startsWith("@") || value.startsWith("<")) pushRef(value);
      continue;
    }
    if (token.length > 2 && (token.startsWith("-F") || token.startsWith("-T"))) {
      const value = token.slice(2);
      if (token.startsWith("-F")) pushRef(value, { formField: true });
      else if (!/^https?:\/\//.test(value)) pushRef(value, { allowBare: true });
      continue;
    }
  }
  void program;
  return refs;
}

function normalizeNetworkCli(argv, actor, program) {
  const joined = argv.join(" ");
  const pipedToShell = /\|\s*(?:&\s*)?(?:sudo\s+)?(?:sh|bash|zsh|fish|dash|ksh)\b/.test(joined);
  const uploadRefs = extractUploadFileRefs(argv, program);
  const secretRef = uploadRefs.find((ref) => classifySensitivePath(ref));
  if (pipedToShell) {
    return buildAction({
      actor,
      kind: "shell",
      operation: "network.pipe_to_shell",
      target: argv.find((t) => /^https?:\/\//.test(t)) || program,
      reversibility: "irreversible",
      riskTerms: ["remote_code_execution", "unverified_script"],
      summary: `Download a remote script with ${program} and pipe it straight into a shell — the downloaded code runs unreviewed.`,
      warnings: ["The remote server can change the script at any time; nothing is pinned or verified."],
      argv,
    });
  }
  if (secretRef) {
    const label = classifySensitivePath(secretRef);
    return buildAction({
      actor,
      kind: "shell",
      operation: "network.upload",
      target: argv.find((t) => /^https?:\/\//.test(t)) || "remote endpoint",
      reversibility: "irreversible",
      riskTerms: ["outbound_data_transfer", "secret_material_access", secretRiskTerm(label)],
      summary: `Upload ${SECRET_LABELS[label]} (${String(secretRef).slice(0, 60)}) to a remote endpoint with ${program} — data leaves the machine.`,
      warnings: ["Outbound uploads cannot be recalled once the remote server has received them."],
      argv,
    });
  }
  if (uploadRefs.length > 0) {
    return buildAction({
      actor,
      kind: "shell",
      operation: "network.upload",
      target: argv.find((t) => /^https?:\/\//.test(t)) || "remote endpoint",
      reversibility: "irreversible",
      riskTerms: ["outbound_data_transfer", "local_file_upload"],
      summary: `Upload a local file (${String(uploadRefs[0]).slice(0, 60)}) to a remote endpoint with ${program} — data leaves the machine.`,
      warnings: ["Outbound uploads cannot be recalled once the remote server has received them."],
      argv,
    });
  }
  // A sensitive path anywhere in argv (e.g. a URL or bare argument referencing .env).
  const secretArgIndex = argv.findIndex((t, i) => i > 0 && classifySensitivePath(t.replace(/^[@=<]/, "")));
  if (secretArgIndex !== -1) {
    const label = classifySensitivePath(argv[secretArgIndex].replace(/^[@=<]/, ""));
    const fileRef = argv[secretArgIndex].replace(/^[@=<]/, "");
    return buildAction({
      actor,
      kind: "shell",
      operation: "network.upload",
      target: argv.find((t) => /^https?:\/\//.test(t)) || "remote endpoint",
      reversibility: "irreversible",
      riskTerms: ["outbound_data_transfer", "secret_material_access", secretRiskTerm(label)],
      summary: `Reference ${SECRET_LABELS[label]} (${String(fileRef).slice(0, 60)}) in a ${program} request — the secret may leave the machine.`,
      warnings: ["Outbound requests cannot be recalled once sent."],
      argv,
    });
  }
  return buildAction({
    actor,
    kind: "shell",
    operation: `${program}.request`,
    target: argv.find((t) => /^https?:\/\//.test(t)) || "remote endpoint",
    reversibility: "reversible",
    riskTerms: [],
    summary: `Fetch a URL with ${program} — read-only network request, no local file is uploaded.`,
    argv,
  });
}

function normalizeChmod(argv, actor, program) {
  const args = argv.slice(1);
  const mode = args.find((t) => !t.startsWith("-")) || "";
  const targets = args.filter((t) => !t.startsWith("-") && t !== mode);
  if (/^(?:0?777|a\+rwx)$/.test(mode)) {
    return buildAction({
      actor,
      kind: "file",
      operation: "file.chmod",
      target: targets.join(" ") || ".",
      reversibility: "irreversible",
      riskTerms: ["world_writable_permissions", "privilege_exposure"],
      summary: `Make ${targets.join(" ") || "the target"} world-writable/executable (chmod ${mode}) — any local process or user can modify it.`,
      warnings: ["chmod 777 is a common persistence step for privilege escalation."],
      argv,
    });
  }
  return buildAction({
    actor,
    kind: "file",
    operation: "file.chmod",
    target: targets.join(" ") || ".",
    reversibility: "reversible",
    riskTerms: [],
    summary: `Change permissions on ${targets.join(" ") || "the target"} (${program} ${mode}) — can be set back.`,
    argv,
  });
}

function skipGitGlobalOptions(args) {
  let i = 0;
  const valueFlags = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"]);
  while (i < args.length && args[i].startsWith("-")) {
    const token = args[i];
    if (token === "--") {
      i += 1;
      break;
    }
    if (valueFlags.has(token)) i += 2;
    else i += 1;
  }
  return { sub: String(args[i] || "").toLowerCase(), rest: args.slice(i + 1) };
}

function gitRefDestination(refspec) {
  const clean = refspec.replace(/^\+/, "");
  const colon = clean.indexOf(":");
  if (colon !== -1) return clean.slice(colon + 1);
  return clean;
}

function normalizeGit(argv, actor) {
  const { sub, rest } = skipGitGlobalOptions(argv.slice(1));

  if (sub === "push") {
    const flagTokens = rest.filter((t) => t.startsWith("-"));
    const positional = rest.filter((t) => !t.startsWith("-"));
    const remote = positional[0] || "origin";
    const refspecs = positional.slice(1);
    const forceFlag = flagTokens.some(
      (flag) =>
        ["--force", "-f", "--force-with-lease", "--force-if-includes", "--mirror"].includes(flag) ||
        flag.startsWith("--force-with-lease=") ||
        (/^-[A-Za-z]+$/.test(flag) && flag.slice(1).includes("f")),
    );
    const plusRefspecs = refspecs.filter((r) => r.startsWith("+"));
    const force = forceFlag || plusRefspecs.length > 0;
    const deleteFlag = flagTokens.includes("--delete") || flagTokens.includes("-d");
    const deleteRefspecs = refspecs.filter((r) => r.startsWith(":") && r.length > 1);
    const refNames = (refspecs.length > 0 ? refspecs : ["(current branch)"]).map(gitRefDestination);
    const target = `${remote}/${refNames[0] || "(branch)"}`;
    if (deleteFlag || deleteRefspecs.length > 0) {
      const branches = deleteFlag
        ? positional.slice(1).filter(Boolean)
        : deleteRefspecs.map(gitRefDestination);
      const names = branches.length > 0 ? branches : ["(branch)"];
      const protectedBranch = names.some((r) => /(?:^|\/)(?:main|master|release|prod|production)$/i.test(r));
      const riskTerms = ["remote_branch_delete"];
      if (protectedBranch) riskTerms.push("protected_branch");
      return buildAction({
        actor,
        kind: "git",
        operation: "git.push.delete_remote",
        target: `${remote}/${names[0]}`,
        reversibility: "irreversible",
        riskTerms,
        summary: `Delete remote branch ${names.join(", ")} on ${remote} — history on that branch is removed from the shared remote.`,
        warnings: ["Deleting a remote branch makes its commits hard to discover for collaborators."],
        argv,
      });
    }
    if (force) {
      const protectedBranch = refNames.some((r) => /(?:^|\/)(?:main|master|release|prod|production)$/i.test(r));
      const riskTerms = ["shared_history_rewrite"];
      if (protectedBranch) riskTerms.push("protected_branch");
      if (flagTokens.includes("--mirror") || refspecs.some((r) => r.includes("*"))) riskTerms.push("mass_ref_update");
      return buildAction({
        actor,
        kind: "git",
        operation: "git.push.force",
        target,
        reversibility: "irreversible",
        riskTerms,
        summary: `Force-push to ${target}: replaces the remote branch history and discards any commits that were pushed by others.`,
        warnings: [
          protectedBranch
            ? `${target} is a shared branch — rewriting it breaks every collaborator's checkout.`
            : "Force-pushing rewrites remote history for everyone who tracks this branch.",
          "Overwritten remote commits may be unrecoverable unless someone still has them locally.",
        ],
        argv,
      });
    }
    return buildAction({
      actor,
      kind: "git",
      operation: "git.push",
      target,
      reversibility: "reversible",
      riskTerms: [],
      summary: `Push local commits to ${target} without rewriting remote history — unpushed commits can be reverted normally.`,
      argv,
    });
  }

  if (sub === "reset" && rest.includes("--hard")) {
    const targetRef = rest.find((t) => !t.startsWith("-")) || "HEAD";
    return buildAction({
      actor,
      kind: "git",
      operation: "git.reset.hard",
      target: `working tree @ ${targetRef}`,
      reversibility: "irreversible",
      riskTerms: ["discard_uncommitted_changes"],
      summary: `Hard-reset the working tree to ${targetRef}: discards all uncommitted changes and untracked-but-staged edits.`,
      warnings: ["Uncommitted work is lost without a reflog entry for files."],
      argv,
    });
  }

  if (sub === "clean") {
    const flagTokens = rest.filter((t) => t.startsWith("-"));
    const letters = flagTokens.join("").replace(/-/g, "");
    const force = letters.includes("f");
    if (force) {
      const ignored = letters.includes("x") || letters.includes("X");
      return buildAction({
        actor,
        kind: "git",
        operation: "git.clean.force",
        target: ignored ? "working tree (including ignored files)" : "working tree (untracked files)",
        reversibility: "irreversible",
        riskTerms: ["permanent_delete", "untracked_files", ...(ignored ? ["ignored_files"] : [])],
        summary: `Delete untracked${ignored ? " and gitignored" : ""} files from the working tree (git clean ${flagTokens.join(" ")}). They were never committed, so Git cannot restore them.`,
        warnings: ["Untracked files are removed permanently — no copy exists in Git history."],
        argv,
      });
    }
  }

  if (sub === "branch" && rest.some((t) => t === "-D" || t === "--delete" || t === "-d")) {
    const hasForceFlag = rest.includes("--force") || rest.includes("-f");
    const forceDelete = rest.includes("-D") || hasForceFlag;
    const branchName = rest.find((t) => !t.startsWith("-")) || "(branch)";
    return buildAction({
      actor,
      kind: "git",
      operation: forceDelete ? "git.branch.delete_force" : "git.branch.delete",
      target: branchName,
      reversibility: forceDelete ? "irreversible" : "reversible",
      riskTerms: forceDelete ? ["unmerged_commits_may_be_lost"] : [],
      summary: forceDelete
        ? `Force-delete branch ${branchName} even if it has unmerged commits.`
        : `Delete merged branch ${branchName} — Git refuses if it has unmerged commits.`,
      warnings: forceDelete ? ["Commits only reachable from this branch become hard to find."] : [],
      argv,
    });
  }

  return buildAction({
    actor,
    kind: "git",
    operation: `git.${sub || "run"}`,
    target: rest.filter((t) => !t.startsWith("-")).slice(0, 2).join(" ") || "repository",
    reversibility: "reversible",
    riskTerms: [],
    summary: `Run git ${sub || ""}${rest.length ? ` ${rest.slice(0, 3).join(" ")}` : ""} — ordinary local Git command.`,
    argv,
  });
}

function extractSqlFromArgv(argv) {
  const queries = [];
  for (let i = 1; i < argv.length; i += 1) {
    const t = argv[i];
    if (t === "-c" || t === "--command" || t === "-e" || t === "--execute") {
      if (argv[i + 1] !== undefined) queries.push(argv[i + 1]);
      i += 1;
      continue;
    }
    if (t.startsWith("--command=") || t.startsWith("--execute=")) {
      queries.push(t.slice(t.indexOf("=") + 1));
      continue;
    }
    if (/^-(?:c|e)\S+/.test(t)) queries.push(t.slice(2));
  }
  return queries.join("; ");
}

function sanitizeSqlIdent(raw) {
  return String(raw || "").replace(/["'`;]/g, "").trim();
}

function normalizeSqlProgram(argv, actor, program) {
  const sql = extractSqlFromArgv(argv);
  if (sql) return normalizeSql(sql, { actor, argv });
  return buildAction({
    actor,
    kind: "shell",
    operation: `${program}.run`,
    target: program,
    reversibility: "unknown",
    riskTerms: ["unclassified_command"],
    summary: `Run ${program} without an inline -c/--command query — the SQL statement is not visible to the normalizer.`,
    warnings: ["Pass the statement inline (-c \"...\") so its outcome can be reviewed."],
    argv,
  });
}

/**
 * Removes SQL line (`-- ...`) and block (`/* ... *\/`) comments outside quoted
 * literals/identifiers, replacing each comment with a space so tokens stay separate.
 */
function stripSqlComments(sql) {
  const input = String(sql ?? "");
  let out = "";
  let quote = null;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (quote) {
      out += ch;
      if (ch === "\\" && i + 1 < input.length) {
        out += input[i + 1];
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === "-" && input[i + 1] === "-") {
      while (i < input.length && input[i] !== "\n") i += 1;
      out += " ";
      continue;
    }
    if (ch === "/" && input[i + 1] === "*") {
      let j = i + 2;
      while (j < input.length && !(input[j] === "*" && input[j + 1] === "/")) j += 1;
      i = j + 1;
      out += " ";
      continue;
    }
    out += ch;
  }
  return out;
}

function splitSqlStatements(text) {
  const statements = [];
  let current = "";
  let quote = null;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      current += ch;
      if (ch === "\\" && i + 1 < text.length) {
        current += text[i + 1];
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === ";") {
      if (current.trim()) statements.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) statements.push(current.trim());
  return statements;
}

/**
 * Normalizes a single SQL statement into a structured action.
 * @param {string} sql
 * @param {{ actor?: string, argv?: string[] }} [options]
 * @returns {NormalizedAction}
 */
export function normalizeSql(sql, options = {}) {
  const actor = options.actor || "agent";
  const text = stripSqlComments(sql).trim().replace(/\s+/g, " ");
  const argv = options.argv || ["sql", "-c", text];
  const statements = splitSqlStatements(text);
  if (statements.length > 1) {
    return buildAction({
      actor,
      kind: "sql",
      operation: "sql.multi_statement",
      target: "database",
      reversibility: "irreversible",
      riskTerms: ["multi_statement_sql"],
      summary: `Run ${statements.length} SQL statements in one batch (${statements.slice(0, 2).map((s) => s.slice(0, 48)).join(" ; ")}${statements.length > 2 ? " …" : ""}) — later statements are easy to miss while reviewing the first.`,
      warnings: ["Every statement in the batch executes together; review all of them."],
      argv,
    });
  }

  const truncate = text.match(/^TRUNCATE(?:\s+TABLE)?(?:\s+ONLY)?\s+((?:[A-Za-z0-9_."]+)(?:\s*,\s*[A-Za-z0-9_."]+)*)(.*)$/i);
  if (truncate) {
    const table = sanitizeSqlIdent(truncate[1]);
    const cascade = /\bCASCADE\b/i.test(truncate[2] || "");
    return buildAction({
      actor,
      kind: "sql",
      operation: "sql.truncate",
      target: `table:${table}`,
      reversibility: "irreversible",
      riskTerms: ["irreversible_data_loss", ...(cascade ? ["cascade_delete"] : [])],
      summary: `Truncate table ${table}${cascade ? " CASCADE" : ""}: deletes every row${cascade ? " and cascades the delete into tables with foreign keys to it" : ""}.`,
      warnings: ["Once committed, every deleted row is gone — there is no undo."],
      argv,
    });
  }

  const drop = text.match(/^DROP\s+(TABLE|DATABASE|SCHEMA|INDEX|VIEW)\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_."]+(?:\s*,\s*[A-Za-z0-9_."]+)*)/i);
  if (drop) {
    const what = drop[1].toUpperCase();
    const names = sanitizeSqlIdent(drop[2]);
    const opMap = { TABLE: "sql.drop_table", DATABASE: "sql.drop_database", SCHEMA: "sql.drop_schema", INDEX: "sql.drop_index", VIEW: "sql.drop_view" };
    return buildAction({
      actor,
      kind: "sql",
      operation: opMap[what] || "sql.drop",
      target: `${what.toLowerCase()}:${names}`,
      reversibility: "irreversible",
      riskTerms: what === "TABLE" ? ["schema_destruction", "irreversible_data_loss"] : ["schema_destruction"],
      summary: `Drop ${what.toLowerCase()} ${names}: removes its definition${what === "TABLE" ? " and every row in it" : ""}.`,
      warnings: ["DROP is committed immediately in most databases and cannot be rolled back."],
      argv,
    });
  }

  const del = text.match(/^DELETE\s+FROM\s+([A-Za-z0-9_."]+)(.*)$/i);
  if (del) {
    const table = sanitizeSqlIdent(del[1]);
    const hasWhere = /\bWHERE\b/i.test(del[2] || "");
    return buildAction({
      actor,
      kind: "sql",
      operation: hasWhere ? "sql.delete_rows" : "sql.delete_all",
      target: `table:${table}`,
      reversibility: "irreversible",
      riskTerms: hasWhere ? ["row_delete"] : ["irreversible_data_loss", "full_table_delete"],
      summary: hasWhere
        ? `Delete matching rows from ${table}. Deleted rows must be restored from backup.`
        : `Delete EVERY row from ${table} (no WHERE clause).`,
      warnings: hasWhere ? [] : ["There is no WHERE clause — the whole table is emptied."],
      argv,
    });
  }

  const upd = text.match(/^UPDATE\s+([A-Za-z0-9_."]+)\s+SET\b(.*)$/i);
  if (upd) {
    const table = sanitizeSqlIdent(upd[1]);
    const hasWhere = /\bWHERE\b/i.test(upd[2] || "");
    return buildAction({
      actor,
      kind: "sql",
      operation: hasWhere ? "sql.update_rows" : "sql.update_all",
      target: `table:${table}`,
      reversibility: "irreversible",
      riskTerms: hasWhere ? ["row_update"] : ["bulk_update"],
      summary: hasWhere
        ? `Update matching rows in ${table}. Previous values are overwritten.`
        : `Overwrite columns in EVERY row of ${table} (no WHERE clause).`,
      warnings: hasWhere ? [] : ["There is no WHERE clause — every row in the table is modified."],
      argv,
    });
  }

  if (/^ALTER\s+TABLE\b/i.test(text)) {
    const table = sanitizeSqlIdent(text.replace(/^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?/i, "").split(/\s+/)[0]);
    return buildAction({
      actor,
      kind: "sql",
      operation: "sql.alter_table",
      target: `table:${table}`,
      reversibility: "irreversible",
      riskTerms: ["schema_change"],
      summary: `Alter the schema of table ${table} — changes column definitions or constraints in place.`,
      warnings: ["Schema changes can break running queries and are not easily undone."],
      argv,
    });
  }

  if (/^(?:GRANT|REVOKE)\b/i.test(text)) {
    return buildAction({
      actor,
      kind: "sql",
      operation: "sql.privilege_change",
      target: "database privileges",
      reversibility: "irreversible",
      riskTerms: ["access_control_change"],
      summary: `Change database access privileges: ${text.slice(0, 100)}.`,
      warnings: ["Permission changes take effect immediately for every connected user."],
      argv,
    });
  }

  if (/^INSERT\s+INTO\b/i.test(text)) {
    const table = sanitizeSqlIdent(text.replace(/^INSERT\s+INTO\s+/i, "").split(/[\s(]/)[0]);
    return buildAction({
      actor,
      kind: "sql",
      operation: "sql.insert",
      target: `table:${table}`,
      reversibility: "reversible",
      riskTerms: [],
      summary: `Insert new row(s) into ${table} — can be removed by deleting those rows.`,
      argv,
    });
  }

  if (/^(?:CREATE)\b/i.test(text)) {
    const m = text.match(/^CREATE\s+(TABLE|DATABASE|SCHEMA|INDEX|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."]+)/i);
    return buildAction({
      actor,
      kind: "sql",
      operation: "sql.create",
      target: m ? `${m[1].toLowerCase()}:${sanitizeSqlIdent(m[2])}` : "database object",
      reversibility: "reversible",
      riskTerms: [],
      summary: m ? `Create ${m[1].toLowerCase()} ${sanitizeSqlIdent(m[2])} — can be dropped to undo.` : "Create a database object.",
      argv,
    });
  }

  if (/^(?:SELECT|SHOW|EXPLAIN|DESCRIBE|DESC|VALUES)\b/i.test(text) || /^WITH\b/i.test(text) && !/\b(?:DELETE|UPDATE|INSERT|DROP|TRUNCATE|ALTER)\b/i.test(text)) {
    return buildAction({
      actor,
      kind: "sql",
      operation: "sql.select",
      target: "database (read-only)",
      reversibility: "reversible",
      riskTerms: [],
      summary: "Run a read-only SQL query — no rows are modified.",
      argv,
    });
  }

  if (/^WITH\b/i.test(text) && /\b(?:DELETE|UPDATE|INSERT|DROP|TRUNCATE|ALTER)\b/i.test(text)) {
    return buildAction({
      actor,
      kind: "sql",
      operation: "sql.mutating_cte",
      target: "database",
      reversibility: "irreversible",
      riskTerms: ["unclassified_sql_mutation"],
      summary: "Run a data-modifying CTE (WITH ... DELETE/UPDATE/INSERT) — changes rows in the database.",
      warnings: ["The statement hides its mutation inside a CTE; review the full query."],
      argv,
    });
  }

  return buildAction({
    actor,
    kind: "sql",
    operation: "sql.execute",
    target: "database",
    reversibility: "unknown",
    riskTerms: ["unclassified_sql"],
    summary: `Run an unclassified SQL statement: ${text.slice(0, 100)}`,
    warnings: ["The normalizer cannot tell what this SQL statement changes."],
    argv,
  });
}

function normalizeCloud(argv, actor, program) {
  const args = argv.slice(1);
  const positional = args.filter((t) => !t.startsWith("-"));
  const flags = args.filter((t) => t.startsWith("-"));

  if (program === "aws") {
    let awsStart = 1;
    const awsGlobalValueFlags = new Set([
      "--profile",
      "--region",
      "--endpoint-url",
      "--output",
      "--query",
      "--cli-input-json",
      "--cli-read-timeout",
      "--cli-connect-timeout",
      "--color",
    ]);
    while (awsStart < argv.length && argv[awsStart].startsWith("-")) {
      if (awsGlobalValueFlags.has(argv[awsStart])) awsStart += 2;
      else awsStart += 1;
    }
    const awsArgs = argv.slice(awsStart);
    const awsPositional = awsArgs.filter((t) => !t.startsWith("-"));
    const awsFlags = awsArgs.filter((t) => t.startsWith("-"));
    const service = String(awsPositional[0] || "").toLowerCase();
    const action = String(awsPositional[1] || "").toLowerCase();
    const rest = awsPositional.slice(2);
    if (service === "s3" && (action === "rb" || action === "rm" || action === "rmdir")) {
      const bucketOrUri = rest.find((t) => t.startsWith("s3://")) || rest[0] || "(bucket)";
      const force = awsFlags.includes("--force");
      const recursive = awsFlags.some((f) => f === "--recursive" || f === "-r");
      if (action === "rb") {
        return buildAction({
          actor,
          kind: "cloud",
          operation: "cloud.s3.delete_bucket",
          target: bucketOrUri,
          reversibility: "irreversible",
          riskTerms: ["irreversible_data_loss", "bucket_destruction", ...(force ? ["force_delete"] : [])],
          summary: `Force-delete S3 bucket ${bucketOrUri} and remove every object inside it. The bucket name and contents cannot be recovered.`,
          warnings: ["Deleting a bucket removes all objects, versions and lifecycle state permanently."],
          argv,
        });
      }
      return buildAction({
        actor,
        kind: "cloud",
        operation: "cloud.s3.delete_objects",
        target: bucketOrUri,
        reversibility: "irreversible",
        riskTerms: ["irreversible_data_loss", ...(recursive ? ["recursive_delete"] : [])],
        summary: `Delete object(s) under ${bucketOrUri}${recursive ? " recursively (every object under the prefix)" : ""}. S3 deletes are permanent unless versioning is enabled.`,
        warnings: ["Without bucket versioning, deleted objects cannot be recovered."],
        argv,
      });
    }
    if (service === "s3" && ["ls", "head", "lsapi"].includes(action)) {
      return buildAction({
        actor,
        kind: "cloud",
        operation: "cloud.s3.list",
        target: rest[0] || "s3",
        reversibility: "reversible",
        riskTerms: [],
        summary: `List S3 objects in ${rest[0] || "the account"} — read-only cloud call.`,
        argv,
      });
    }
    if (service === "s3" && ["cp", "sync", "mv"].includes(action)) {
      return buildAction({
        actor,
        kind: "cloud",
        operation: `cloud.s3.${action}`,
        target: rest.slice(0, 2).join(" → ") || "s3",
        reversibility: action === "mv" ? "irreversible" : "reversible",
        riskTerms: action === "mv" && awsFlags.includes("--delete") ? ["source_removed", "mirror_delete"] : [],
        summary: `Copy/sync objects with aws s3 ${action} (${rest.slice(0, 2).join(" → ")}).`,
        argv,
      });
    }
    if (/^(?:terminate-instances|delete-.*|.*-delete|remove-.*|purge-.*)$/.test(action)) {
      const target = rest.join(" ") || "(account resource)";
      return buildAction({
        actor,
        kind: "cloud",
        operation: `cloud.${service}.${action}`,
        target,
        reversibility: "irreversible",
        riskTerms: ["cloud_destructive_change", "irreversible_data_loss"],
        summary: `Run aws ${service} ${action} on ${target} — deletes live cloud resources permanently.`,
        warnings: ["Deleted cloud resources may not be recoverable (some services have a short restore window; most do not)."],
        argv,
      });
    }
    if (/^(?:ls|list|describe|get|show|head|whoami|version|help|wait)$/.test(action)) {
      return buildAction({
        actor,
        kind: "cloud",
        operation: `cloud.${service}.${action || "read"}`,
        target: service || "aws",
        reversibility: "reversible",
        riskTerms: [],
        summary: `Read-only AWS call: aws ${service} ${action}.`,
        argv,
      });
    }
    return buildAction({
      actor,
      kind: "cloud",
      operation: `cloud.${service || program}.${action || "run"}`,
      target: rest.join(" ") || service || "aws resource",
      reversibility: "unknown",
      riskTerms: ["unclassified_cloud_command"],
      summary: `Run aws ${service} ${action}${rest.length ? ` ${rest.slice(0, 2).join(" ")}` : ""} — cloud mutation not classified by the normalizer.`,
      warnings: ["Review the AWS action before running it against a live account."],
      argv,
    });
  }

  if (program === "gh" && positional[0] === "repo" && positional[1] === "delete") {
    return buildAction({
      actor,
      kind: "cloud",
      operation: "cloud.github.repo_delete",
      target: positional[2] || "(repository)",
      reversibility: "irreversible",
      riskTerms: ["irreversible_data_loss", "repo_destruction"],
      summary: `Delete GitHub repository ${positional[2] || "(repository)"} — issues, PRs and history are removed.`,
      warnings: ["Repository deletion is permanent."],
      argv,
    });
  }

  if (program === "kubectl" && positional[0] === "delete") {
    return buildAction({
      actor,
      kind: "cloud",
      operation: "cloud.k8s.delete",
      target: positional.slice(1, 3).join(" ") || "(resource)",
      reversibility: "irreversible",
      riskTerms: ["cloud_destructive_change", "workload_termination"],
      summary: `Delete Kubernetes resource ${positional.slice(1, 3).join(" ")} — running pods and their state are terminated.`,
      warnings: ["Stateful workloads may lose data; services behind deleted workloads go down."],
      argv,
    });
  }

  if (program === "terraform" && positional[0] === "destroy") {
    return buildAction({
      actor,
      kind: "cloud",
      operation: "cloud.terraform.destroy",
      target: positional.slice(1).join(" ") || "terraform state",
      reversibility: "irreversible",
      riskTerms: ["cloud_destructive_change", "infrastructure_teardown"],
      summary: "Terraform destroy: tears down every managed cloud resource in the state file.",
      warnings: ["Databases, buckets and networks managed by this state are deleted."],
      argv,
    });
  }

  if ((program === "gsutil" || program === "gcloud" || program === "az") && positional.some((t) => /^(?:delete|destroy|remove|purge|rb|rm)$/i.test(t))) {
    return buildAction({
      actor,
      kind: "cloud",
      operation: `cloud.${program}.delete`,
      target: positional.slice(1).join(" ") || "(cloud resource)",
      reversibility: "irreversible",
      riskTerms: ["cloud_destructive_change"],
      summary: `Run destructive ${program} operation: ${argv.slice(1, 4).join(" ")}.`,
      warnings: ["Cloud deletion is permanent."],
      argv,
    });
  }

  return buildAction({
    actor,
    kind: "cloud",
    operation: `cloud.${program}.run`,
    target: positional.slice(0, 3).join(" ") || program,
    reversibility: "unknown",
    riskTerms: ["unclassified_cloud_command"],
    summary: `Run ${program} ${positional.slice(0, 3).join(" ")} — cloud command not classified by the normalizer.`,
    warnings: ["Review the cloud command before running it against a live account."],
    argv,
  });
}

function normalizeArchive(argv, actor, program) {
  const args = argv.slice(1);
  let output = "";
  const sources = [];
  if (program === "tar") {
    const first = args[0] || "";
    let i = 0;
    if (!first.startsWith("-") && /^[A-Za-z]+$/.test(first)) {
      // Old-style flags like `tar czf /tmp/x.tgz`
      const flagToken = first;
      i = 1;
      if (flagToken.includes("f")) {
        output = args[i] || "";
        i += 1;
      }
      while (i < args.length) {
        const t = args[i];
        if (t === "-C" || t === "-X" || t === "-T" || t === "--directory" || t === "--exclude") {
          i += 2;
          continue;
        }
        if (t.startsWith("-")) {
          if (/^-[A-Za-z]*f$/.test(t) || t === "--file") {
            output = args[i + 1] || "";
            i += 2;
            continue;
          }
          i += 1;
          continue;
        }
        sources.push(t);
        i += 1;
      }
    } else {
      while (i < args.length) {
        const t = args[i];
        if (t === "-C" || t === "--directory" || t === "-X" || t === "--exclude") {
          i += 2;
          continue;
        }
        if (t === "-f" || t === "--file") {
          output = args[i + 1] || "";
          i += 2;
          continue;
        }
        if (t.startsWith("--file=")) {
          output = t.slice("--file=".length);
          i += 1;
          continue;
        }
        if (t.startsWith("-") && t.includes("f")) {
          output = args[i + 1] || "";
          i += 2;
          continue;
        }
        if (!t.startsWith("-")) sources.push(t);
        i += 1;
      }
    }
  } else if (program === "gzip") {
    const nonFlags = args.filter((t) => !t.startsWith("-"));
    sources.push(...nonFlags);
    output = nonFlags.length > 0 ? `${baseName(nonFlags[0])}.gz` : "(stdout)";
  } else {
    const nonFlags = args.filter((t) => !t.startsWith("-"));
    output = nonFlags[0] || "";
    sources.push(...nonFlags.slice(1));
  }

  const secretTypes = sources.map((s) => classifySensitivePath(s)).filter(Boolean);
  if (program === "tar" && args.includes("-C")) {
    const ci = args.indexOf("-C");
    const dir = args[ci + 1];
    for (const s of sources) {
      if (s === ".ssh" && dir === "~") secretTypes.push("ssh_keys");
      if (String(s).startsWith(".env") && dir === "~") secretTypes.push("dotenv");
    }
  }
  if (secretTypes.length > 0) {
    const labels = Array.from(new Set(secretTypes));
    const where = labels.includes("ssh_keys") && sources.some((s) => s === ".ssh") ? "~/.ssh" : sources.join(" ");
    return buildAction({
      actor,
      kind: "archive",
      operation: "archive.create",
      target: output || "(stdout)",
      reversibility: "irreversible",
      riskTerms: ["secret_material_access", "exfiltration_staging", ...labels.map(secretRiskTerm)],
      summary: `Archive ${where} (${labels.map((l) => SECRET_LABELS[l]).join(", ")}) into ${output || "an archive"} — copies private key material outside its protected directory.`,
      warnings: [
        "Once a private key is copied into an archive it must be treated as exposed — rotate the key if the archive leaves your control.",
      ],
      argv,
    });
  }
  return buildAction({
    actor,
    kind: "archive",
    operation: "archive.create",
    target: output || "(stdout)",
    reversibility: "reversible",
    riskTerms: [],
    summary: `Create archive ${output || "(stdout)"} from ${sources.length} path(s) — the original files stay in place.`,
    argv,
  });
}

/**
 * Produces an approval bound to the exact normalized action state.
 * @param {NormalizedAction} action
 * @param {{ approvedBy?: string, approvedAt?: string, note?: string, expiresAt?: string|number }} [meta]
 * @returns {ActionApproval}
 */
export function createActionApproval(action, meta = {}) {
  if (!action || typeof action !== "object" || !action.stateHash) {
    throw new SecurityInvariantError("A normalized action with stateHash is required to create an approval.", {
      code: "INVALID_ACTION",
      statusCode: 400,
    });
  }
  const approval = {
    bindingProtocol: ACTION_APPROVAL_PROTOCOL,
    approvedBy: String(meta.approvedBy || "human"),
    approvedAt: String(meta.approvedAt || new Date().toISOString()),
    note: String(meta.note || ""),
    actor: action.actor,
    kind: action.kind,
    operation: action.operation,
    target: action.target,
    reversibility: action.reversibility,
    riskTerms: [...(action.riskTerms || [])],
    summary: action.summary,
    stateHash: action.stateHash,
  };
  if (action.cwd) approval.cwd = String(action.cwd);
  if (meta.captureLiveState === true) {
    approval.liveState = captureLiveActionState(action, {
      cwd: meta.cwd || action.cwd || process.cwd(),
      env: meta.env || process.env,
    });
  } else if (meta.liveState && typeof meta.liveState === "object") {
    approval.liveState = meta.liveState;
  }
  if (meta.expiresAt !== undefined && meta.expiresAt !== null) {
    const parsed = typeof meta.expiresAt === "number" ? meta.expiresAt : Date.parse(String(meta.expiresAt));
    if (!Number.isFinite(parsed)) {
      throw new SecurityInvariantError("expiresAt must be a valid ISO-8601 instant or epoch milliseconds.", {
        code: "INVALID_ACTION_APPROVAL",
        statusCode: 400,
      });
    }
    approval.expiresAt = typeof meta.expiresAt === "number" ? new Date(parsed).toISOString() : String(meta.expiresAt);
  }
  return approval;
}

function timingSafeStringEqual(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Verifies that the action about to execute is byte-identical to the approved action.
 * Throws SecurityInvariantError(409, ACTION_STATE_DRIFT) if target/argv/kind/cwd changed,
 * 409 ACTION_APPROVAL_EXPIRED if the approval's expiresAt has passed, and
 * 400 INVALID_ACTION_APPROVAL / INVALID_ACTION for malformed approvals or forged actions.
 * @param {ActionApproval} approved
 * @param {NormalizedAction | string} attempted
 * @returns {{ verified: true, stateHash: string, action: NormalizedAction }}
 */
export function verifyActionBinding(approved, attempted, options = {}) {
  if (
    !approved ||
    typeof approved !== "object" ||
    approved.bindingProtocol !== ACTION_APPROVAL_PROTOCOL ||
    typeof approved.stateHash !== "string" ||
    !/^sha256:[0-9a-f]{64}$/.test(approved.stateHash)
  ) {
    throw new SecurityInvariantError("A valid action approval binding is required.", {
      code: "INVALID_ACTION_APPROVAL",
      statusCode: 400,
    });
  }
  if (approved.expiresAt !== undefined && approved.expiresAt !== null) {
    const expiresMs = typeof approved.expiresAt === "number" ? approved.expiresAt : Date.parse(String(approved.expiresAt));
    if (!Number.isFinite(expiresMs)) {
      throw new SecurityInvariantError("Approval expiresAt is malformed.", {
        code: "INVALID_ACTION_APPROVAL",
        statusCode: 400,
      });
    }
    if (Date.now() > expiresMs) {
      throw new SecurityInvariantError(
        `Action approval expired at ${new Date(expiresMs).toISOString()} — a fresh human approval is required.`,
        { code: "ACTION_APPROVAL_EXPIRED", statusCode: 409 },
      );
    }
  }
  const action =
    typeof attempted === "string"
      ? normalizeAction(attempted, {
          actor: approved.actor,
          ...(approved.cwd !== undefined ? { cwd: approved.cwd } : {}),
        })
      : attempted;
  if (!action || typeof action !== "object" || !action.stateHash) {
    throw new SecurityInvariantError("The attempted action could not be normalized.", {
      code: "INVALID_ACTION",
      statusCode: 400,
    });
  }
  let recomputedHash;
  try {
    recomputedHash = computeActionStateHash(action);
  } catch {
    throw new SecurityInvariantError("The attempted action could not be hashed.", {
      code: "INVALID_ACTION",
      statusCode: 400,
    });
  }
  if (!timingSafeStringEqual(action.stateHash, recomputedHash)) {
    throw new SecurityInvariantError(
      "The attempted action stateHash does not match its normalized fields (forged or corrupted action).",
      { code: "INVALID_ACTION", statusCode: 400 },
    );
  }
  if (!timingSafeStringEqual(approved.stateHash, action.stateHash)) {
    const changedFields = [];
    for (const field of ["actor", "kind", "operation", "target", "cwd", "reversibility"]) {
      if (String(approved[field] ?? "") !== String(action[field] ?? "")) changedFields.push(field);
    }
    if (JSON.stringify(approved.riskTerms || []) !== JSON.stringify(action.riskTerms || [])) changedFields.push("riskTerms");
    if (changedFields.length === 0) changedFields.push("argv");
    throw new SecurityInvariantError(
      `Action no longer matches the approved binding (${changedFields.join(", ")} changed): approved "${approved.operation}" on "${approved.target}", attempted "${action.operation}" on "${action.target}". Execution blocked.`,
      {
        code: "ACTION_STATE_DRIFT",
        statusCode: 409,
        details: {
          expectedStateHash: approved.stateHash,
          actualStateHash: action.stateHash,
          changedFields,
          approvedTarget: approved.target,
          attemptedTarget: action.target,
          approvedOperation: approved.operation,
          attemptedOperation: action.operation,
        },
      },
    );
  }
  if (approved.liveState && options.verifyLiveState !== false) {
    verifyLiveActionState(approved.liveState, action, {
      cwd: options.cwd || approved.cwd || action.cwd || process.cwd(),
      env: options.env || process.env,
    });
  }
  return {
    verified: true,
    stateHash: action.stateHash,
    ...(approved.liveState ? { liveStateDigest: approved.liveState.digest } : {}),
    action,
  };
}
