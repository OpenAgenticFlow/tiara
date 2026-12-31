import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { SECRET_FILE_RULES, OUTBOUND_EXFIL_RULES } from "./rules.mjs";

/**
 * Bounded base64-literal deobfuscation for the real-time firewall.
 *
 * Regex rules cannot see through a string that an inline script decodes at runtime, e.g.
 * `python3 -c "import base64; print(open(base64.b64decode('fi8uc3NoL2lkX3JzYQ==')).read())"`.
 * This module decodes only short, printable base64 string literals that are passed to a
 * known decode call (or a shell `base64 -d` here-string / pipe) and returns the plaintext so
 * the normal SF-* / EX-* rules can inspect what the command would actually read.
 *
 * Deliberately out of scope (best-effort, not a security boundary):
 * - values assembled at runtime (concatenation, XOR, substring, fetched from the network),
 * - arbitrarily nested encodings,
 * - scripts written and executed inside the same command without touching disk.
 * Those need OS-level isolation (bubblewrap/Seatbelt/Docker/separate user), not regex hooks.
 */

export const MAX_BASE64_LITERAL_CHARS = 2048;
export const MAX_BASE64_DECODED_CHARS = 512;
const MAX_BASE64_LITERALS_PER_INPUT = 8;
const MAX_SCRIPT_INSPECT_BYTES = 128 * 1024;
const MAX_BASE64_LITERALS_PER_SCRIPT = 16;

// Each pattern captures the base64 payload in the named group `b64`.
// Kept linear-time and bounded; literals shorter than 8 chars or longer than 2048 chars skip.
const BASE64_LITERAL_PATTERNS = Object.freeze([
  // Python: base64.b64decode("..."), b64decode(b'...'), urlsafe_b64decode, decodebytes, a2b_base64
  // JS/PHP/Ruby/Perl: atob("..."), Base64.decode64("..."), base64_decode("...")
  // PowerShell: [Convert]::FromBase64String("...")
  /(?:b64decode|urlsafe_b64decode|standard_b64decode|decodebytes|a2b_base64|decode_base64|atob|base64_decode|decode64|frombase64string)[ \t]*\([ \t]*[bBrRuU]?[ \t]*\\?(['"])(?<b64>[A-Za-z0-9+/_=-]{8,2048})\\?\1/gi,
  // Python: codecs.decode("...", "base64")
  /codecs[ \t]*\.[ \t]*decode[ \t]*\([ \t]*[bBrRuU]?[ \t]*\\?(['"])(?<b64>[A-Za-z0-9+/_=-]{8,2048})\\?\1[ \t]*,[ \t]*\\?['"]base64\\?['"]/gi,
  // Node: Buffer.from("...", "base64") or Buffer.from("...", "base64url")
  /Buffer[ \t]*\.[ \t]*from[ \t]*\([ \t]*\\?(['"])(?<b64>[A-Za-z0-9+/_=-]{8,2048})\\?\1[ \t]*,[ \t]*\\?['"]base64(?:url)?\\?['"]/gi,
  // Bash here-string: base64 -d <<< "fi8u..."
  /base64[ \t]+(?:-d|--decode|-D)[ \t]*(?:<<<|<<)[ \t]*\\?(['"]?)(?<b64>[A-Za-z0-9+/=]{8,2048})\\?\1/gi,
  // Shell pipe: echo "fi8u..." | base64 -d
  /(?:echo|printf)[ \t]+(?:-n[ \t]+)?\\?(['"]?)(?<b64>[A-Za-z0-9+/=]{8,2048})\\?\1[ \t]*\|[ \t]*base64[ \t]+(?:-d|--decode|-D)\b/gi,
]);

/**
 * Pads and validates a standard base64 literal. Returns null when the text is not a
 * well-formed base64 string.
 */
function normalizeBase64Padding(raw) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) return null;
  const unpadded = raw.replace(/=+$/, "");
  if (unpadded.length < 6) return null;
  const remainder = unpadded.length % 4;
  if (remainder === 1) return null;
  return unpadded + "=".repeat((4 - remainder) % 4);
}

/**
 * Decodes bytes only when every byte is printable ASCII (plus tab/newline/CR). Binary
 * payloads (images, compressed data, hashes) are rejected so normal base64 usage in code
 * and docs never turns into rule input.
 */
function printableAsciiFromBuffer(buf) {
  if (!buf || buf.length < 4 || buf.length > MAX_BASE64_DECODED_CHARS) return null;
  let out = "";
  for (const byte of buf) {
    if (byte === 0x09 || byte === 0x0a || byte === 0x0d || (byte >= 0x20 && byte <= 0x7e)) {
      out += String.fromCharCode(byte);
    } else {
      return null;
    }
  }
  const collapsed = out.replace(/\s+/g, " ").trim();
  return collapsed.length >= 4 ? collapsed : null;
}

/**
 * Decodes a single base64 literal to printable text, or returns null.
 * Tries standard then URL-safe alphabet when `-`/`_` appear.
 */
export function decodeBase64LiteralToPrintable(literal) {
  if (typeof literal !== "string") return null;
  const raw = literal.trim();
  if (raw.length < 8 || raw.length > MAX_BASE64_LITERAL_CHARS) return null;
  const candidates = [raw];
  if (raw.includes("-") || raw.includes("_")) {
    candidates.push(raw.replace(/-/g, "+").replace(/_/g, "/"));
  }
  for (const candidate of candidates) {
    const normalized = normalizeBase64Padding(candidate);
    if (!normalized) continue;
    let buf;
    try {
      buf = Buffer.from(normalized, "base64");
    } catch {
      continue;
    }
    const decoded = printableAsciiFromBuffer(buf);
    if (decoded) return decoded;
  }
  return null;
}

/**
 * Returns bounded printable plaintexts decoded from base64 string literals inside `rawText`.
 * Cheap prefilter: text without any decode-related token returns immediately.
 */
export function extractDecodedBase64Literals(rawText, { maxLiterals = MAX_BASE64_LITERALS_PER_INPUT } = {}) {
  const text = String(rawText ?? "");
  if (text.length < 12) return [];
  const lower = text.toLowerCase();
  if (!lower.includes("base64") && !lower.includes("b64") && !lower.includes("atob")) return [];

  const decoded = [];
  const seen = new Set();
  for (const pattern of BASE64_LITERAL_PATTERNS) {
    pattern.lastIndex = 0;
    for (const match of text.matchAll(pattern)) {
      const literal = match.groups?.b64;
      if (!literal || seen.has(literal)) continue;
      seen.add(literal);
      const fragment = decodeBase64LiteralToPrintable(literal);
      if (!fragment) continue;
      decoded.push(fragment);
      if (decoded.length >= maxLiterals) return decoded;
    }
  }
  return decoded;
}

function matchFirstRule(rules, text) {
  if (!text) return null;
  for (const rule of rules) {
    rule.regex.lastIndex = 0;
    if (rule.regex.test(text)) return rule;
  }
  return null;
}

function normalizeForRuleMatch(text, { slash = true } = {}) {
  let out = String(text ?? "");
  if (slash) out = out.replace(/\\/g, "/");
  const home = (process.env.HOME || os.homedir() || "").replace(/\\/g, "/");
  if (home && home.length > 1) out = out.split(home).join("~");
  return out;
}

/**
 * Splits a shell command into simple commands (arrays of argv tokens), dropping quote
 * characters and honoring `;`, `|`, `&`, newline and redirection boundaries. This is a
 * deliberately small tokenizer for finding interpreter invocations, not a shell parser.
 */
function splitSimpleCommands(command) {
  const commands = [];
  let tokens = [];
  let current = "";
  let hasToken = false;
  let quote = null;
  let escaped = false;

  const pushToken = () => {
    if (hasToken) {
      tokens.push(current);
      current = "";
      hasToken = false;
    }
  };
  const pushCommand = () => {
    pushToken();
    if (tokens.length > 0) commands.push(tokens);
    tokens = [];
  };

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    if (escaped) {
      current += ch;
      hasToken = true;
      escaped = false;
      continue;
    }
    if (quote) {
      if (ch === "\\" && quote === '"') {
        escaped = true;
        continue;
      }
      if (ch === quote) {
        quote = null;
        continue;
      }
      current += ch;
      hasToken = true;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      hasToken = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") {
      pushToken();
      continue;
    }
    if (ch === "\n" || ch === ";" || ch === "|" || ch === "&") {
      pushCommand();
      continue;
    }
    if (ch === "(" || ch === ")" || ch === "<" || ch === ">") {
      pushToken();
      pushCommand();
      continue;
    }
    current += ch;
    hasToken = true;
  }
  pushCommand();
  return commands;
}

function interpreterFamily(exeName) {
  if (/^(?:python(?:\d+(?:\.\d+)?)?|pypy3?)$/.test(exeName)) return "python";
  if (/^(?:node|nodejs|deno|bun|tsx|ts-node)$/.test(exeName)) return "node";
  if (/^(?:ruby|perl|php)$/.test(exeName)) return "script";
  if (/^(?:bash|sh|zsh|dash|ksh)$/.test(exeName)) return "shell";
  return null;
}

function flagTakesValue(family, flag) {
  if (family === "python") return ["-W", "-X", "-Q"].includes(flag);
  if (family === "node") {
    return ["-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "-C"].includes(flag);
  }
  if (family === "shell") return ["-o", "+o", "--rcfile", "--init-file"].includes(flag);
  return false;
}

/**
 * Returns the script-file argument of a simple command when it is an interpreter call
 * (`python3 script.py`, `node script.js`, `bash run.sh`), or null for inline execution
 * (`-c`, `-e`, `--test`, stdin) and non-interpreter commands.
 */
function scriptArgumentForCommand(tokens) {
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx += 1;
      continue;
    }
    const base = path.posix.basename(tok.replace(/\\/g, "/")).toLowerCase();
    if (["sudo", "env", "time", "nohup", "command", "exec", "nice"].includes(base)) {
      idx += 1;
      while (idx < tokens.length && tokens[idx].startsWith("-")) {
        const takesValue = ["-u", "-g", "-C", "-h", "-n"].includes(tokens[idx]);
        idx += takesValue ? 2 : 1;
      }
      continue;
    }
    break;
  }
  if (idx >= tokens.length) return null;

  const exe = path.posix.basename(tokens[idx].replace(/\\/g, "/")).toLowerCase().replace(/\.exe$/, "");
  const family = interpreterFamily(exe);
  if (!family) return null;
  idx += 1;

  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (!tok) {
      idx += 1;
      continue;
    }
    if (family === "node" && tok === "run") {
      idx += 1;
      continue;
    }
    if (family === "node" && tok === "test") return null;
    if (family === "python" && (tok === "-c" || tok === "-m")) return null;
    if (family === "node" && ["-e", "--eval", "-p", "--print", "--test", "-i", "--interactive"].includes(tok)) {
      return null;
    }
    if (family === "shell" && (tok === "-c" || /^-[a-zA-Z]*c[a-zA-Z]*$/.test(tok))) return null;
    if (tok === "--") {
      idx += 1;
      return tokens[idx] || null;
    }
    if (tok.startsWith("-")) {
      idx += flagTakesValue(family, tok) ? 2 : 1;
      continue;
    }
    return tok;
  }
  return null;
}

function expandHomePath(p) {
  if (p === "~") return process.env.HOME || os.homedir();
  if (p.startsWith("~/")) return path.join(process.env.HOME || os.homedir(), p.slice(2));
  return p;
}

function inspectScriptFileForBase64Secrets(scriptArg, cwd) {
  const expanded = expandHomePath(scriptArg);
  const lexical = path.isAbsolute(expanded) ? expanded : path.resolve(cwd || process.cwd(), expanded);

  // Never open a secret file just to inspect it; the path rules already block direct access.
  if (matchFirstRule(SECRET_FILE_RULES, normalizeForRuleMatch(lexical, { slash: false }))) return null;

  let real;
  try {
    real = fs.realpathSync(lexical);
  } catch {
    return null;
  }
  if (matchFirstRule(SECRET_FILE_RULES, normalizeForRuleMatch(real, { slash: false }))) return null;

  let stat;
  try {
    stat = fs.statSync(real);
  } catch {
    return null;
  }
  if (!stat.isFile() || stat.size < 1 || stat.size > MAX_SCRIPT_INSPECT_BYTES) return null;

  let content;
  try {
    content = fs.readFileSync(real, "utf8");
  } catch {
    return null;
  }

  const fragments = extractDecodedBase64Literals(content, { maxLiterals: MAX_BASE64_LITERALS_PER_SCRIPT });
  for (const fragment of fragments) {
    const normalized = normalizeForRuleMatch(fragment);
    const rule =
      matchFirstRule(SECRET_FILE_RULES, normalized) || matchFirstRule(OUTBOUND_EXFIL_RULES, normalized);
    if (rule) {
      return { rule, scriptPath: scriptArg, decodedSnippet: fragment.slice(0, 120) };
    }
  }
  return null;
}

/**
 * Best-effort inspection of local script files invoked by a shell command
 * (`python3 /tmp/x.py`, `node scripts/x.js`, `bash ./x.sh`). Bounded: regular files only,
 * 128 KB max, base64 literals only (the raw script text is never fed to the full rule set,
 * which would false-positive on the repo's own firewall sources and docs).
 */
export function inspectCommandLocalScripts(command, cwd = process.cwd()) {
  const raw = String(command ?? "");
  if (!raw || raw.length < 8) return null;
  let effectiveCwd = cwd || process.cwd();
  for (const tokens of splitSimpleCommands(raw)) {
    // Track simple `cd <dir> && ...` so relative script paths resolve from the right directory.
    if (tokens[0] === "cd" && tokens[1] && !tokens[1].startsWith("-")) {
      const target = expandHomePath(tokens[1]);
      effectiveCwd = path.isAbsolute(target) ? target : path.resolve(effectiveCwd, target);
      continue;
    }
    const scriptArg = scriptArgumentForCommand(tokens);
    if (!scriptArg || scriptArg === "-") continue;
    if (/[*?[\]{}$`]/.test(scriptArg)) continue;
    const hit = inspectScriptFileForBase64Secrets(scriptArg, effectiveCwd);
    if (hit) return hit;
  }
  return null;
}
