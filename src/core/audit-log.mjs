import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const GENESIS_HASH = "0".repeat(64);
export const DEFAULT_AUDIT_LOG_PATH = path.join(
  process.env.OPENTIARA_HOME || path.join(os.homedir(), ".opentiara"),
  "audit.jsonl",
);

const SENSITIVE_KEY_RE = /(?:secret|password|passwd|token|otp|code|cookie|authorization|private)/i;
const SENSITIVE_NOTE_PATTERNS = [
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]"],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/g, "[REDACTED_GH_TOKEN]"],
  [/\bsk-[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_API_KEY]"],
  [/(\b(?:password|passwd|secret|token|otp)\s*[:=]\s*)([^\s,;]+)/gi, "$1[REDACTED]"],
];

function redactNote(value) {
  let out = String(value || "").slice(0, 240);
  for (const [rx, replacement] of SENSITIVE_NOTE_PATTERNS) {
    out = out.replace(rx, replacement);
  }
  return out;
}

function redactMeta(value, depth = 0) {
  if (value === null || value === undefined || depth > 5) return value ?? null;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 32).map((item) => redactMeta(item, depth + 1));
  }
  if (typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (SENSITIVE_KEY_RE.test(key)) {
        out[key] = "[REDACTED]";
      } else {
        out[key] = redactMeta(value[key], depth + 1);
      }
    }
    return out;
  }
  return null;
}

export function computeEntryHash(prevHash, entryWithoutHash) {
  return crypto
    .createHash("sha256")
    .update(`${prevHash}\n${JSON.stringify(entryWithoutHash)}`, "utf8")
    .digest("hex");
}

/**
 * Verifies the SHA-256 hash chain of an AuditLog entry array or JSONL file.
 */
export function verifyAuditChain(
  input,
  { anchorSeq = 0, anchorPrevHash = GENESIS_HASH } = {},
) {
  let entries;
  if (typeof input === "string") {
    if (!fs.existsSync(input)) {
      return { valid: true, count: 0, brokenAtSeq: null, reason: null };
    }
    const raw = fs.readFileSync(input, "utf8");
    const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
    entries = [];
    for (let i = 0; i < lines.length; i += 1) {
      try {
        entries.push(JSON.parse(lines[i]));
      } catch {
        return {
          valid: false,
          count: lines.length,
          brokenAtSeq: i + 1,
          reason: `Malformed JSON at line ${i + 1}`,
        };
      }
    }
  } else if (Array.isArray(input)) {
    entries = input;
  } else {
    return { valid: false, count: 0, brokenAtSeq: 1, reason: "Invalid audit log input" };
  }

  let expectedPrev = anchorPrevHash || GENESIS_HASH;
  const baseSeq = Number.isInteger(anchorSeq) && anchorSeq >= 0 ? anchorSeq : 0;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    const expectedSeq = baseSeq + i + 1;
    if (!entry || typeof entry !== "object") {
      return { valid: false, count: entries.length, brokenAtSeq: expectedSeq, reason: "Non-object entry" };
    }
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        count: entries.length,
        brokenAtSeq: expectedSeq,
        reason: `Sequence mismatch: expected ${expectedSeq}, got ${entry.seq}`,
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        count: entries.length,
        brokenAtSeq: expectedSeq,
        reason: "prevHash chain link mismatch",
      };
    }
    const { hash, ...rest } = entry;
    const recomputed = computeEntryHash(expectedPrev, rest);
    if (hash !== recomputed) {
      return {
        valid: false,
        count: entries.length,
        brokenAtSeq: expectedSeq,
        reason: "Entry SHA-256 hash mismatch (tampering detected)",
      };
    }
    expectedPrev = hash;
  }

  return {
    valid: true,
    count: entries.length,
    brokenAtSeq: null,
    reason: null,
    headHash: expectedPrev,
  };
}

/**
 * Tamper-evident, secret-redacted, SHA-256 hash-chained security audit log.
 */
export class AuditLog {
  #filePath;
  #maxEntries;
  #entries = [];
  #seq = 0;
  #lastHash = GENESIS_HASH;
  #anchorSeq = 0;
  #anchorPrevHash = GENESIS_HASH;

  constructor({ filePath = null, maxEntries = 2000 } = {}) {
    this.#filePath = filePath || null;
    this.#maxEntries = maxEntries;
    this.#loadExisting();
  }

  #loadExisting() {
    if (!this.#filePath || !fs.existsSync(this.#filePath)) return;
    try {
      const lines = fs
        .readFileSync(this.#filePath, "utf8")
        .split(/\r?\n/)
        .filter((l) => l.trim().length > 0);
      for (const line of lines) {
        const parsed = JSON.parse(line);
        if (parsed && typeof parsed.hash === "string" && typeof parsed.seq === "number") {
          this.#entries.push(parsed);
          this.#seq = parsed.seq;
          this.#lastHash = parsed.hash;
        }
      }
      if (this.#entries.length > this.#maxEntries) {
        const dropCount = this.#entries.length - this.#maxEntries;
        const lastDropped = this.#entries[dropCount - 1];
        if (lastDropped) {
          this.#anchorSeq = lastDropped.seq;
          this.#anchorPrevHash = lastDropped.hash;
        }
        this.#entries = this.#entries.slice(dropCount);
      }
    } catch {
      // Preserve safety without crashing startup
    }
  }

  get filePath() {
    return this.#filePath;
  }

  record({
    event,
    agent = "",
    ticketId = "",
    origin = "",
    action = "",
    status = "",
    decision = "",
    approvalDigest = "",
    note = "",
    meta = null,
  } = {}) {
    const seq = this.#seq + 1;
    const prevHash = this.#lastHash;
    const body = {
      seq,
      at: new Date().toISOString(),
      event: String(event || "unknown"),
      agent: String(agent || ""),
      ticketId: String(ticketId || ""),
      origin: String(origin || ""),
      action: String(action || ""),
      status: String(status || ""),
      decision: String(decision || ""),
      approvalDigest: String(approvalDigest || ""),
      note: redactNote(note),
      meta: meta ? redactMeta(meta) : null,
      prevHash,
    };
    const hash = computeEntryHash(prevHash, body);
    const entry = Object.freeze({ ...body, hash });

    this.#seq = seq;
    this.#lastHash = hash;
    this.#entries.push(entry);
    if (this.#entries.length > this.#maxEntries) {
      const evicted = this.#entries.shift();
      if (evicted) {
        this.#anchorSeq = evicted.seq;
        this.#anchorPrevHash = evicted.hash;
      }
    }

    if (this.#filePath) {
      fs.mkdirSync(path.dirname(this.#filePath), { recursive: true, mode: 0o700 });
      fs.appendFileSync(this.#filePath, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
      try {
        fs.chmodSync(this.#filePath, 0o600);
      } catch {
        // Ignore chmod on Windows
      }
    }

    return entry;
  }

  list({ limit = 100 } = {}) {
    const n = Math.max(1, Math.min(this.#maxEntries, Number(limit) || 100));
    return this.#entries.slice(-n).reverse();
  }

  verify() {
    return this.#filePath
      ? verifyAuditChain(this.#filePath)
      : verifyAuditChain(this.#entries, {
          anchorSeq: this.#anchorSeq,
          anchorPrevHash: this.#anchorPrevHash,
        });
  }

  exportJsonl() {
    if (this.#filePath && fs.existsSync(this.#filePath)) {
      return fs.readFileSync(this.#filePath, "utf8");
    }
    return this.#entries.map((e) => JSON.stringify(e)).join("\n") + (this.#entries.length ? "\n" : "");
  }
}
