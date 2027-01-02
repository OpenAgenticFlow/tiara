import crypto from "node:crypto";
import fs from "node:fs";
import { verifyAnchorCosignature } from "./audit-anchor.mjs";
import { appendJsonl } from "./jsonl.mjs";
import { opentiaraStatePath } from "./paths.mjs";

export const GENESIS_HASH = "0".repeat(64);
export const DEFAULT_AUDIT_LOG_PATH = opentiaraStatePath("audit.jsonl");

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

function loadEntriesFromInput(input) {
  if (Array.isArray(input)) return input;
  if (typeof input === "string") {
    if (!fs.existsSync(input)) return [];
    const lines = fs
      .readFileSync(input, "utf8")
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0);
    return lines.map((l) => JSON.parse(l));
  }
  return null;
}

function parseAnchorInput(anchorInput) {
  if (!anchorInput) return null;
  if (typeof anchorInput === "object") return anchorInput;
  if (typeof anchorInput === "string") {
    if (!fs.existsSync(anchorInput)) {
      throw new Error(`Anchor file not found: ${anchorInput}`);
    }
    const raw = fs.readFileSync(anchorInput, "utf8").trim();
    if (!raw) throw new Error("Anchor file is empty.");
    const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
    return JSON.parse(lines[lines.length - 1]);
  }
  return null;
}

/**
 * Verifies an AuditLog file/array against an external HHP-AUDIT-ANCHOR-V1 record.
 * Detects truncation, head-hash rewrite, and invalid P-256 co-signatures.
 */
export function verifyAuditAgainstAnchor(input, anchorInput, { publicKeySpki = null } = {}) {
  // Read/parse disk JSONL at most once so chain verification and anchor lookup share the same array.
  let loadedEntries = null;
  if (typeof input === "string") {
    if (!fs.existsSync(input)) {
      loadedEntries = [];
    } else {
      const lines = fs
        .readFileSync(input, "utf8")
        .split(/\r?\n/)
        .filter((l) => l.trim().length > 0);
      loadedEntries = [];
      for (let i = 0; i < lines.length; i += 1) {
        try {
          loadedEntries.push(JSON.parse(lines[i]));
        } catch {
          return {
            valid: false,
            code: "CHAIN_BROKEN",
            count: lines.length,
            brokenAtSeq: i + 1,
            reason: `Malformed JSON at line ${i + 1}`,
            anchoredSeq: null,
            anchoredHash: null,
            cosigned: false,
          };
        }
      }
    }
  } else if (Array.isArray(input)) {
    loadedEntries = input;
  }

  const chainResult = verifyAuditChain(loadedEntries ?? input);
  if (!chainResult.valid) {
    return { ...chainResult, code: "CHAIN_BROKEN", anchoredSeq: null, anchoredHash: null, cosigned: false };
  }
  let anchor;
  try {
    anchor = parseAnchorInput(anchorInput);
  } catch (err) {
    return {
      valid: false,
      code: "INVALID_ANCHOR",
      count: chainResult.count,
      brokenAtSeq: null,
      reason: err.message,
      headHash: chainResult.headHash,
    };
  }
  if (!anchor || typeof anchor.seq !== "number" || typeof anchor.headHash !== "string") {
    return {
      valid: false,
      code: "INVALID_ANCHOR",
      count: chainResult.count,
      brokenAtSeq: null,
      reason: "Anchor record must contain numeric seq and string headHash.",
      headHash: chainResult.headHash,
    };
  }

  const hasCosig = Boolean(anchor.cosignature && anchor.cosignature.signature);
  if (hasCosig && (publicKeySpki || anchor.cosignature?.publicKeySpki)) {
    const sigOk = verifyAnchorCosignature(anchor, {
      publicKeySpki: publicKeySpki || anchor.cosignature.publicKeySpki,
    });
    if (!sigOk) {
      return {
        valid: false,
        code: "INVALID_ANCHOR_COSIGNATURE",
        count: chainResult.count,
        brokenAtSeq: anchor.seq,
        reason: "INVALID_ANCHOR_COSIGNATURE",
        headHash: chainResult.headHash,
        cosigned: true,
      };
    }
  } else if (publicKeySpki && !hasCosig) {
    return {
      valid: false,
      code: "INVALID_ANCHOR_COSIGNATURE",
      count: chainResult.count,
      brokenAtSeq: anchor.seq,
      reason: "Anchor record is missing expected co-signature.",
      headHash: chainResult.headHash,
      cosigned: false,
    };
  }

  const entries = loadedEntries || loadEntriesFromInput(input) || [];
  const anchoredEntry = entries.find((e) => e && e.seq === anchor.seq);
  if (!anchoredEntry) {
    return {
      valid: false,
      code: "ANCHOR_TRUNCATED_OR_MISSING",
      count: chainResult.count,
      brokenAtSeq: anchor.seq,
      reason: `Audit log is truncated or missing anchored seq ${anchor.seq}.`,
      headHash: chainResult.headHash,
      anchoredSeq: anchor.seq,
      anchoredHash: anchor.headHash,
      cosigned: hasCosig,
    };
  }

  const expectedBuf = Buffer.from(String(anchor.headHash), "utf8");
  const actualBuf = Buffer.from(String(anchoredEntry.hash || ""), "utf8");
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return {
      valid: false,
      code: "ANCHOR_HASH_MISMATCH",
      count: chainResult.count,
      brokenAtSeq: anchor.seq,
      reason: `Entry hash at seq ${anchor.seq} does not match anchored headHash.`,
      headHash: chainResult.headHash,
      anchoredSeq: anchor.seq,
      anchoredHash: anchor.headHash,
      cosigned: hasCosig,
    };
  }

  return {
    valid: true,
    code: null,
    count: chainResult.count,
    brokenAtSeq: null,
    reason: null,
    headHash: chainResult.headHash,
    anchoredSeq: anchor.seq,
    anchoredHash: anchor.headHash,
    cosigned: hasCosig,
  };
}

/**
 * Tamper-evident, secret-redacted, SHA-256 hash-chained security audit log.
 */
export class AuditLog {
  #filePath;
  #maxEntries;
  #entries = [];
  #headOffset = 0;
  #seq = 0;
  #lastHash = GENESIS_HASH;
  #anchorSeq = 0;
  #anchorPrevHash = GENESIS_HASH;

  constructor({ filePath = null, maxEntries = 2000 } = {}) {
    this.#filePath = filePath || null;
    this.#maxEntries = Math.max(1, Number(maxEntries) || 2000);
    this.#loadExisting();
  }

  #activeCount() {
    return this.#entries.length - this.#headOffset;
  }

  #compactEntries() {
    if (this.#headOffset === 0) return;
    this.#entries = this.#entries.slice(this.#headOffset);
    this.#headOffset = 0;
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
      ...(process.env.OPENTIARA_MESH_NODE_ID
        ? { hostLabel: String(process.env.OPENTIARA_MESH_NODE_ID).trim().slice(0, 96) }
        : {}),
      prevHash,
    };
    const hash = computeEntryHash(prevHash, body);
    const entry = Object.freeze({ ...body, hash });

    this.#seq = seq;
    this.#lastHash = hash;
    this.#entries.push(entry);
    // O(1) amortized eviction via head-offset cursor (avoids O(N) Array.shift on every record)
    if (this.#activeCount() > this.#maxEntries) {
      const evicted = this.#entries[this.#headOffset];
      this.#entries[this.#headOffset] = undefined;
      this.#headOffset += 1;
      if (evicted) {
        this.#anchorSeq = evicted.seq;
        this.#anchorPrevHash = evicted.hash;
      }
      if (this.#headOffset >= 256 && this.#headOffset * 2 >= this.#entries.length) {
        this.#compactEntries();
      }
    }

    if (this.#filePath) {
      appendJsonl(this.#filePath, entry);
    }

    return entry;
  }

  getHead() {
    return {
      seq: this.#seq,
      headHash: this.#lastHash,
      count: this.#activeCount(),
      anchorSeq: this.#anchorSeq,
      anchorPrevHash: this.#anchorPrevHash,
    };
  }

  getEntryBySeq(seq) {
    const targetSeq = Number(seq);
    if (!Number.isInteger(targetSeq) || targetSeq < 1) return null;
    for (let i = this.#headOffset; i < this.#entries.length; i += 1) {
      const e = this.#entries[i];
      if (e && e.seq === targetSeq) return e;
    }
    if (this.#filePath && fs.existsSync(this.#filePath)) {
      try {
        const lines = fs
          .readFileSync(this.#filePath, "utf8")
          .split(/\r?\n/)
          .filter((l) => l.trim().length > 0);
        for (const line of lines) {
          const parsed = JSON.parse(line);
          if (parsed && parsed.seq === targetSeq) return parsed;
        }
      } catch {
        return null;
      }
    }
    return null;
  }

  list({ limit = 100 } = {}) {
    const n = Math.max(1, Math.min(this.#maxEntries, Number(limit) || 100));
    const start = Math.max(this.#headOffset, this.#entries.length - n);
    const out = [];
    for (let i = this.#entries.length - 1; i >= start; i -= 1) {
      out.push(this.#entries[i]);
    }
    return out;
  }

  verify() {
    if (this.#filePath) return verifyAuditChain(this.#filePath);
    this.#compactEntries();
    return verifyAuditChain(this.#entries, {
      anchorSeq: this.#anchorSeq,
      anchorPrevHash: this.#anchorPrevHash,
    });
  }

  exportJsonl() {
    if (this.#filePath && fs.existsSync(this.#filePath)) {
      return fs.readFileSync(this.#filePath, "utf8");
    }
    this.#compactEntries();
    return this.#entries.map((e) => JSON.stringify(e)).join("\n") + (this.#entries.length ? "\n" : "");
  }
}
