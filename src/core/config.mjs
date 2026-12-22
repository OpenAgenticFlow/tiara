import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_STATE_DIR =
  process.env.OPENTIARA_HOME || path.join(os.homedir(), ".opentiara");

export const DEFAULT_CONFIG_PATH = path.join(DEFAULT_STATE_DIR, "config.json");
export const DEFAULT_HUB_TOKEN_PATH = path.join(DEFAULT_STATE_DIR, "hub-token");
export const DEFAULT_SESSION_STORE_PATH = path.join(DEFAULT_STATE_DIR, "sessions.json");
export const DEFAULT_DEVICE_STORE_PATH = path.join(DEFAULT_STATE_DIR, "devices.json");

const ALLOWED_CONFIG_KEYS = new Set([
  "host",
  "port",
  "cdpUrl",
  "autoConnect",
  "launchChrome",
  "tunnel",
  "publicUrl",
  "imessageOtp",
  "persistentPair",
  "requireDeviceSignature",
  "enforceSignedCritical",
]);

function writePrivateFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // Ignore chmod on Windows
  }
}

/**
 * Loads non-secret OpenTiara Hub preferences from `~/.opentiara/config.json`.
 */
export function loadConfig(configPath = DEFAULT_CONFIG_PATH) {
  try {
    if (!configPath || !fs.existsSync(configPath)) return {};
    const parsed = JSON.parse(fs.readFileSync(configPath, "utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const safe = {};
    for (const key of ALLOWED_CONFIG_KEYS) {
      if (parsed[key] !== undefined) safe[key] = parsed[key];
    }
    return safe;
  } catch {
    return {};
  }
}

/**
 * Persists non-secret OpenTiara Hub preferences strictly at mode 0600.
 * Tokens and secrets are intentionally stripped and never written to config.json.
 */
export function saveConfig(partial = {}, configPath = DEFAULT_CONFIG_PATH) {
  const existing = loadConfig(configPath);
  const merged = { ...existing };
  for (const key of ALLOWED_CONFIG_KEYS) {
    if (partial[key] !== undefined) {
      merged[key] = partial[key];
    }
  }
  writePrivateFile(configPath, `${JSON.stringify(merged, null, 2)}\n`);
  return merged;
}

/**
 * Loads or generates a persistent 256-bit base64url Hub pairing token stored at mode 0600.
 */
export function loadOrCreateHubToken({ filePath = DEFAULT_HUB_TOKEN_PATH } = {}) {
  if (filePath && fs.existsSync(filePath)) {
    const existing = fs.readFileSync(filePath, "utf8").trim();
    if (/^[A-Za-z0-9_-]{24,128}$/.test(existing)) {
      return existing;
    }
  }
  const generated = crypto.randomBytes(24).toString("base64url");
  if (filePath) {
    writePrivateFile(filePath, `${generated}\n`);
  }
  return generated;
}

function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value ?? ""), "utf8").digest("hex");
}

/**
 * Stores ONLY SHA-256 hex digests of active browser session cookies (never plaintext tokens).
 * Supports optional disk persistence (mode 0600) so paired phone PWAs survive Hub restarts.
 */
export class PersistentSessionStore {
  #filePath;
  #ttlMs;
  #maxSessions;
  #entries = new Map();

  constructor({
    filePath = null,
    ttlMs = 30 * 24 * 60 * 60 * 1000,
    maxSessions = 32,
  } = {}) {
    this.#filePath = filePath || null;
    this.#ttlMs = ttlMs;
    this.#maxSessions = maxSessions;
    this.#load();
  }

  #load() {
    if (!this.#filePath || !fs.existsSync(this.#filePath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.#filePath, "utf8"));
      if (!Array.isArray(parsed)) return;
      const now = Date.now();
      for (const item of parsed) {
        if (
          item &&
          typeof item.hash === "string" &&
          /^[a-f0-9]{64}$/.test(item.hash) &&
          typeof item.expiresAt === "number" &&
          item.expiresAt > now
        ) {
          this.#entries.set(item.hash, {
            hash: item.hash,
            createdAt: Number(item.createdAt) || now,
            expiresAt: item.expiresAt,
          });
        }
      }
    } catch {
      // Ignore corrupt session file and start fresh
    }
  }

  #save() {
    if (!this.#filePath) return;
    this.#pruneExpired();
    const list = Array.from(this.#entries.values());
    writePrivateFile(this.#filePath, `${JSON.stringify(list, null, 2)}\n`);
  }

  #pruneExpired() {
    const now = Date.now();
    let changed = false;
    for (const [hash, rec] of this.#entries.entries()) {
      if (rec.expiresAt <= now) {
        this.#entries.delete(hash);
        changed = true;
      }
    }
    return changed;
  }

  add(rawSessionToken) {
    this.#pruneExpired();
    if (this.#entries.size >= this.#maxSessions) {
      const oldestKey = this.#entries.keys().next().value;
      if (oldestKey) this.#entries.delete(oldestKey);
    }
    const now = Date.now();
    const hash = sha256Hex(rawSessionToken);
    this.#entries.set(hash, {
      hash,
      createdAt: now,
      expiresAt: now + this.#ttlMs,
    });
    this.#save();
    return hash;
  }

  matches(candidateToken) {
    if (typeof candidateToken !== "string" || candidateToken.length === 0 || this.#entries.size === 0) {
      return false;
    }
    const pruned = this.#pruneExpired();
    if (pruned) this.#save();

    const candidateBuf = Buffer.from(sha256Hex(candidateToken), "hex");
    let matchedHash = null;
    for (const hash of this.#entries.keys()) {
      const storedBuf = Buffer.from(hash, "hex");
      if (storedBuf.length === candidateBuf.length && crypto.timingSafeEqual(candidateBuf, storedBuf)) {
        matchedHash = hash;
      }
    }
    return matchedHash !== null;
  }

  delete(candidateToken) {
    if (typeof candidateToken !== "string" || candidateToken.length === 0) return false;
    const hash = sha256Hex(candidateToken);
    const removed = this.#entries.delete(hash);
    if (removed) this.#save();
    return removed;
  }

  clear() {
    const count = this.#entries.size;
    this.#entries.clear();
    this.#save();
    return count;
  }

  size() {
    this.#pruneExpired();
    return this.#entries.size;
  }
}
