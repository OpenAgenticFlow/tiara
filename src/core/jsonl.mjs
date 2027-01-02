/**
 * Shared JSONL persistence helpers for OpenVeto's local append-only logs
 * (`audit.jsonl`, `audit-anchor.jsonl`, `ledger.jsonl`, `privacy-receipt.jsonl`).
 *
 * Hot-path optimization: caches verified parent directories and `0600` file paths
 * (bounded to 256 entries) so repeated appends skip redundant `mkdirSync`/`chmodSync`
 * syscalls while still enforcing `0700`/`0600` on new or externally recreated files.
 */

import fs from "node:fs";
import path from "node:path";

const MAX_CACHE_ENTRIES = 256;
const verifiedDirs = new Set();
const verifiedFiles = new Set();

function remember(cache, key) {
  if (cache.size >= MAX_CACHE_ENTRIES) {
    const oldest = cache.values().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.add(key);
}

/**
 * Appends one or more records to a JSONL file. Accepts objects or pre-serialized strings.
 * Returns the number of records appended.
 */
export function appendJsonl(filePath, records, { mode = 0o600, dirMode = 0o700 } = {}) {
  const list = Array.isArray(records) ? records : [records];
  if (list.length === 0) return 0;

  const dir = path.dirname(filePath);
  const dirKey = `${dir}:${dirMode}`;
  const fileKey = `${filePath}:${mode}`;

  if (!verifiedDirs.has(dirKey)) {
    fs.mkdirSync(dir, { recursive: true, mode: dirMode });
    remember(verifiedDirs, dirKey);
  }

  const payload = `${list.map((record) => (typeof record === "string" ? record : JSON.stringify(record))).join("\n")}\n`;
  try {
    fs.appendFileSync(filePath, payload, { mode });
  } catch (err) {
    if (err?.code === "ENOENT") {
      verifiedDirs.delete(dirKey);
      verifiedFiles.delete(fileKey);
      fs.mkdirSync(dir, { recursive: true, mode: dirMode });
      remember(verifiedDirs, dirKey);
      fs.appendFileSync(filePath, payload, { mode });
    } else {
      throw err;
    }
  }

  if (!verifiedFiles.has(fileKey)) {
    try {
      fs.chmodSync(filePath, mode);
    } catch {
      // Ignore chmod on filesystems without POSIX permissions (e.g. Windows)
    }
    remember(verifiedFiles, fileKey);
  }

  return list.length;
}

/**
 * Reads a JSONL file, skipping blank and malformed lines. Missing or unreadable files
 * yield an empty array.
 */
export function readJsonl(filePath) {
  let raw;
  try {
    raw = fs.readFileSync(filePath, "utf8");
  } catch {
    return [];
  }
  const records = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      records.push(JSON.parse(trimmed));
    } catch {
      // Skip malformed lines; hash-chain verification has its own strict reader.
    }
  }
  return records;
}
