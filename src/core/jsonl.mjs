/**
 * Shared JSONL persistence helpers for OpenTiara's local append-only logs
 * (`audit.jsonl`, `audit-audit-anchor.jsonl`, `ledger.jsonl`, `privacy-receipt.jsonl`).
 *
 * Invariants preserved from the previous per-module copies:
 *   - parent directory is created with mode `0700` (recursive)
 *   - the log file is appended with mode `0600` and chmod'ed best-effort (Windows ignores chmod)
 *   - one JSON object per line, terminated by `\n`
 */

import fs from "node:fs";
import path from "node:path";

/**
 * Appends one or more records to a JSONL file. Accepts objects or pre-serialized strings.
 * Returns the number of records appended. Throws on filesystem errors (callers decide
 * whether to fail loud or swallow, matching their previous inline behavior).
 */
export function appendJsonl(filePath, records, { mode = 0o600, dirMode = 0o700 } = {}) {
  const list = Array.isArray(records) ? records : [records];
  if (list.length === 0) return 0;
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: dirMode });
  const lines = list.map((record) => (typeof record === "string" ? record : JSON.stringify(record)));
  fs.appendFileSync(filePath, `${lines.join("\n")}\n`, { mode });
  try {
    fs.chmodSync(filePath, mode);
  } catch {
    // Ignore chmod on filesystems without POSIX permissions (e.g. Windows)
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
