import { execFile } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { extractOtpCode } from "../../src/vault/index.mjs";

export const APPLE_EPOCH_MS = Date.UTC(2001, 0, 1, 0, 0, 0);

const STOP_WORDS = new Set([
  "http",
  "https",
  "www",
  "com",
  "org",
  "net",
  "edu",
  "gov",
  "io",
  "co",
  "example",
  "localhost",
]);

/**
 * Converts a macOS Messages `chat.db` `message.date` value (nanoseconds since
 * 2001-01-01 on High Sierra+, or seconds on legacy macOS) to Unix epoch ms.
 */
export function appleTimestampToMs(rawDate) {
  const num = Number(rawDate);
  if (!Number.isFinite(num) || num <= 0) {
    return 0;
  }
  if (num > 1e12) {
    return APPLE_EPOCH_MS + Math.floor(num / 1_000_000);
  }
  return APPLE_EPOCH_MS + Math.floor(num * 1000);
}

/**
 * Converts Unix epoch ms to Apple CoreData nanoseconds since 2001-01-01.
 */
export function msToAppleNs(ms) {
  const num = Number(ms);
  if (!Number.isFinite(num)) {
    return 0;
  }
  return Math.max(0, Math.floor((num - APPLE_EPOCH_MS) * 1_000_000));
}

/**
 * Derives lowercase alphanumeric matching tokens (length >= 3, excluding generic
 * URL/domain stop-words) from an origin URL and optional serviceHint.
 */
export function extractMatchTokens(origin, serviceHint = "") {
  const rawParts = [];

  if (typeof origin === "string" && origin.trim().length > 0) {
    try {
      const parsed = new URL(origin.trim());
      rawParts.push(parsed.hostname);
    } catch {
      rawParts.push(origin);
    }
  }

  if (typeof serviceHint === "string" && serviceHint.trim().length > 0) {
    rawParts.push(serviceHint);
  }

  const seen = new Set();
  const tokens = [];
  for (const part of rawParts) {
    const pieces = String(part).toLowerCase().split(/[^a-z0-9]+/);
    for (const token of pieces) {
      if (token.length < 3 || STOP_WORDS.has(token)) continue;
      if (!seen.has(token)) {
        seen.add(token);
        tokens.push(token);
      }
    }
  }
  return tokens;
}

function runExecFile(execFileFn, file, args, options) {
  // Support both Node's callback-style execFile(file, args, opts, cb) and Promise-returning mocks.
  if (execFileFn.length >= 4 || execFileFn === execFile) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const maybePromise = execFileFn(file, args, options, (err, stdout, stderr) => {
        if (settled) return;
        settled = true;
        if (err) {
          err.stdout = err.stdout ?? stdout;
          err.stderr = err.stderr ?? stderr;
          reject(err);
        } else {
          resolve({ stdout: stdout ?? "", stderr: stderr ?? "" });
        }
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(
          (res) => {
            if (settled) return;
            settled = true;
            resolve(
              typeof res === "string"
                ? { stdout: res, stderr: "" }
                : { stdout: res?.stdout ?? "", stderr: res?.stderr ?? "" },
            );
          },
          (err) => {
            if (settled) return;
            settled = true;
            reject(err);
          },
        );
      }
    });
  }

  return Promise.resolve(execFileFn(file, args, options)).then((res) =>
    typeof res === "string"
      ? { stdout: res, stderr: "" }
      : { stdout: res?.stdout ?? "", stderr: res?.stderr ?? "" },
  );
}

function classifySqliteError(err) {
  const code = String(err?.code || "");
  const msg = String(err?.stderr || err?.message || "");
  if (
    code === "EACCES" ||
    code === "EPERM" ||
    /authorization denied|operation not permitted|permission denied/i.test(msg)
  ) {
    return {
      code: "PERMISSION_DENIED",
      message: "Full Disk Access is required to read ~/Library/Messages/chat.db.",
    };
  }
  if (
    code === "ENOENT" ||
    /SQLITE_CANTOPEN|unable to open database|no such file/i.test(msg)
  ) {
    return {
      code: "CHAT_DB_UNAVAILABLE",
      message: "macOS Messages chat.db is unavailable or unreadable.",
    };
  }
  return {
    code: "CHAT_DB_UNAVAILABLE",
    message: "Failed to query macOS Messages chat.db.",
  };
}

/**
 * Queries macOS Messages `chat.db` in read-only mode via `/usr/bin/sqlite3 -readonly -json`
 * with zero shell interpolation.
 */
export async function queryChatDbRows({
  dbPath = path.join(os.homedir(), "Library/Messages/chat.db"),
  sinceMs = 0,
  limit = 25,
  execFileFn = execFile,
} = {}) {
  const safeLimit = Math.max(1, Math.min(100, Math.floor(Number(limit) || 25)));
  const sinceAppleNs = msToAppleNs(sinceMs);
  if (!Number.isFinite(sinceAppleNs)) {
    const err = new Error("Invalid sinceMs timestamp for chat.db query.");
    err.code = "INVALID_SINCE_MS";
    throw err;
  }

  const sql = [
    "SELECT m.ROWID AS rowId,",
    "       m.text AS text,",
    "       m.date AS rawDate,",
    "       COALESCE(h.id, '') AS sender",
    "FROM message m",
    "LEFT JOIN handle h ON m.handle_id = h.ROWID",
    "WHERE m.is_from_me = 0",
    "  AND COALESCE(m.text, '') != ''",
    `  AND (CASE WHEN m.date > 100000000000 THEN m.date ELSE m.date * 1000000000 END) >= ${sinceAppleNs}`,
    "ORDER BY m.ROWID ASC",
    `LIMIT ${safeLimit};`,
  ].join(" ");

  let stdout;
  try {
    const res = await runExecFile(
      execFileFn,
      "/usr/bin/sqlite3",
      ["-readonly", "-json", String(dbPath), sql],
      { encoding: "utf8", timeout: 5000, maxBuffer: 1024 * 1024 },
    );
    stdout = res.stdout;
  } catch (err) {
    const classified = classifySqliteError(err);
    const wrapped = new Error(classified.message);
    wrapped.code = classified.code;
    throw wrapped;
  }

  let parsed;
  try {
    const trimmed = String(stdout || "").trim();
    parsed = trimmed ? JSON.parse(trimmed) : [];
  } catch {
    const wrapped = new Error("Invalid JSON output from sqlite3.");
    wrapped.code = "CHAT_DB_UNAVAILABLE";
    throw wrapped;
  }

  if (!Array.isArray(parsed)) return [];
  return parsed.map((row) => ({
    rowId: Number(row.rowId ?? row.ROWID),
    text: String(row.text ?? ""),
    sender: String(row.sender ?? ""),
    timestampMs:
      row.timestampMs !== undefined && Number.isFinite(Number(row.timestampMs))
        ? Number(row.timestampMs)
        : appleTimestampToMs(row.rawDate ?? row.date),
  }));
}

/**
 * Issue #1: Scoped macOS iMessage/SMS `chat.db` Blind OTP provider.
 * Strictly zero-leak: never logs or returns raw message text, sender, or OTP digits.
 */
export function createImessageOtpProvider({
  vault,
  handoffQueue = null,
  dbPath = path.join(os.homedir(), "Library/Messages/chat.db"),
  pollIntervalMs = 1500,
  clockSkewMs = 2000,
  defaultChallengeTtlMs = 120_000,
  allowUnscopedSingleChallenge = false,
  platform = process.platform,
  queryRows = null,
  logger = console.error,
} = {}) {
  if (!vault || typeof vault.listActiveChallenges !== "function" || typeof vault.deliverWebhook !== "function") {
    throw new Error("createImessageOtpProvider requires a BlindOtpVault instance.");
  }

  let timer = null;
  let running = false;
  let polling = false;
  let lastError = null;
  let deliveredCount = 0;
  const seenRowIds = new Set();

  function rememberRowId(rowId) {
    if (rowId === undefined || rowId === null) return;
    seenRowIds.add(rowId);
    if (seenRowIds.size > 2000) {
      const oldest = seenRowIds.values().next().value;
      seenRowIds.delete(oldest);
    }
  }

  function resolveChallengeStartMs(challenge) {
    const ticket = handoffQueue?.getTicket?.(challenge.runId);
    const parsedCreated = ticket?.createdAt ? Date.parse(ticket.createdAt) : NaN;
    if (Number.isFinite(parsedCreated)) {
      return {
        challengeStartMs: parsedCreated,
        serviceHint: ticket?.serviceHint || "",
      };
    }
    return {
      challengeStartMs: Number(challenge.expiresAt) - defaultChallengeTtlMs,
      serviceHint: ticket?.serviceHint || "",
    };
  }

  async function pollOnce() {
    const active = vault.listActiveChallenges();
    if (active.length === 0) {
      return { active: false, queried: false, delivered: [] };
    }

    if (platform !== "darwin" && typeof queryRows !== "function") {
      lastError = {
        code: "UNSUPPORTED_PLATFORM",
        message: "macOS chat.db reader requires darwin",
      };
      return {
        active: true,
        queried: false,
        error: lastError,
        delivered: [],
      };
    }

    const challengeContexts = active.map((challenge) => {
      const { challengeStartMs, serviceHint } = resolveChallengeStartMs(challenge);
      const tokens = extractMatchTokens(challenge.allowedOrigin, serviceHint);
      return {
        challenge,
        challengeStartMs,
        tokens,
        consumedInPoll: false,
      };
    });

    const earliestSinceMs =
      Math.min(...challengeContexts.map((c) => c.challengeStartMs)) - clockSkewMs;

    let rows;
    try {
      rows =
        typeof queryRows === "function"
          ? await queryRows({ dbPath, sinceMs: earliestSinceMs })
          : await queryChatDbRows({ dbPath, sinceMs: earliestSinceMs });
      lastError = null;
    } catch (err) {
      lastError = {
        code: err?.code || "CHAT_DB_UNAVAILABLE",
        message: err?.message || "Failed to query macOS Messages chat.db.",
      };
      return {
        active: true,
        queried: false,
        error: lastError,
        delivered: [],
      };
    }

    const delivered = [];
    for (const row of Array.isArray(rows) ? rows : []) {
      const rowId = row?.rowId ?? row?.ROWID;
      if (rowId !== undefined && rowId !== null && seenRowIds.has(rowId)) {
        continue;
      }
      const text = String(row?.text ?? "");
      if (!extractOtpCode(text)) {
        continue;
      }

      const timestampMs =
        row?.timestampMs !== undefined && Number.isFinite(Number(row.timestampMs))
          ? Number(row.timestampMs)
          : appleTimestampToMs(row?.rawDate ?? row?.date);
      const haystack = `${text} ${String(row?.sender ?? "")}`.toLowerCase();

      for (const ctx of challengeContexts) {
        if (ctx.consumedInPoll) continue;
        if (timestampMs < ctx.challengeStartMs - clockSkewMs) continue;

        const tokenMatched =
          ctx.tokens.length > 0 && ctx.tokens.some((tok) => haystack.includes(tok));
        const unscopedAllowed =
          allowUnscopedSingleChallenge === true &&
          active.length === 1 &&
          ctx.tokens.length === 0;

        if (!tokenMatched && !unscopedAllowed) {
          continue;
        }

        try {
          const receipt = await vault.deliverWebhook({
            runId: ctx.challenge.runId,
            origin: ctx.challenge.allowedOrigin,
            message: text,
            source: "imessage_chat_db",
          });
          ctx.consumedInPoll = true;
          rememberRowId(rowId);
          deliveredCount += 1;
          delivered.push({
            runId: receipt.runId,
            origin: receipt.origin,
            masked: receipt.masked,
            rowId,
          });
        } catch (err) {
          // Isolate per-row delivery errors (e.g., concurrent expiry or mismatch) without exposing row text/digits.
          logger?.(
            `[imessage-otp] Delivery skipped for ${ctx.challenge.runId} (${err?.code || "DELIVERY_ERROR"})`,
          );
        }
        break;
      }
    }

    return {
      active: true,
      queried: true,
      delivered,
    };
  }

  function start() {
    if (running) return;
    running = true;
    const interval = Math.max(250, Number(pollIntervalMs) || 1500);
    timer = setInterval(() => {
      if (polling || !running) return;
      polling = true;
      void pollOnce()
        .catch(() => {})
        .finally(() => {
          polling = false;
        });
    }, interval);
    timer.unref?.();
  }

  function stop() {
    running = false;
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
  }

  function isActive() {
    return running;
  }

  function getStatus() {
    return {
      running,
      platform,
      dbPath,
      pollIntervalMs,
      deliveredCount,
      lastError,
    };
  }

  return {
    start,
    stop,
    pollOnce,
    isActive,
    getStatus,
  };
}
