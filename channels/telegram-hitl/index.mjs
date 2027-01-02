import crypto from "node:crypto";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const ALERT_STATUSES = new Set(["PAUSED_FOR_HUMAN", "AWAITING_OTP", "LIVE_TAKEOVER"]);
const MAX_DEDUPE_KEYS = 500;
const MAX_SHORT_KEYS = 500;
const MAX_CALLBACK_DATA_BYTES = 64;

function isTailscaleCgnatIp(host) {
  const parts = String(host || "").split(".");
  if (parts.length !== 4) return false;
  const octets = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (octets.some((n) => n < 0 || n > 255)) return false;
  return octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127;
}

function assertSafeApiUrl(rawUrl, label = "Telegram apiBaseUrl") {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new SecurityInvariantError(`${label} is required.`, {
      code: "INVALID_CHANNEL_URL",
      statusCode: 400,
    });
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SecurityInvariantError(`Malformed ${label}: ${rawUrl}`, {
      code: "INVALID_CHANNEL_URL",
      statusCode: 400,
    });
  }
  const isHttps = parsed.protocol === "https:";
  const isSafeHttp =
    parsed.protocol === "http:" &&
    (LOOPBACK_HOSTS.has(parsed.hostname) || isTailscaleCgnatIp(parsed.hostname));
  if (!isHttps && !isSafeHttp) {
    throw new SecurityInvariantError(
      `Insecure ${label} protocol disallowed (${parsed.protocol}); use HTTPS or loopback/Tailscale HTTP.`,
      { code: "INSECURE_CHANNEL_URL", statusCode: 400 },
    );
  }
  return parsed.toString().replace(/\/+$/, "");
}

function formatTelegramAlert(ticket) {
  const agent = String(ticket?.agent || "mcp-agent").slice(0, 48);
  const origin = ticket?.origin ? String(ticket.origin).slice(0, 120) : "";

  if (ticket?.status === "AWAITING_OTP") {
    return [
      `OpenTiara · Blind OTP Requested`,
      `Agent: ${agent}`,
      origin ? `Origin: ${origin}` : null,
      `0 secret bytes exposed to LLM. Open Pocket Inbox to deliver OTP.`,
    ]
      .filter(Boolean)
      .join("\n");
  }

  if (ticket?.status === "LIVE_TAKEOVER") {
    const reason = String(ticket?.reason || ticket?.summary || "Live touch takeover").slice(0, 180);
    return [
      `OpenTiara · Live Takeover Active`,
      `Agent: ${agent}`,
      `Reason: ${reason}`,
      origin ? `Origin: ${origin}` : null,
    ]
      .filter(Boolean)
      .join("\n");
  }

  const action = String(ticket?.action || "approval").slice(0, 64);
  const summary = String(ticket?.summary || "Human approval required").slice(0, 180);
  const risk = String(ticket?.riskLevel || "high").toUpperCase();
  return [
    `OpenTiara · PAUSED_FOR_HUMAN [${risk}]`,
    `Agent: ${agent}`,
    `Action: ${action}`,
    `Summary: ${summary}`,
    origin ? `Origin: ${origin}` : null,
  ]
    .filter(Boolean)
    .join("\n");
}

/**
 * Issue #3: Telegram Bot HITL notification and remote approval channel.
 * Enforces strict allowedChatId lock, 64-byte HMAC-signed callback_data cap,
 * and AbortController-driven clean shutdown.
 */
export function createTelegramChannel({
  botToken,
  allowedChatId,
  allowedUserIds = null,
  apiBaseUrl = "https://api.telegram.org",
  publicUrl = null,
  callbackSecret = null,
  callbackTtlSec = 900,
  pollTimeoutSec = 25,
  fetchFn = fetch,
  handoffQueue = null,
  logger = console.error,
} = {}) {
  if (typeof botToken !== "string" || botToken.trim().length === 0) {
    throw new SecurityInvariantError("Telegram botToken is required.", {
      code: "INVALID_TELEGRAM_TOKEN",
      statusCode: 400,
    });
  }

  const cleanBotToken = botToken.trim();
  const cleanChatId = String(allowedChatId ?? "").trim();
  if (cleanChatId.length === 0) {
    throw new SecurityInvariantError("Telegram allowedChatId is required.", {
      code: "INVALID_TELEGRAM_CHAT_ID",
      statusCode: 400,
    });
  }
  const allowedUsersSet =
    Array.isArray(allowedUserIds) && allowedUserIds.length > 0
      ? new Set(allowedUserIds.map((u) => String(u).trim()).filter(Boolean))
      : null;

  function isActorAllowed(fromObj) {
    if (!allowedUsersSet) return true;
    const uid = String(fromObj?.id ?? "").trim();
    return Boolean(uid && allowedUsersSet.has(uid));
  }

  const safeApiBaseUrl = assertSafeApiUrl(apiBaseUrl, "Telegram apiBaseUrl");
  const safePublicUrl = publicUrl ? assertSafeApiUrl(publicUrl, "Telegram publicUrl") : null;
  const hmacKey =
    typeof callbackSecret === "string" && callbackSecret.trim().length > 0
      ? crypto.createHash("sha256").update(callbackSecret.trim(), "utf8").digest()
      : crypto.createHash("sha256").update(`opentiara-tg-v1:${cleanBotToken}`, "utf8").digest();

  const seenKeys = new Set();
  const shortKeyToTicketId = new Map();
  let stopped = false;
  let running = false;
  let activeAbort = null;
  let pollLoopPromise = null;
  let nextOffset = 0;

  function rememberNotificationKey(key) {
    seenKeys.add(key);
    if (seenKeys.size > MAX_DEDUPE_KEYS) {
      const oldest = seenKeys.values().next().value;
      seenKeys.delete(oldest);
    }
  }

  function rememberShortKey(key, ticketId) {
    shortKeyToTicketId.set(key, ticketId);
    if (shortKeyToTicketId.size > MAX_SHORT_KEYS) {
      const oldest = shortKeyToTicketId.keys().next().value;
      shortKeyToTicketId.delete(oldest);
    }
  }

  function signShortToken(op, key, tsPart = "") {
    const msg = tsPart ? `${op}:${key}:${tsPart}` : `${op}:${key}`;
    return crypto.createHmac("sha256", hmacKey).update(msg, "utf8").digest("hex").slice(0, 16);
  }

  function buildCallbackData(op, ticketId) {
    const idStr = String(ticketId);
    const tsPart = Math.floor(Date.now() / 1000).toString(36);
    // Format: "<op>:<key>:<ts36>:<16-hex-hmac>" => overhead = 1 + 1 + 1 + tsPart.length + 1 + 16
    const maxKeyBytes = MAX_CALLBACK_DATA_BYTES - (20 + tsPart.length);
    let key = idStr;
    if (Buffer.byteLength(idStr, "utf8") > maxKeyBytes) {
      key = crypto.createHash("sha256").update(idStr, "utf8").digest("hex").slice(0, 12);
    }
    rememberShortKey(key, idStr);
    const sig16 = signShortToken(op, key, tsPart);
    const data = `${op}:${key}:${tsPart}:${sig16}`;
    if (Buffer.byteLength(data, "utf8") > MAX_CALLBACK_DATA_BYTES) {
      throw new Error("Telegram callback_data exceeded 64-byte limit.");
    }
    return data;
  }

  const MAX_CONSUMED_CALLBACKS = 2048;
  const consumedCallbacks = new Set();

  function rememberConsumedCallback(key) {
    if (consumedCallbacks.has(key)) return false;
    if (consumedCallbacks.size >= MAX_CONSUMED_CALLBACKS) {
      const oldest = consumedCallbacks.values().next().value;
      if (oldest !== undefined) consumedCallbacks.delete(oldest);
    }
    consumedCallbacks.add(key);
    return true;
  }

  function parseAndVerifyCallbackData(rawData) {
    if (typeof rawData !== "string") return null;
    const firstColon = rawData.indexOf(":");
    const lastColon = rawData.lastIndexOf(":");
    if (firstColon <= 0 || lastColon <= firstColon + 1) return null;
    const secondLastColon = rawData.lastIndexOf(":", lastColon - 1);
    if (secondLastColon <= firstColon + 1) return null;
    const op = rawData.slice(0, firstColon);
    const key = rawData.slice(firstColon + 1, secondLastColon);
    const tsPart = rawData.slice(secondLastColon + 1, lastColon);
    const sig = rawData.slice(lastColon + 1);
    if (!["a", "r"].includes(op) || !key || !tsPart || !sig) return null;

    const issuedSec = Number.parseInt(tsPart, 36);
    const nowSec = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(issuedSec) || Math.abs(nowSec - issuedSec) > Math.max(30, Number(callbackTtlSec) || 900)) {
      return null;
    }

    const expected = signShortToken(op, key, tsPart);
    const sigBuf = Buffer.from(sig, "utf8");
    const expBuf = Buffer.from(expected, "utf8");
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }

    const ticketId = shortKeyToTicketId.get(key) || key;
    return {
      decision: op === "a" ? "approve" : "reject",
      ticketId,
    };
  }

  async function callTelegramApi(method, body, signal = undefined) {
    const url = `${safeApiBaseUrl}/bot${cleanBotToken}/${method}`;
    const res = await fetchFn(url, {
      method: "POST",
      headers: { "Content-Type": "application/json; charset=utf-8" },
      body: JSON.stringify(body),
      signal,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data?.ok === false) {
      throw new Error(data?.description || `Telegram ${method} failed with HTTP ${res.status}`);
    }
    return data;
  }

  async function notify(ticket) {
    if (!ticket || !ALERT_STATUSES.has(ticket.status)) {
      return { sent: false, skipped: "status_not_alertable" };
    }

    const dedupeKey = `${ticket.id}:${ticket.status}`;
    if (seenKeys.has(dedupeKey)) {
      return { sent: false, skipped: "duplicate" };
    }
    rememberNotificationKey(dedupeKey);

    const text = formatTelegramAlert(ticket);
    const inlineKeyboard = [];

    if (ticket.status === "PAUSED_FOR_HUMAN") {
      inlineKeyboard.push([
        { text: "✅ Approve", callback_data: buildCallbackData("a", ticket.id) },
        { text: "❌ Reject", callback_data: buildCallbackData("r", ticket.id) },
      ]);
    }
    if (safePublicUrl) {
      inlineKeyboard.push([
        {
          text: "Open Pocket Inbox",
          url: `${safePublicUrl}/#ticket=${encodeURIComponent(ticket.id)}`,
        },
      ]);
    }

    const payload = {
      chat_id: cleanChatId,
      text,
      ...(inlineKeyboard.length > 0 ? { reply_markup: { inline_keyboard: inlineKeyboard } } : {}),
    };

    const res = await callTelegramApi("sendMessage", payload);
    return { sent: true, messageId: res?.result?.message_id ?? null };
  }

  async function handleUpdate(update) {
    if (!update || typeof update !== "object") {
      return { ok: false, ignored: true, reason: "INVALID_UPDATE" };
    }

    if (update.callback_query) {
      const cq = update.callback_query;
      const incomingChatId = String(cq.message?.chat?.id ?? cq.from?.id ?? "");
      if (incomingChatId !== cleanChatId) {
        return { ok: false, ignored: true, reason: "UNAUTHORIZED_CHAT" };
      }
      if (!isActorAllowed(cq.from)) {
        return { ok: false, ignored: true, reason: "UNAUTHORIZED_USER" };
      }

      const parsed = parseAndVerifyCallbackData(cq.data);
      if (!parsed) {
        await callTelegramApi("answerCallbackQuery", {
          callback_query_id: cq.id,
          text: "Invalid or expired approval signature.",
          show_alert: true,
        }).catch(() => {});
        return { ok: false, ignored: true, reason: "INVALID_CALLBACK_SIGNATURE" };
      }

      const replayKey = String(cq.data || "");
      if (!rememberConsumedCallback(replayKey)) {
        await callTelegramApi("answerCallbackQuery", {
          callback_query_id: cq.id,
          text: "Approval callback already used (replay blocked).",
          show_alert: true,
        }).catch(() => {});
        return { ok: false, ignored: true, reason: "CALLBACK_REPLAY" };
      }

      if (!handoffQueue) {
        return { ok: false, ignored: false, reason: "HANDOFF_QUEUE_UNAVAILABLE" };
      }

      const tgApprover = `telegram:${String(cq.from?.id ?? cq.from?.username ?? "user")}`;
      try {
        const ticket =
          parsed.decision === "approve"
            ? await handoffQueue.approve(parsed.ticketId, {
                note: "Approved via Telegram",
                approverId: tgApprover,
              })
            : handoffQueue.reject(parsed.ticketId, { note: "Rejected via Telegram" });
        await callTelegramApi("answerCallbackQuery", {
          callback_query_id: cq.id,
          text: parsed.decision === "approve" ? "Approved." : "Rejected.",
        }).catch(() => {});
        return { ok: true, decision: parsed.decision, ticketId: parsed.ticketId, ticket };
      } catch (err) {
        await callTelegramApi("answerCallbackQuery", {
          callback_query_id: cq.id,
          text: err?.message || "Action failed.",
          show_alert: true,
        }).catch(() => {});
        return {
          ok: false,
          ignored: false,
          reason: err?.code || "HANDOFF_ACTION_FAILED",
          error: err?.message,
        };
      }
    }

    if (update.message) {
      const msg = update.message;
      const incomingChatId = String(msg.chat?.id ?? "");
      if (incomingChatId !== cleanChatId) {
        return { ok: false, ignored: true, reason: "UNAUTHORIZED_CHAT" };
      }
      if (!isActorAllowed(msg.from)) {
        return { ok: false, ignored: true, reason: "UNAUTHORIZED_USER" };
      }

      const text = String(msg.text || "").trim();
      if (text === "/status") {
        const tickets = handoffQueue?.listTickets?.() || [];
        const waiting = tickets.filter((t) =>
          ["PAUSED_FOR_HUMAN", "AWAITING_OTP", "LIVE_TAKEOVER"].includes(t.status),
        );
        await callTelegramApi("sendMessage", {
          chat_id: cleanChatId,
          text: `OpenTiara Hub status: ${waiting.length} waiting ticket(s).`,
        }).catch(() => {});
        return { ok: true, command: "status", waitingCount: waiting.length };
      }

      const cmdMatch = text.match(/^\/(approve|reject)\s+([^\s]+)$/i);
      if (cmdMatch && handoffQueue) {
        const decision = cmdMatch[1].toLowerCase();
        const ticketId = cmdMatch[2];
        const tgApprover = `telegram:${String(msg.from?.id ?? msg.from?.username ?? "user")}`;
        try {
          const ticket =
            decision === "approve"
              ? await handoffQueue.approve(ticketId, {
                  note: "Approved via Telegram command",
                  approverId: tgApprover,
                })
              : handoffQueue.reject(ticketId, { note: "Rejected via Telegram command" });
          await callTelegramApi("sendMessage", {
            chat_id: cleanChatId,
            text: `Ticket ${ticketId} ${decision === "approve" ? "approved" : "rejected"}.`,
          }).catch(() => {});
          return { ok: true, decision, ticketId, ticket };
        } catch (err) {
          await callTelegramApi("sendMessage", {
            chat_id: cleanChatId,
            text: `Could not ${decision} ${ticketId}: ${err?.message || "error"}`,
          }).catch(() => {});
          return { ok: false, reason: err?.code || "HANDOFF_ACTION_FAILED" };
        }
      }
    }

    return { ok: false, ignored: true, reason: "UNHANDLED_UPDATE" };
  }

  async function runPollLoop() {
    while (!stopped) {
      activeAbort = new AbortController();
      try {
        const data = await callTelegramApi(
          "getUpdates",
          {
            offset: nextOffset,
            timeout: Math.max(1, Math.min(50, Number(pollTimeoutSec) || 25)),
            allowed_updates: ["callback_query", "message"],
          },
          activeAbort.signal,
        );
        const updates = Array.isArray(data?.result) ? data.result : [];
        for (const upd of updates) {
          if (typeof upd?.update_id === "number" && upd.update_id >= nextOffset) {
            nextOffset = upd.update_id + 1;
          }
          await handleUpdate(upd);
        }
      } catch (err) {
        if (stopped || activeAbort?.signal?.aborted || err?.name === "AbortError") {
          break;
        }
        logger?.(`[telegram-hitl] Polling error: ${err?.message || "unknown"}`);
        // Brief abort-aware backoff before retry unless stopped
        await new Promise((resolve) => {
          if (stopped) {
            resolve();
            return;
          }
          const t = setTimeout(resolve, 1000);
          t.unref?.();
          activeAbort?.signal?.addEventListener(
            "abort",
            () => {
              clearTimeout(t);
              resolve();
            },
            { once: true },
          );
        });
      } finally {
        activeAbort = null;
      }
    }
    running = false;
  }

  function start() {
    if (running) return;
    stopped = false;
    running = true;
    pollLoopPromise = runPollLoop();
  }

  async function stop() {
    stopped = true;
    running = false;
    if (activeAbort) {
      activeAbort.abort();
    }
    if (pollLoopPromise) {
      await pollLoopPromise.catch(() => {});
      pollLoopPromise = null;
    }
  }

  return {
    name: "telegram",
    allowedChatId: cleanChatId,
    notify,
    handleUpdate,
    buildCallbackData,
    start,
    stop,
    isRunning: () => running,
  };
}
