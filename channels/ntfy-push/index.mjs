import crypto from "node:crypto";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const ALERT_STATUSES = new Set(["PAUSED_FOR_HUMAN", "AWAITING_OTP", "LIVE_TAKEOVER", "FIREWALL_BLOCKED"]);
const MAX_ACTION_AGE_MS = 5 * 60_000;
const MAX_CLOCK_SKEW_MS = 30_000;
const MAX_DEDUPE_KEYS = 500;

function isTailscaleCgnatIp(host) {
  const parts = String(host || "").split(".");
  if (parts.length !== 4) return false;
  const octets = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (octets.some((n) => n < 0 || n > 255)) return false;
  return octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127;
}

function assertSafeChannelUrl(rawUrl, label = "ntfy serverUrl") {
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

function sanitizeTicketSummary(ticket) {
  const agent = String(ticket?.agent || "mcp-agent").slice(0, 48);
  const origin = ticket?.origin ? String(ticket.origin).slice(0, 120) : "";

  if (ticket?.status === "FIREWALL_BLOCKED") {
    const rule = String(ticket?.action || "FW").slice(0, 32);
    const summary = String(ticket?.summary || "Blocked agent exfiltration attempt").slice(0, 180);
    return {
      title: `OpenTiara · Firewall Blocked [${rule}]`,
      message: `[${agent}] ${summary} (0 B secret leaked)`,
      tags: ["rotating_light", "shield"],
    };
  }
  if (ticket?.status === "AWAITING_OTP") {
    return {
      title: `OpenTiara · Blind OTP Needed (${agent})`,
      message: `Awaiting scoped OTP${origin ? ` for ${origin}` : ""}. Tap to review in Pocket Inbox.`,
      tags: ["key", "shield"],
    };
  }
  if (ticket?.status === "LIVE_TAKEOVER") {
    const reason = String(ticket?.reason || ticket?.summary || "Live touch takeover requested").slice(0, 160);
    return {
      title: `OpenTiara · Live Takeover (${agent})`,
      message: `${reason}${origin ? ` (${origin})` : ""}`,
      tags: ["iphone", "hand"],
    };
  }
  const action = String(ticket?.action || "approval").slice(0, 64);
  const summary = String(ticket?.summary || "Human approval required").slice(0, 180);
  const risk = String(ticket?.riskLevel || "high").toUpperCase();
  return {
    title: `OpenTiara · PAUSED_FOR_HUMAN [${risk}]`,
    message: `[${agent}] ${action}: ${summary}${origin ? ` • ${origin}` : ""}`,
    tags: ["warning", "rotating_light"],
  };
}

/**
 * Issue #4: ntfy push notification & HMAC-signed remote approval channel.
 * Publishes strictly UTF-8 JSON to `POST ${serverUrl}` (never non-ASCII HTTP headers).
 */
export function createNtfyChannel({
  serverUrl = "https://ntfy.sh",
  topic,
  token = null,
  publicUrl = null,
  callbackSecret = null,
  priority = 4,
  fetchFn = fetch,
  handoffQueue = null,
  maxSeenNonces = 1000,
} = {}) {
  if (typeof topic !== "string" || topic.trim().length === 0) {
    throw new SecurityInvariantError("ntfy topic is required.", {
      code: "INVALID_NTFY_TOPIC",
      statusCode: 400,
    });
  }

  const safeServerUrl = assertSafeChannelUrl(serverUrl, "ntfy serverUrl");
  const safePublicUrl = publicUrl ? assertSafeChannelUrl(publicUrl, "ntfy publicUrl") : null;
  const cleanTopic = topic.trim();
  const seenKeys = new Set();
  const usedNonces = new Map();

  function rememberNotificationKey(key) {
    seenKeys.add(key);
    if (seenKeys.size > MAX_DEDUPE_KEYS) {
      const oldest = seenKeys.values().next().value;
      seenKeys.delete(oldest);
    }
  }

  function pruneExpiredNonces(now) {
    for (const [nonce, expiresAt] of usedNonces.entries()) {
      if (expiresAt <= now) {
        usedNonces.delete(nonce);
      }
    }
  }

  function computeSignature(ticketId, decision, timestamp, nonce) {
    const canonical = `${ticketId}:${decision}:${timestamp}:${nonce}`;
    return crypto.createHmac("sha256", String(callbackSecret)).update(canonical, "utf8").digest("hex");
  }

  function signAction({
    ticketId,
    decision,
    timestamp = Date.now(),
    nonce = crypto.randomBytes(12).toString("hex"),
  }) {
    if (!callbackSecret) {
      throw new SecurityInvariantError("callbackSecret is required to sign ntfy actions.", {
        code: "CALLBACK_SECRET_MISSING",
        statusCode: 500,
      });
    }
    const signature = computeSignature(ticketId, decision, timestamp, nonce);
    return { ticketId, decision, timestamp, nonce, signature };
  }

  async function verifyAndHandleAction(payload = {}) {
    if (!callbackSecret) {
      return {
        ok: false,
        statusCode: 403,
        code: "CALLBACK_SECRET_MISSING",
        error: "Callback secret is not configured.",
      };
    }

    const ticketId = typeof payload?.ticketId === "string" ? payload.ticketId.trim() : "";
    const decision = typeof payload?.decision === "string" ? payload.decision.trim().toLowerCase() : "";
    const timestamp = Number(payload?.timestamp);
    const nonce = typeof payload?.nonce === "string" ? payload.nonce.trim() : "";
    const signature = typeof payload?.signature === "string" ? payload.signature.trim().toLowerCase() : "";

    if (!ticketId || !["approve", "reject"].includes(decision) || !nonce || !signature) {
      return {
        ok: false,
        statusCode: 400,
        code: "INVALID_ACTION_PAYLOAD",
        error: "Missing or invalid ntfy action fields.",
      };
    }

    const now = Date.now();
    if (!Number.isFinite(timestamp) || now - timestamp > MAX_ACTION_AGE_MS || timestamp - now > MAX_CLOCK_SKEW_MS) {
      return {
        ok: false,
        statusCode: 403,
        code: "EXPIRED_ACTION",
        error: "Action timestamp expired or outside clock skew window.",
      };
    }

    const expectedHex = computeSignature(ticketId, decision, timestamp, nonce);
    const sigBuf = Buffer.from(signature, "utf8");
    const expBuf = Buffer.from(expectedHex, "utf8");
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return {
        ok: false,
        statusCode: 401,
        code: "INVALID_SIGNATURE",
        error: "Invalid HMAC signature.",
      };
    }

    pruneExpiredNonces(now);
    if (usedNonces.has(nonce)) {
      return {
        ok: false,
        statusCode: 403,
        code: "NONCE_REPLAYED",
        error: "Action nonce has already been consumed.",
      };
    }

    usedNonces.set(nonce, timestamp + MAX_ACTION_AGE_MS);
    while (usedNonces.size > maxSeenNonces) {
      const oldest = usedNonces.keys().next().value;
      usedNonces.delete(oldest);
    }

    if (!handoffQueue) {
      return {
        ok: false,
        statusCode: 500,
        code: "HANDOFF_QUEUE_UNAVAILABLE",
        error: "HandoffQueue is not attached.",
      };
    }

    try {
      const ticket =
        decision === "approve"
          ? await handoffQueue.approve(ticketId, { note: "Approved via ntfy" })
          : handoffQueue.reject(ticketId, { note: "Rejected via ntfy" });
      return {
        ok: true,
        statusCode: 200,
        decision,
        ticketId,
        ticket,
      };
    } catch (err) {
      return {
        ok: false,
        statusCode: err?.statusCode || 409,
        code: err?.code || "HANDOFF_ACTION_FAILED",
        error: err?.message || "Failed to apply handoff action.",
      };
    }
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

    const { title, message, tags } = sanitizeTicketSummary(ticket);
    const body = {
      topic: cleanTopic,
      title,
      message,
      priority: Number(priority) || 4,
      tags,
    };

    if (safePublicUrl) {
      body.click = `${safePublicUrl}/#ticket=${encodeURIComponent(ticket.id)}`;
    }

    if (safePublicUrl && callbackSecret && ticket.status === "PAUSED_FOR_HUMAN") {
      const approvePayload = signAction({ ticketId: ticket.id, decision: "approve" });
      const rejectPayload = signAction({ ticketId: ticket.id, decision: "reject" });
      body.actions = [
        {
          action: "http",
          label: "✅ Approve",
          url: `${safePublicUrl}/api/channels/ntfy/action`,
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(approvePayload),
          clear: true,
        },
        {
          action: "http",
          label: "❌ Reject",
          url: `${safePublicUrl}/api/channels/ntfy/action`,
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(rejectPayload),
          clear: true,
        },
      ];
    }

    const headers = {
      "Content-Type": "application/json; charset=utf-8",
    };
    if (typeof token === "string" && token.trim().length > 0) {
      headers.Authorization = `Bearer ${token.trim()}`;
    }

    const res = await fetchFn(safeServerUrl, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });

    if (!res.ok) {
      throw new Error(`ntfy publish failed with HTTP ${res.status}`);
    }

    return { sent: true, status: res.status };
  }

  return {
    name: "ntfy",
    serverUrl: safeServerUrl,
    topic: cleanTopic,
    notify,
    signAction,
    verifyAndHandleAction,
  };
}
