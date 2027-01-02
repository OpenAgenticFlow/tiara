import crypto from "node:crypto";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const ALERT_STATUSES = new Set(["PAUSED_FOR_HUMAN", "AWAITING_OTP", "LIVE_TAKEOVER"]);
const MAX_SLACK_SKEW_SEC = 300;
const MAX_REPLAY_ENTRIES = 2048;

function validateWebhookUrl(urlStr, { allowLoopbackForTest = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(urlStr || "").trim());
  } catch {
    throw new SecurityInvariantError("Invalid Slack webhook URL.", {
      code: "INVALID_CHANNEL_URL",
      statusCode: 400,
    });
  }
  if (parsed.username || parsed.password) {
    throw new SecurityInvariantError("Slack webhook URL must not contain embedded credentials.", {
      code: "INVALID_CHANNEL_URL",
      statusCode: 400,
    });
  }
  const isLoopback = ["127.0.0.1", "localhost", "::1"].includes(parsed.hostname.toLowerCase());
  if (parsed.protocol !== "https:" && !(allowLoopbackForTest && parsed.protocol === "http:" && isLoopback)) {
    throw new SecurityInvariantError("Slack webhook URL MUST use HTTPS.", {
      code: "INVALID_CHANNEL_URL",
      statusCode: 400,
    });
  }
  return parsed.toString();
}

/**
 * Verifies Slack's official `X-Slack-Signature` (`v0=<hex HMAC-SHA256>`) with 5-min anti-replay window.
 */
export function verifySlackSignature({
  signingSecret,
  timestamp,
  signature,
  rawBody,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  if (!signingSecret || !timestamp || !signature) return false;
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > MAX_SLACK_SKEW_SEC) {
    return false;
  }
  const expected = `v0=${crypto
    .createHmac("sha256", String(signingSecret))
    .update(`v0:${timestamp}:${String(rawBody ?? "")}`, "utf8")
    .digest("hex")}`;
  const expectedBuf = Buffer.from(expected, "utf8");
  const actualBuf = Buffer.from(String(signature), "utf8");
  if (expectedBuf.length !== actualBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

/**
 * Zero-dependency Slack interactive HITL approval channel (Block Kit + HMAC-SHA256 action verification).
 * Guarantees 0 secret bytes in outbound payloads.
 */
export function createSlackChannel({
  webhookUrl = null,
  signingSecret = null,
  publicUrl = null,
  fetchFn = fetch,
  handoffQueue = null,
  allowLoopbackForTest = false,
} = {}) {
  const validatedWebhook = webhookUrl
    ? validateWebhookUrl(webhookUrl, { allowLoopbackForTest })
    : null;
  const notified = new Set();
  const consumedSigs = new Set();

  function buildBlocks(ticket) {
    const summary = String(ticket.summary || ticket.action || ticket.kind || "Action required").slice(0, 240);
    const fields = [
      { type: "mrkdwn", text: `*Agent:*\n\`${ticket.agent || "mcp-agent"}\`` },
      { type: "mrkdwn", text: `*Status:*\n\`${ticket.status}\`` },
    ];
    if (ticket.action) fields.push({ type: "mrkdwn", text: `*Action:*\n\`${ticket.action}\`` });
    if (ticket.origin) fields.push({ type: "mrkdwn", text: `*Origin:*\n\`${ticket.origin}\`` });
    if (ticket.riskLevel) fields.push({ type: "mrkdwn", text: `*Risk:*\n\`${String(ticket.riskLevel).toUpperCase()}\`` });
    if (ticket.approvalDigest) {
      fields.push({ type: "mrkdwn", text: `*Binding:*\n\`${String(ticket.approvalDigest).slice(0, 24)}…\`` });
    }

    const blocks = [
      {
        type: "header",
        text: { type: "plain_text", text: `OpenTiara · ${ticket.status}`, emoji: true },
      },
      {
        type: "section",
        text: { type: "mrkdwn", text: `*${summary}*\n_Zero-knowledge sidecar · 0 B secret exposed_` },
        fields: fields.slice(0, 10),
      },
    ];

    const elements = [];
    if (ticket.status === "PAUSED_FOR_HUMAN") {
      elements.push(
        {
          type: "button",
          style: "primary",
          text: { type: "plain_text", text: "Approve & Continue" },
          action_id: `tiara_approve:${ticket.id}`,
          value: ticket.id,
        },
        {
          type: "button",
          style: "danger",
          text: { type: "plain_text", text: "Reject" },
          action_id: `tiara_reject:${ticket.id}`,
          value: ticket.id,
        },
      );
    }
    if (publicUrl) {
      const cleanBase = String(publicUrl).replace(/\/+$/, "");
      elements.push({
        type: "button",
        text: { type: "plain_text", text: "Open Pocket Inbox" },
        url: `${cleanBase}/#ticket=${encodeURIComponent(ticket.id)}`,
      });
    }
    if (elements.length > 0) {
      blocks.push({ type: "actions", elements });
    }

    return {
      text: `OpenTiara ${ticket.status}: ${summary}`,
      blocks,
    };
  }

  async function notify(ticket) {
    if (!validatedWebhook || !ticket || !ALERT_STATUSES.has(ticket.status)) {
      return { skipped: true };
    }
    const dedupeKey = `${ticket.id}:${ticket.status}`;
    if (notified.has(dedupeKey)) return { skipped: true, duplicate: true };
    notified.add(dedupeKey);
    if (notified.size > 1024) {
      const oldest = notified.values().next().value;
      if (oldest) notified.delete(oldest);
    }

    const payload = buildBlocks(ticket);
    const res = await fetchFn(validatedWebhook, {
      method: "POST",
      headers: { "Content-Type": "application/json; charset=utf-8" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      throw new Error(`Slack webhook returned HTTP ${res.status}`);
    }
    return { sent: true, status: res.status };
  }

  async function handleAction({ rawBody, headers = {} } = {}) {
    if (!signingSecret) {
      return {
        statusCode: 403,
        body: { ok: false, error: "Slack signing secret is not configured.", code: "SLACK_UNCONFIGURED" },
      };
    }

    const timestamp = headers["x-slack-request-timestamp"] || headers["X-Slack-Request-Timestamp"] || "";
    const signature = headers["x-slack-signature"] || headers["X-Slack-Signature"] || "";
    const valid = verifySlackSignature({ signingSecret, timestamp, signature, rawBody });
    if (!valid) {
      return {
        statusCode: 403,
        body: { ok: false, error: "Invalid or expired Slack signature.", code: "INVALID_SLACK_SIGNATURE" },
      };
    }

    const replayKey = `${timestamp}:${signature}`;
    if (consumedSigs.has(replayKey)) {
      return {
        statusCode: 409,
        body: { ok: false, error: "Slack action already processed (replay rejected).", code: "REPLAY_DETECTED" },
      };
    }
    if (consumedSigs.size >= MAX_REPLAY_ENTRIES) {
      const oldest = consumedSigs.values().next().value;
      if (oldest) consumedSigs.delete(oldest);
    }
    consumedSigs.add(replayKey);

    let parsed;
    try {
      const trimmed = String(rawBody || "").trim();
      if (trimmed.startsWith("{")) {
        parsed = JSON.parse(trimmed);
      } else {
        const params = new URLSearchParams(trimmed);
        parsed = JSON.parse(params.get("payload") || "{}");
      }
    } catch {
      return {
        statusCode: 400,
        body: { ok: false, error: "Malformed Slack interactive payload.", code: "INVALID_PAYLOAD" },
      };
    }

    const actionItem = Array.isArray(parsed.actions) ? parsed.actions[0] : null;
    const actionId = String(actionItem?.action_id || "");
    const match = actionId.match(/^tiara_(approve|reject):(.+)$/);
    if (!match) {
      return {
        statusCode: 400,
        body: { ok: false, error: "Unsupported Slack action_id.", code: "INVALID_ACTION" },
      };
    }

    const decision = match[1];
    const ticketId = match[2];
    const actor = parsed.user?.username || parsed.user?.name || "slack-user";
    if (!handoffQueue) {
      return { statusCode: 503, body: { ok: false, error: "HandoffQueue unavailable." } };
    }

    const actorId = parsed.user?.id || actor;
    try {
      if (decision === "approve") {
        await handoffQueue.approve(ticketId, {
          note: `Approved via Slack (@${actor})`,
          approverId: `slack:${actorId}`,
        });
        return {
          statusCode: 200,
          body: { ok: true, replace_original: true, text: `✓ Approved via Slack by @${actor} (0 B secret)` },
        };
      }
      handoffQueue.reject(ticketId, { note: `Rejected via Slack (@${actor})` });
      return {
        statusCode: 200,
        body: { ok: true, replace_original: true, text: `✕ Rejected via Slack by @${actor}` },
      };
    } catch (err) {
      return {
        statusCode: err?.statusCode || 409,
        body: { ok: false, error: err?.message || "Action failed", code: err?.code || "ACTION_FAILED" },
      };
    }
  }

  return {
    name: "slack",
    notify,
    handleAction,
    start() {},
    stop() {},
  };
}
