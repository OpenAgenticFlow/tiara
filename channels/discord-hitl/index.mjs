import crypto from "node:crypto";
import { SecurityInvariantError } from "../../src/guard/index.mjs";

const ALERT_STATUSES = new Set(["PAUSED_FOR_HUMAN", "AWAITING_OTP", "LIVE_TAKEOVER"]);
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function validateWebhookUrl(urlStr, { allowLoopbackForTest = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(urlStr || "").trim());
  } catch {
    throw new SecurityInvariantError("Invalid Discord webhook URL.", {
      code: "INVALID_CHANNEL_URL",
      statusCode: 400,
    });
  }
  if (parsed.username || parsed.password) {
    throw new SecurityInvariantError("Discord webhook URL must not contain embedded credentials.", {
      code: "INVALID_CHANNEL_URL",
      statusCode: 400,
    });
  }
  const isLoopback = ["127.0.0.1", "localhost", "::1"].includes(parsed.hostname.toLowerCase());
  if (parsed.protocol !== "https:" && !(allowLoopbackForTest && parsed.protocol === "http:" && isLoopback)) {
    throw new SecurityInvariantError("Discord webhook URL MUST use HTTPS.", {
      code: "INVALID_CHANNEL_URL",
      statusCode: 400,
    });
  }
  return parsed.toString();
}

/**
 * Wraps a raw 32-byte (64 hex char) Discord Application Ed25519 public key into a Node.js KeyObject.
 */
export function createEd25519PublicKeyFromHex(publicKeyHex) {
  const hex = String(publicKeyHex || "").trim();
  if (!/^[a-fA-F0-9]{64}$/.test(hex)) {
    throw new SecurityInvariantError("Discord Ed25519 public key must be 64 hex characters.", {
      code: "INVALID_DISCORD_PUBLIC_KEY",
      statusCode: 400,
    });
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(hex, "hex")]);
  return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
}

/**
 * Verifies Discord's Ed25519 Interaction signature using native Node.js 22 `node:crypto` (zero deps).
 */
export function verifyDiscordSignature({
  publicKeyHex,
  signatureHex,
  timestamp,
  rawBody,
} = {}) {
  try {
    if (!publicKeyHex || !signatureHex || !timestamp) return false;
    if (!/^[a-fA-F0-9]{128}$/.test(String(signatureHex).trim())) return false;
    const keyObj = createEd25519PublicKeyFromHex(publicKeyHex);
    const message = Buffer.from(`${timestamp}${String(rawBody ?? "")}`, "utf8");
    const sigBuf = Buffer.from(String(signatureHex).trim(), "hex");
    return crypto.verify(null, message, keyObj, sigBuf);
  } catch {
    return false;
  }
}

/**
 * Zero-dependency Discord HITL approval channel (Webhook embeds + Ed25519 Interaction endpoint).
 */
export function createDiscordChannel({
  webhookUrl = null,
  publicKeyHex = null,
  publicUrl = null,
  fetchFn = fetch,
  handoffQueue = null,
  allowLoopbackForTest = false,
} = {}) {
  const validatedWebhook = webhookUrl
    ? validateWebhookUrl(webhookUrl, { allowLoopbackForTest })
    : null;
  const notified = new Set();
  const consumedInteractionIds = new Set();
  const MAX_INTERACTION_IDS = 4096;
  const MAX_TIMESTAMP_SKEW_SEC = 300;

  function buildEmbedPayload(ticket) {
    const summary = String(ticket.summary || ticket.action || ticket.kind || "Action required").slice(0, 240);
    const color =
      ticket.status === "PAUSED_FOR_HUMAN"
        ? 0xd97706
        : ticket.status === "AWAITING_OTP"
        ? 0x15803d
        : 0x141413;

    const fields = [
      { name: "Agent", value: `\`${ticket.agent || "mcp-agent"}\``, inline: true },
      { name: "Status", value: `\`${ticket.status}\``, inline: true },
    ];
    if (ticket.action) fields.push({ name: "Action", value: `\`${ticket.action}\``, inline: true });
    if (ticket.origin) fields.push({ name: "Origin", value: `\`${ticket.origin}\``, inline: false });
    if (ticket.riskLevel) {
      fields.push({ name: "Risk", value: `\`${String(ticket.riskLevel).toUpperCase()}\``, inline: true });
    }
    if (ticket.approvalDigest) {
      fields.push({ name: "Binding", value: `\`${String(ticket.approvalDigest).slice(0, 24)}…\``, inline: true });
    }

    const embed = {
      title: `OpenTiara · ${ticket.status}`,
      description: `${summary}\n_Zero-knowledge sidecar · 0 B secret exposed_`,
      color,
      fields,
      timestamp: new Date().toISOString(),
    };
    if (publicUrl) {
      embed.url = `${String(publicUrl).replace(/\/+$/, "")}/#ticket=${encodeURIComponent(ticket.id)}`;
    }

    return {
      username: "OpenTiara Sidecar",
      embeds: [embed],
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

    const res = await fetchFn(validatedWebhook, {
      method: "POST",
      headers: { "Content-Type": "application/json; charset=utf-8" },
      body: JSON.stringify(buildEmbedPayload(ticket)),
    });
    if (!res.ok) {
      throw new Error(`Discord webhook returned HTTP ${res.status}`);
    }
    return { sent: true, status: res.status };
  }

  async function handleInteraction({ rawBody, headers = {} } = {}) {
    if (!publicKeyHex) {
      return {
        statusCode: 401,
        body: { error: "Discord public key is not configured.", code: "DISCORD_UNCONFIGURED" },
      };
    }

    const signatureHex = headers["x-signature-ed25519"] || headers["X-Signature-Ed25519"] || "";
    const timestamp = headers["x-signature-timestamp"] || headers["X-Signature-Timestamp"] || "";
    const tsNum = Number(timestamp);
    const nowSec = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > MAX_TIMESTAMP_SKEW_SEC) {
      return {
        statusCode: 401,
        body: { error: "Stale or invalid Discord signature timestamp.", code: "STALE_DISCORD_TIMESTAMP" },
      };
    }
    const valid = verifyDiscordSignature({ publicKeyHex, signatureHex, timestamp, rawBody });
    if (!valid) {
      return {
        statusCode: 401,
        body: { error: "Invalid Discord Ed25519 signature.", code: "INVALID_DISCORD_SIGNATURE" },
      };
    }

    let interaction;
    try {
      interaction = JSON.parse(String(rawBody || "{}"));
    } catch {
      return { statusCode: 400, body: { error: "Malformed Discord interaction JSON." } };
    }

    const interactionId = String(interaction.id || "").trim();
    if (interactionId && interaction.type !== 1) {
      if (consumedInteractionIds.has(interactionId)) {
        return {
          statusCode: 409,
          body: { error: "Duplicate Discord interaction replayed.", code: "REPLAYED_INTERACTION" },
        };
      }
      if (consumedInteractionIds.size >= MAX_INTERACTION_IDS) {
        const oldest = consumedInteractionIds.values().next().value;
        if (oldest) consumedInteractionIds.delete(oldest);
      }
      consumedInteractionIds.add(interactionId);
    }

    // Type 1: PING -> PONG (required by Discord Developer Portal endpoint verification)
    if (interaction.type === 1) {
      return { statusCode: 200, body: { type: 1 } };
    }

    // Type 3: MESSAGE_COMPONENT button click (tiara:approve:<id> | tiara:reject:<id>)
    if (interaction.type === 3) {
      const customId = String(interaction.data?.custom_id || "");
      const match = customId.match(/^tiara:(approve|reject):(.+)$/);
      if (!match) {
        return {
          statusCode: 200,
          body: { type: 4, data: { content: "Unsupported OpenTiara button action.", flags: 64 } },
        };
      }
      if (!handoffQueue) {
        return { statusCode: 503, body: { error: "HandoffQueue unavailable." } };
      }

      const decision = match[1];
      const ticketId = match[2];
      const actor =
        interaction.member?.user?.username || interaction.user?.username || "discord-user";

      const actorId = interaction.member?.user?.id || interaction.user?.id || actor;
      try {
        if (decision === "approve") {
          await handoffQueue.approve(ticketId, {
            note: `Approved via Discord (@${actor})`,
            approverId: `discord:${actorId}`,
          });
          return {
            statusCode: 200,
            body: {
              type: 7,
              data: {
                content: `✓ Approved via Discord by @${actor} (0 B secret)`,
                components: [],
              },
            },
          };
        }
        handoffQueue.reject(ticketId, { note: `Rejected via Discord (@${actor})` });
        return {
          statusCode: 200,
          body: {
            type: 7,
            data: {
              content: `✕ Rejected via Discord by @${actor}`,
              components: [],
            },
          },
        };
      } catch (err) {
        return {
          statusCode: 200,
          body: {
            type: 4,
            data: { content: `Action could not be applied: ${err?.message || "error"}`, flags: 64 },
          },
        };
      }
    }

    return { statusCode: 400, body: { error: `Unsupported Discord interaction type: ${interaction.type}` } };
  }

  return {
    name: "discord",
    notify,
    handleInteraction,
    start() {},
    stop() {},
  };
}
