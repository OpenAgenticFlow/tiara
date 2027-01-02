import { createDesktopChannel } from "./desktop-hitl/index.mjs";
import { createDiscordChannel } from "./discord-hitl/index.mjs";
import { createNtfyChannel } from "./ntfy-push/index.mjs";
import { createSlackChannel } from "./slack-hitl/index.mjs";
import { createTelegramChannel } from "./telegram-hitl/index.mjs";
import { createWebPushChannel } from "./web-push/index.mjs";

export {
  createDesktopChannel,
  createDiscordChannel,
  createNtfyChannel,
  createSlackChannel,
  createTelegramChannel,
  createWebPushChannel,
};

/**
 * Manages outbound alert channels and inbound approval loops attached to a HandoffQueue.
 */
export function createChannelManager({
  handoffQueue,
  channels = [],
  logger = console.error,
} = {}) {
  const activeChannels = Array.isArray(channels) ? channels.filter(Boolean) : [];
  let started = false;

  const onTicketUpdate = (event) => {
    const ticket = event?.detail;
    if (!ticket) return;
    for (const ch of activeChannels) {
      if (typeof ch.notify !== "function") continue;
      Promise.resolve()
        .then(() => ch.notify(ticket))
        .catch((err) => {
          logger?.(`[channel:${ch.name || "unknown"}] notify failed: ${err?.message || "error"}`);
        });
    }
  };

  const onTicketEscalate = (event) => {
    const detail = event?.detail;
    const ticket = detail?.ticket;
    if (!ticket) return;
    const targetNames = Array.isArray(detail.channels)
      ? new Set(detail.channels.map((c) => String(c || "").trim().toLowerCase()))
      : null;
    for (const ch of activeChannels) {
      if (typeof ch.notify !== "function") continue;
      if (targetNames && targetNames.size > 0) {
        const chName = String(ch.name || "").toLowerCase();
        const matched = [...targetNames].some((t) => chName === t || chName.includes(t));
        if (!matched) continue;
      }
      const escalatedTicket = {
        ...ticket,
        escalated: true,
        summary: `[ESCALATED] ${ticket.summary || ticket.action || "Approval Required"}`,
      };
      Promise.resolve()
        .then(() => ch.notify(escalatedTicket))
        .catch((err) => {
          logger?.(`[channel:${ch.name || "unknown"}] escalate notify failed: ${err?.message || "error"}`);
        });
    }
  };

  const onFirewallEvent = (event) => {
    const ev = event?.detail;
    if (!ev || ev.decision !== "block") return;
    const fwPolicy = handoffQueue?.getPolicy?.()?.firewall || {};
    const source = String(ev.attribution?.label || ev.toolName || ev.agent || "agent").slice(0, 100);
    const alertTicket = {
      id: ev.id,
      kind: "firewall_alert",
      status: "FIREWALL_BLOCKED",
      agent: ev.agent || "agent",
      action: ev.ruleId || "FW-000",
      ruleId: ev.ruleId || "FW-000",
      category: ev.category || null,
      toolName: ev.toolName || null,
      targetSummary: ev.targetSummary || "",
      attribution: ev.attribution || null,
      latencyMs: ev.latencyMs,
      severity: ev.severity || "critical",
      riskLevel: ev.severity || "critical",
      reason: ev.reason || "Blocked exfiltration",
      summary: `[${ev.ruleId || "FW"}] ${ev.reason || "Blocked exfiltration"} (${source})`,
      origin: "",
    };
    for (const ch of activeChannels) {
      if (typeof ch.notify !== "function") continue;
      const isDesktop = ch.name === "desktop";
      if (isDesktop && fwPolicy.notify_desktop === false) continue;
      if (!isDesktop && fwPolicy.notify_phone === false) continue;
      Promise.resolve()
        .then(() => ch.notify(alertTicket))
        .catch((err) => {
          logger?.(`[channel:${ch.name || "unknown"}] firewall notify failed: ${err?.message || "error"}`);
        });
    }
  };

  if (handoffQueue && typeof handoffQueue.addEventListener === "function") {
    handoffQueue.addEventListener("update", onTicketUpdate);
    handoffQueue.addEventListener("escalate", onTicketEscalate);
    handoffQueue.addEventListener("firewall", onFirewallEvent);
  }

  function start() {
    if (started) return;
    started = true;
    for (const ch of activeChannels) {
      try {
        ch.start?.();
      } catch (err) {
        logger?.(`[channel:${ch.name || "unknown"}] start failed: ${err?.message || "error"}`);
      }
    }
  }

  async function stop() {
    started = false;
    if (handoffQueue && typeof handoffQueue.removeEventListener === "function") {
      handoffQueue.removeEventListener("update", onTicketUpdate);
      handoffQueue.removeEventListener("escalate", onTicketEscalate);
      handoffQueue.removeEventListener("firewall", onFirewallEvent);
    }
    for (const ch of activeChannels) {
      try {
        await ch.stop?.();
      } catch (err) {
        logger?.(`[channel:${ch.name || "unknown"}] stop failed: ${err?.message || "error"}`);
      }
    }
  }

  function getChannel(name) {
    return activeChannels.find((ch) => ch.name === name) || null;
  }

  function listChannels() {
    return [...activeChannels];
  }

  return {
    start,
    stop,
    getChannel,
    listChannels,
  };
}

/**
 * Instantiates configured ntfy and Telegram channels from environment variables.
 */
export function createChannelsFromEnv({
  handoffQueue,
  publicUrl = null,
  callbackSecret = null,
  webPushChannel = null,
  desktopChannel = null,
  fetchFn = fetch,
  env = process.env,
  logger = console.error,
} = {}) {
  const channels = [];
  if (desktopChannel) {
    channels.push(desktopChannel);
  }
  if (webPushChannel) {
    channels.push(webPushChannel);
  }
  const resolvedSecret = callbackSecret ?? env.OPENTIARA_CALLBACK_SECRET ?? null;

  const ntfyTopic = String(env.OPENTIARA_NTFY_TOPIC || "").trim();
  if (ntfyTopic) {
    channels.push(
      createNtfyChannel({
        serverUrl: env.OPENTIARA_NTFY_URL || "https://ntfy.sh",
        topic: ntfyTopic,
        token: env.OPENTIARA_NTFY_TOKEN || null,
        priority: env.OPENTIARA_NTFY_PRIORITY ? Number(env.OPENTIARA_NTFY_PRIORITY) : 4,
        publicUrl,
        callbackSecret: resolvedSecret,
        fetchFn,
        handoffQueue,
      }),
    );
  }

  const tgToken = String(env.OPENTIARA_TELEGRAM_BOT_TOKEN || "").trim();
  const tgChatId = String(env.OPENTIARA_TELEGRAM_CHAT_ID || "").trim();
  if (tgToken && tgChatId) {
    const rawAllowedUsers = String(env.OPENTIARA_TELEGRAM_ALLOWED_USER_IDS || "").trim();
    const allowedUserIds = rawAllowedUsers
      ? rawAllowedUsers
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : null;
    channels.push(
      createTelegramChannel({
        botToken: tgToken,
        allowedChatId: tgChatId,
        ...(allowedUserIds && allowedUserIds.length > 0 ? { allowedUserIds } : {}),
        apiBaseUrl: env.OPENTIARA_TELEGRAM_API_URL || "https://api.telegram.org",
        publicUrl,
        callbackSecret: resolvedSecret,
        fetchFn,
        handoffQueue,
        logger,
      }),
    );
  }

  const slackWebhook = String(env.OPENTIARA_SLACK_WEBHOOK_URL || "").trim();
  const slackSigningSecret = String(env.OPENTIARA_SLACK_SIGNING_SECRET || "").trim();
  if (slackWebhook || slackSigningSecret) {
    channels.push(
      createSlackChannel({
        webhookUrl: slackWebhook || null,
        signingSecret: slackSigningSecret || null,
        publicUrl,
        fetchFn,
        handoffQueue,
      }),
    );
  }

  const discordWebhook = String(env.OPENTIARA_DISCORD_WEBHOOK_URL || "").trim();
  const discordPublicKey = String(env.OPENTIARA_DISCORD_PUBLIC_KEY || "").trim();
  if (discordWebhook || discordPublicKey) {
    channels.push(
      createDiscordChannel({
        webhookUrl: discordWebhook || null,
        publicKeyHex: discordPublicKey || null,
        publicUrl,
        fetchFn,
        handoffQueue,
      }),
    );
  }

  return createChannelManager({
    handoffQueue,
    channels,
    logger,
  });
}
