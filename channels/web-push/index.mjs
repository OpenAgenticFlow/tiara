import fs from "node:fs";
import path from "node:path";
import {
  buildVapidAuthorization,
  encryptWebPushPayload,
  generateVapidKeypair,
  validatePushSubscription,
} from "../../src/crypto/web-push.mjs";

const WAITING_STATUSES = new Set(["PAUSED_FOR_HUMAN", "AWAITING_OTP", "LIVE_TAKEOVER", "FIREWALL_BLOCKED"]);
const MAX_SUBSCRIPTIONS = 32;
const MAX_DEDUP_KEYS = 256;

/**
 * Zero-dependency Web Push notification channel (RFC 8292 VAPID + RFC 8291 aes128gcm).
 * Wakes paired iOS Safari (Home Screen PWA) and Android Chrome devices on the lock screen
 * without requiring any App Store or APK install, while guaranteeing 0 secret bytes leave RAM.
 */
export function createWebPushChannel({
  vapidKeys = generateVapidKeypair(),
  subscriptionsPath = null,
  subject = "mailto:security@opentiara.local",
  fetchFn = fetch,
  allowLoopbackEndpointForTest = false,
  logger = console.error,
} = {}) {
  const subscriptions = new Map();
  const notifiedKeys = new Set();

  function loadPersisted() {
    if (!subscriptionsPath || !fs.existsSync(subscriptionsPath)) return;
    try {
      const list = JSON.parse(fs.readFileSync(subscriptionsPath, "utf8"));
      if (!Array.isArray(list)) return;
      for (const item of list) {
        try {
          const valid = validatePushSubscription(item, { allowLoopbackEndpointForTest });
          subscriptions.set(valid.endpoint, valid);
        } catch {
          // Skip invalid entries
        }
      }
    } catch {
      // Ignore corrupt subscription store
    }
  }

  function persist() {
    if (!subscriptionsPath) return;
    try {
      fs.mkdirSync(path.dirname(subscriptionsPath), { recursive: true, mode: 0o700 });
      fs.writeFileSync(
        subscriptionsPath,
        JSON.stringify([...subscriptions.values()], null, 2),
        { mode: 0o600 },
      );
    } catch (err) {
      logger?.(`[channel:web-push] Failed to persist subscriptions: ${err?.message || "error"}`);
    }
  }

  loadPersisted();

  function getPublicKey() {
    return vapidKeys.publicKeyBase64Url;
  }

  function count() {
    return subscriptions.size;
  }

  function subscribe(rawSub) {
    const valid = validatePushSubscription(rawSub, { allowLoopbackEndpointForTest });
    if (subscriptions.size >= MAX_SUBSCRIPTIONS && !subscriptions.has(valid.endpoint)) {
      const oldest = subscriptions.keys().next().value;
      if (oldest) subscriptions.delete(oldest);
    }
    subscriptions.set(valid.endpoint, valid);
    persist();
    return { ok: true, subscriptionCount: subscriptions.size };
  }

  function unsubscribe(endpoint) {
    const key = String(endpoint || "").trim();
    const removed = subscriptions.delete(key);
    if (removed) persist();
    return { ok: true, removed, subscriptionCount: subscriptions.size };
  }

  function buildSanitizedNotification(ticket) {
    const status = String(ticket?.status || "");
    const origin = String(ticket?.origin || "").slice(0, 120);
    const id = String(ticket?.id || "");
    let title = "OpenTiara · Action Needed";
    let body = "Open Pocket Inbox to review the waiting agent handoff.";

    if (status === "PAUSED_FOR_HUMAN") {
      const action = String(ticket?.action || "action").slice(0, 60);
      const summary = String(ticket?.summary || "").slice(0, 110);
      title = "OpenTiara · PAUSED_FOR_HUMAN";
      body = summary || `Approve ${action}${origin ? ` on ${origin}` : ""} (0 B secret to LLM)`;
    } else if (status === "AWAITING_OTP") {
      const hint = String(ticket?.serviceHint || origin || "active login").slice(0, 80);
      title = "OpenTiara · Blind OTP Requested";
      body = `Deliver verification code for ${hint} (0 B to LLM)`;
    } else if (status === "LIVE_TAKEOVER") {
      const reason = String(ticket?.reason || "Human interaction needed").slice(0, 110);
      title = "OpenTiara · 5s Live Touch Takeover";
      body = reason;
    } else if (status === "FIREWALL_BLOCKED") {
      const rule = String(ticket?.action || "FW").slice(0, 32);
      const summary = String(ticket?.summary || "Blocked exfiltration attempt").slice(0, 120);
      title = `OpenTiara · Firewall Blocked [${rule}]`;
      body = `${summary} (0 B leaked)`;
    }

    return {
      title,
      body,
      tag: `opentiara-${id}`,
      ticketId: id,
      status,
      url: id ? `/#ticket=${encodeURIComponent(id)}` : "/",
    };
  }

  async function sendPayload(payloadObj) {
    if (subscriptions.size === 0) {
      return { sent: 0, failed: 0, pruned: 0 };
    }
    const plaintext = JSON.stringify(payloadObj);
    let sent = 0;
    let failed = 0;
    let pruned = 0;

    for (const [endpoint, sub] of [...subscriptions.entries()]) {
      try {
        const encrypted = encryptWebPushPayload(plaintext, sub.keys);
        const vapid = buildVapidAuthorization({
          endpoint,
          vapidKeys,
          subject,
        });
        const res = await fetchFn(endpoint, {
          method: "POST",
          headers: {
            Authorization: vapid.authorization,
            "Content-Encoding": encrypted.contentEncoding,
            "Content-Type": "application/octet-stream",
            TTL: "300",
            Urgency: "high",
          },
          body: encrypted.body,
          signal: AbortSignal.timeout(8000),
        });
        if (res.status === 404 || res.status === 410) {
          subscriptions.delete(endpoint);
          pruned += 1;
        } else if (res.ok) {
          sent += 1;
        } else {
          failed += 1;
        }
      } catch {
        failed += 1;
      }
    }

    if (pruned > 0) persist();
    return { sent, failed, pruned };
  }

  async function notify(ticket) {
    if (!ticket || !WAITING_STATUSES.has(ticket.status)) {
      return { skipped: true };
    }
    const dedupKey = `${ticket.id}:${ticket.status}`;
    if (notifiedKeys.has(dedupKey)) {
      return { skipped: true, duplicate: true };
    }
    if (notifiedKeys.size >= MAX_DEDUP_KEYS) {
      const oldest = notifiedKeys.values().next().value;
      if (oldest) notifiedKeys.delete(oldest);
    }
    notifiedKeys.add(dedupKey);
    return sendPayload(buildSanitizedNotification(ticket));
  }

  async function sendTestPush() {
    return sendPayload({
      title: "OpenTiara · Lock-Screen Push Active",
      body: "Your phone will wake automatically when an agent pauses (0 B secret to LLM).",
      tag: "opentiara-test",
      status: "TEST",
      url: "/",
    });
  }

  return {
    name: "web-push",
    getPublicKey,
    count,
    subscribe,
    unsubscribe,
    notify,
    sendPayload,
    sendTestPush,
    buildSanitizedNotification,
    start() {},
    stop() {},
  };
}
