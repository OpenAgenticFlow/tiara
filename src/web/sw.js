/* OpenTiara Pocket Inbox Service Worker — Zero-Install Lock-Screen Web Push */
self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let payload = {
    title: "OpenTiara · Action Needed",
    body: "Open Pocket Inbox to review your waiting AI agent.",
    tag: "opentiara-alert",
    url: "/",
  };
  try {
    if (event.data) {
      const parsed = event.data.json();
      if (parsed && typeof parsed === "object") {
        payload = { ...payload, ...parsed };
      }
    }
  } catch {
    try {
      const text = event.data?.text();
      if (text) payload.body = text.slice(0, 160);
    } catch {
      // use default payload
    }
  }

  event.waitUntil(
    Promise.all([
      self.registration.showNotification(payload.title, {
        body: payload.body,
        tag: payload.tag || "opentiara-alert",
        icon: "/assets/opentiara-icon.png",
        badge: "/assets/opentiara-icon.png",
        requireInteraction: true,
        data: {
          url: payload.url || "/",
          ticketId: payload.ticketId || null,
          status: payload.status || "",
        },
      }),
      self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clientList) => {
        for (const client of clientList) {
          client.postMessage({
            type: "tiara:sync",
            ticketId: payload.ticketId || null,
            status: payload.status || "",
          });
        }
      }),
    ]),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const targetUrl = event.notification?.data?.url || "/";
  const ticketId = event.notification?.data?.ticketId || null;
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clientList) => {
      for (const client of clientList) {
        if ("focus" in client) {
          client.postMessage({
            type: "tiara:sync",
            ticketId,
            url: targetUrl,
          });
          if ("navigate" in client && targetUrl) {
            client.navigate(targetUrl).catch(() => {});
          }
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    }),
  );
});
