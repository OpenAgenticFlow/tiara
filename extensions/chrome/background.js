const NATIVE_HOST_NAME = "dev.opentiara.host";

let port = null;
let reconnectTimer = null;

function connectNativeHost() {
  if (port) return port;
  try {
    port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  } catch {
    port = null;
    return null;
  }
  port.onMessage.addListener((msg) => {
    void handleHostMessage(msg);
  });
  port.onDisconnect.addListener(() => {
    port = null;
    if (reconnectTimer) clearTimeout(reconnectTimer);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connectNativeHost();
    }, 2000);
  });
  return port;
}

function sendResponse(payload) {
  if (!port) return;
  try {
    port.postMessage(payload);
  } catch {
    // Ignore transient disconnect
  }
}

async function getActiveTab() {
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return activeTab || null;
}

function parseOrigin(rawUrl) {
  try {
    return new URL(rawUrl).origin;
  } catch {
    return "";
  }
}

async function handleHostMessage(msg) {
  if (!msg || typeof msg !== "object") return;
  const requestId = String(msg.requestId || "");

  if (msg.type === "ping") {
    sendResponse({ type: "pong", requestId, ok: true });
    return;
  }

  if (msg.type === "list_tabs") {
    try {
      const activeTab = await getActiveTab();
      const tabs = activeTab?.id && activeTab.url
        ? [{
            id: activeTab.id,
            title: String(activeTab.title || "Untitled Tab"),
            url: String(activeTab.url),
            origin: parseOrigin(activeTab.url),
          }]
        : [];
      sendResponse({ type: "list_tabs_result", requestId, tabs });
    } catch {
      sendResponse({ type: "list_tabs_result", requestId, tabs: [] });
    }
    return;
  }

  if (msg.type === "capture_frame") {
    try {
      const activeTab = await getActiveTab();
      if (!activeTab?.id) {
        sendResponse({ type: "error", requestId, code: "NO_ACTIVE_TAB" });
        return;
      }
      const quality = Math.max(25, Math.min(95, Math.round(Number(msg.quality) || 65)));
      const dataUri = await chrome.tabs.captureVisibleTab(activeTab.windowId, {
        format: "jpeg",
        quality,
      });
      sendResponse({ type: "capture_frame_result", requestId, dataUri });
    } catch {
      sendResponse({ type: "error", requestId, code: "CAPTURE_FAILED" });
    }
    return;
  }

  if (msg.type === "takeover_action") {
    try {
      const activeTab = await getActiveTab();
      if (!activeTab?.id || !activeTab.url) {
        sendResponse({ type: "error", requestId, code: "NO_ACTIVE_TAB" });
        return;
      }
      const expectedOrigin = String(msg.origin || "");
      const activeOrigin = new URL(activeTab.url).origin;
      if (expectedOrigin && activeOrigin !== expectedOrigin) {
        sendResponse({ type: "error", requestId, code: "DOM_ORIGIN_MISMATCH" });
        return;
      }
      const action = msg.action || {};
      const [execResult] = await chrome.scripting.executeScript({
        target: { tabId: activeTab.id },
        args: [action, expectedOrigin],
        func: (act, orig) => {
          if (orig && location.origin !== orig) {
            return { ok: false, code: "DOM_ORIGIN_MISMATCH" };
          }
          const w = window.innerWidth || 1280;
          const h = window.innerHeight || 800;
          if (act.type === "click") {
            const x = Math.round(Math.max(0, Math.min(1, Number(act.x) || 0)) * w);
            const y = Math.round(Math.max(0, Math.min(1, Number(act.y) || 0)) * h);
            const el = document.elementFromPoint(x, y);
            if (el) {
              el.focus?.();
              el.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, clientX: x, clientY: y }));
              el.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, clientX: x, clientY: y }));
              el.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, clientX: x, clientY: y }));
              el.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, clientX: x, clientY: y }));
              el.click?.();
            }
            return { ok: true, label: `Extension tap (${x}, ${y})` };
          }
          if (act.type === "drag") {
            const sx = Math.round(Math.max(0, Math.min(1, Number(act.x1) || 0)) * w);
            const sy = Math.round(Math.max(0, Math.min(1, Number(act.y1) || 0)) * h);
            const ex = Math.round(Math.max(0, Math.min(1, Number(act.x2) || 0)) * w);
            const ey = Math.round(Math.max(0, Math.min(1, Number(act.y2) || 0)) * h);
            const steps = Math.max(2, Math.min(30, Number(act.steps) || 10));
            const target = document.elementFromPoint(sx, sy) || document.body;
            target.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, clientX: sx, clientY: sy }));
            target.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, clientX: sx, clientY: sy }));
            for (let i = 1; i <= steps; i += 1) {
              const r = i / steps;
              const mx = Math.round(sx + (ex - sx) * r);
              const my = Math.round(sy + (ey - sy) * r);
              target.dispatchEvent(new PointerEvent("pointermove", { bubbles: true, clientX: mx, clientY: my, buttons: 1 }));
              target.dispatchEvent(new MouseEvent("mousemove", { bubbles: true, clientX: mx, clientY: my, buttons: 1 }));
            }
            target.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, clientX: ex, clientY: ey }));
            target.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, clientX: ex, clientY: ey }));
            return { ok: true, label: `Extension drag (${sx}, ${sy}) → (${ex}, ${ey})` };
          }
          if (act.type === "type") {
            const el = document.activeElement;
            if (el && ("value" in el)) {
              const val = String(act.text || "");
              el.value = String(el.value || "") + val;
              el.dispatchEvent(new Event("input", { bubbles: true }));
              el.dispatchEvent(new Event("change", { bubbles: true }));
            }
            return { ok: true };
          }
          if (act.type === "key") {
            const el = document.activeElement || document.body;
            const key = String(act.key || "Enter");
            el.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true }));
            el.dispatchEvent(new KeyboardEvent("keyup", { key, bubbles: true }));
            if (key === "Enter" && el.form?.requestSubmit) el.form.requestSubmit();
            return { ok: true };
          }
          if (act.type === "scroll") {
            window.scrollBy({ top: Number(act.deltaY) || 320, behavior: "instant" });
            return { ok: true };
          }
          return { ok: false, code: "UNSUPPORTED_ACTION" };
        },
      });
      const out = execResult?.result || { ok: false, code: "EXECUTE_FAILED" };
      sendResponse({ type: "takeover_action_result", requestId, ...out });
    } catch {
      sendResponse({ type: "error", requestId, code: "TAKEOVER_ACTION_EXCEPTION" });
    }
    return;
  }

  if (msg.type === "read_dom_text") {
    try {
      const selector = String(msg.selector || "").trim();
      const expectedOrigin = String(msg.origin || "");
      if (!selector || /password/i.test(selector)) {
        sendResponse({ type: "read_dom_text_result", requestId, found: false, forbidden: true, text: "" });
        return;
      }
      const activeTab = await getActiveTab();
      if (!activeTab?.id || !activeTab.url) {
        sendResponse({ type: "read_dom_text_result", requestId, found: false, originMismatch: false, text: "" });
        return;
      }
      const activeOrigin = new URL(activeTab.url).origin;
      if (expectedOrigin && activeOrigin !== expectedOrigin) {
        sendResponse({ type: "read_dom_text_result", requestId, found: false, originMismatch: true, text: "" });
        return;
      }
      const [execResult] = await chrome.scripting.executeScript({
        target: { tabId: activeTab.id },
        args: [selector, expectedOrigin],
        func: (sel, orig) => {
          if (orig && location.origin !== orig) {
            return { found: false, originMismatch: true, forbidden: false, text: "" };
          }
          const el = document.querySelector(sel);
          if (!el) return { found: false, originMismatch: false, forbidden: false, text: "" };
          const tag = (el.tagName || "").toLowerCase();
          if (tag === "input" && (el.getAttribute?.("type") || "").toLowerCase() === "password") {
            return { found: false, originMismatch: false, forbidden: true, text: "" };
          }
          const raw = (tag === "input" || tag === "textarea")
            ? String(el.value || "")
            : String(el.innerText || el.textContent || "");
          return {
            found: true,
            originMismatch: false,
            forbidden: false,
            text: raw.replace(/\s+/g, " ").trim().slice(0, 160),
          };
        },
      });
      sendResponse({ type: "read_dom_text_result", requestId, ...(execResult?.result || {}) });
    } catch {
      sendResponse({ type: "read_dom_text_result", requestId, found: false, text: "" });
    }
    return;
  }

  if (msg.type === "read_summary") {
    try {
      const activeTab = await getActiveTab();
      if (!activeTab?.id) {
        sendResponse({ type: "read_summary_result", requestId, title: "", origin: "", snippet: "" });
        return;
      }
      const [execResult] = await chrome.scripting.executeScript({
        target: { tabId: activeTab.id },
        func: () => ({
          title: document.title || "",
          origin: location.origin || "",
          snippet: (document.body?.innerText || "").replace(/\s+/g, " ").slice(0, 260),
        }),
      });
      sendResponse({ type: "read_summary_result", requestId, ...(execResult?.result || {}) });
    } catch {
      sendResponse({ type: "read_summary_result", requestId, title: "", origin: "", snippet: "" });
    }
    return;
  }

  if (msg.type !== "blind_inject") {
    sendResponse({
      type: "error",
      requestId,
      code: "UNSUPPORTED_MESSAGE_TYPE",
    });
    return;
  }

  const expectedOrigin = String(msg.origin || "");
  const selector = String(msg.selector || "");
  let secretValue = typeof msg.secret === "string" ? msg.secret : "";

  try {
    if (!expectedOrigin || !selector || !secretValue) {
      sendResponse({
        type: "blind_inject_result",
        requestId,
        injected: false,
        reason: "INVALID_PAYLOAD",
      });
      return;
    }

    const activeTab = await getActiveTab();
    if (!activeTab?.id || !activeTab.url) {
      sendResponse({
        type: "blind_inject_result",
        requestId,
        injected: false,
        reason: "NO_ACTIVE_TAB",
      });
      return;
    }

    let activeOrigin = "";
    try {
      activeOrigin = new URL(activeTab.url).origin;
    } catch {
      activeOrigin = "";
    }

    if (activeOrigin !== expectedOrigin) {
      sendResponse({
        type: "blind_inject_result",
        requestId,
        injected: false,
        reason: "DOM_ORIGIN_MISMATCH",
      });
      return;
    }

    const [execResult] = await chrome.scripting.executeScript({
      target: { tabId: activeTab.id },
      args: [selector, secretValue, expectedOrigin],
      func: (sel, secret, orig) => {
        if (location.origin !== orig) {
          return { injected: false, reason: "DOM_ORIGIN_MISMATCH" };
        }
        const el = document.querySelector(sel);
        if (!el) {
          return { injected: false, reason: "SELECTOR_NOT_FOUND" };
        }
        el.focus();
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
        if (setter) setter.call(el, secret);
        else el.value = secret;
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        return { injected: true, reason: null };
      },
    });

    const outcome = execResult?.result || { injected: false, reason: "EXECUTE_FAILED" };
    sendResponse({
      type: "blind_inject_result",
      requestId,
      injected: Boolean(outcome.injected),
      reason: outcome.reason || null,
    });
  } catch {
    sendResponse({
      type: "blind_inject_result",
      requestId,
      injected: false,
      reason: "INJECT_EXCEPTION",
    });
  } finally {
    secretValue = "";
  }
}

chrome.runtime.onInstalled.addListener(() => {
  connectNativeHost();
});

chrome.runtime.onStartup.addListener(() => {
  connectNativeHost();
});
