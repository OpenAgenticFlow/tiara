const NATIVE_HOST_NAME = "dev.opentiara.host";

let port = null;

function connectNativeHost() {
  if (port) return port;
  port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  port.onMessage.addListener((msg) => {
    void handleHostMessage(msg);
  });
  port.onDisconnect.addListener(() => {
    port = null;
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

async function handleHostMessage(msg) {
  if (!msg || typeof msg !== "object") return;
  const requestId = String(msg.requestId || "");

  if (msg.type === "ping") {
    sendResponse({ type: "pong", requestId, ok: true });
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

    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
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
