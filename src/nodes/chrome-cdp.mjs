import { SecurityInvariantError, sanitizeScreenOutput } from "../guard/index.mjs";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

const KEY_DEFINITIONS = {
  Enter: { key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" },
  Backspace: { key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 },
  Tab: { key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 },
  Escape: { key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 },
  ArrowUp: { key: "ArrowUp", code: "ArrowUp", windowsVirtualKeyCode: 38 },
  ArrowDown: { key: "ArrowDown", code: "ArrowDown", windowsVirtualKeyCode: 40 },
  ArrowLeft: { key: "ArrowLeft", code: "ArrowLeft", windowsVirtualKeyCode: 37 },
  ArrowRight: { key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 },
};

/**
 * Ensures Chrome DevTools Protocol endpoints are strictly loopback-bound
 * so unauthenticated browser control is never exposed to a network interface.
 */
export function assertLoopbackCdpUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new SecurityInvariantError("CDP URL is required.", {
      code: "INVALID_CDP_URL",
      statusCode: 400,
    });
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SecurityInvariantError(`Invalid CDP URL: ${rawUrl}`, {
      code: "INVALID_CDP_URL",
      statusCode: 400,
    });
  }

  if (!["http:", "https:", "ws:", "wss:"].includes(parsed.protocol)) {
    throw new SecurityInvariantError(`Unsupported CDP protocol: ${parsed.protocol}`, {
      code: "INVALID_CDP_PROTOCOL",
      statusCode: 400,
    });
  }

  if (!LOOPBACK_HOSTS.has(parsed.hostname)) {
    throw new SecurityInvariantError(
      `Non-loopback CDP host rejected (${parsed.hostname}); bind Chrome CDP strictly to loopback.`,
      { code: "NON_LOOPBACK_CDP", statusCode: 403 },
    );
  }

  return parsed.toString().replace(/\/+$/, "");
}

/**
 * Layer 4 Live Browser Node driving a local Chromium browser via loopback
 * Chrome DevTools Protocol (using Node's native fetch and WebSocket).
 */
export class ChromeCdpNode {
  constructor({ cdpUrl = "http://127.0.0.1:9222" } = {}) {
    this.cdpUrl = assertLoopbackCdpUrl(cdpUrl);
  }

  async probe() {
    try {
      const res = await fetch(`${this.cdpUrl}/json/list`, {
        signal: AbortSignal.timeout(1500),
      });
      if (!res.ok) {
        return { connected: false, cdpUrl: this.cdpUrl, tabs: [] };
      }
      const list = await res.json();
      const tabs = (Array.isArray(list) ? list : [])
        .filter((item) => item?.type === "page" && typeof item.webSocketDebuggerUrl === "string")
        .map((item) => ({
          id: item.id,
          title: String(item.title || "Untitled Tab"),
          url: String(item.url || "about:blank"),
          wsUrl: item.webSocketDebuggerUrl,
        }));
      return { connected: true, cdpUrl: this.cdpUrl, tabs };
    } catch {
      return { connected: false, cdpUrl: this.cdpUrl, tabs: [] };
    }
  }

  async findTabByUrl(targetUrlOrOrigin = null) {
    const result = await this.probe();
    if (!result.connected || result.tabs.length === 0) return null;

    const candidates = result.tabs.filter(
      (tab) => !tab.url.startsWith("devtools://") && !tab.url.startsWith("chrome-extension://"),
    );
    const pool = candidates.length > 0 ? candidates : result.tabs;

    if (!targetUrlOrOrigin) {
      return pool.find((t) => t.url.startsWith("http://") || t.url.startsWith("https://")) || pool[0];
    }

    let wantedOrigin = null;
    try {
      wantedOrigin = new URL(targetUrlOrOrigin).origin;
    } catch {
      // treat as substring hint
    }

    if (wantedOrigin) {
      const exactOrigin = pool.find((tab) => {
        try {
          return new URL(tab.url).origin === wantedOrigin;
        } catch {
          return false;
        }
      });
      if (exactOrigin) return exactOrigin;
    }

    const substr = pool.find((tab) => tab.url.includes(targetUrlOrOrigin));
    return substr || null;
  }

  async sendCommand(wsUrl, method, params = {}) {
    assertLoopbackCdpUrl(wsUrl);
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      const commandId = 1;
      let settled = false;

      const cleanup = () => {
        clearTimeout(timer);
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
          try {
            ws.close();
          } catch {
            // ignore close error
          }
        }
      };

      const finish = (err, value) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (err) reject(err);
        else resolve(value);
      };

      const timer = setTimeout(() => {
        finish(new Error(`CDP command timed out: ${method}`));
      }, 5000);

      ws.addEventListener("open", () => {
        ws.send(JSON.stringify({ id: commandId, method, params }));
      });

      ws.addEventListener("message", (event) => {
        try {
          const payload = JSON.parse(String(event.data));
          if (payload.id !== commandId) return;
          if (payload.error) {
            finish(new Error(`CDP error (${method}): ${payload.error.message || "unknown"}`));
          } else {
            finish(null, payload.result ?? {});
          }
        } catch (err) {
          finish(err);
        }
      });

      ws.addEventListener("error", () => {
        finish(new Error(`CDP WebSocket error executing ${method}`));
      });

      ws.addEventListener("close", () => {
        if (!settled) {
          finish(new Error(`CDP WebSocket closed before ${method} completed`));
        }
      });
    });
  }

  async captureScreenshot(wsUrl) {
    const result = await this.sendCommand(wsUrl, "Page.captureScreenshot", {
      format: "jpeg",
      quality: 72,
    });
    return `data:image/jpeg;base64,${result.data}`;
  }

  async #getViewportSize(wsUrl, fallbackW = 1280, fallbackH = 800) {
    try {
      const dims = await this.sendCommand(wsUrl, "Runtime.evaluate", {
        expression: "({ w: window.innerWidth || 1280, h: window.innerHeight || 800 })",
        returnByValue: true,
      });
      if (dims?.result?.value?.w && dims?.result?.value?.h) {
        return { width: dims.result.value.w, height: dims.result.value.h };
      }
    } catch {
      // Fallback to default viewport geometry
    }
    return { width: fallbackW, height: fallbackH };
  }

  async clickAt(wsUrl, x, y, viewportWidth = 1280, viewportHeight = 800) {
    const { width, height } = await this.#getViewportSize(wsUrl, viewportWidth, viewportHeight);
    const px = x <= 1 ? Math.round(x * width) : Math.round(x);
    const py = y <= 1 ? Math.round(y * height) : Math.round(y);

    await this.sendCommand(wsUrl, "Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: px,
      y: py,
      button: "left",
      clickCount: 1,
    });
    await this.sendCommand(wsUrl, "Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: px,
      y: py,
      button: "left",
      clickCount: 1,
    });

    return { clicked: true, x: px, y: py, label: `CDP click (${px}, ${py})` };
  }

  async typeText(wsUrl, text) {
    const value = String(text ?? "");
    if (!value) return { typed: false, length: 0 };
    await this.sendCommand(wsUrl, "Input.insertText", { text: value });
    return { typed: true, length: value.length };
  }

  async pressKey(wsUrl, keyName) {
    const def = KEY_DEFINITIONS[keyName] || { key: String(keyName || "Enter") };
    await this.sendCommand(wsUrl, "Input.dispatchKeyEvent", {
      type: "rawKeyDown",
      key: def.key,
      code: def.code || def.key,
      windowsVirtualKeyCode: def.windowsVirtualKeyCode || 0,
      text: def.text || "",
    });
    await this.sendCommand(wsUrl, "Input.dispatchKeyEvent", {
      type: "keyUp",
      key: def.key,
      code: def.code || def.key,
      windowsVirtualKeyCode: def.windowsVirtualKeyCode || 0,
    });
    return { pressed: true, key: def.key };
  }

  async scrollAt(wsUrl, x = 0.5, y = 0.5, deltaY = 320) {
    const { width, height } = await this.#getViewportSize(wsUrl);
    const px = x <= 1 ? Math.round(x * width) : Math.round(x);
    const py = y <= 1 ? Math.round(y * height) : Math.round(y);
    const dy = Number(deltaY) || 320;

    await this.sendCommand(wsUrl, "Input.dispatchMouseEvent", {
      type: "mouseWheel",
      x: px,
      y: py,
      deltaX: 0,
      deltaY: dy,
    });
    return { scrolled: true, deltaY: dy };
  }

  /**
   * Injects a sensitive credential or OTP directly into the active DOM element
   * without logging or returning the plaintext value. When expectedOrigin is
   * provided, atomically verifies location.origin inside the page first so a
   * mid-flight redirect can never hijack secret injection.
   */
  async injectBlindSecret(wsUrl, selector, secret, expectedOrigin = null) {
    const payloadJson = JSON.stringify({ selector, secret, expectedOrigin });
    const expression = `(() => {
      const { selector, secret, expectedOrigin } = ${payloadJson};
      if (expectedOrigin && location.origin !== expectedOrigin) {
        return { injected: false, reason: "DOM_ORIGIN_MISMATCH", selector };
      }
      const el = document.querySelector(selector);
      if (!el) return { injected: false, reason: "SELECTOR_NOT_FOUND", selector };
      el.focus();
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
      if (setter) setter.call(el, secret);
      else el.value = secret;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return { injected: true, reason: null, selector };
    })()`;

    const res = await this.sendCommand(wsUrl, "Runtime.evaluate", {
      expression,
      returnByValue: true,
    });
    const value = res?.result?.value ?? {};
    return {
      injected: Boolean(value.injected),
      reason: value.reason || null,
      selector,
    };
  }

  async readSanitizedSummary(wsUrl) {
    const res = await this.sendCommand(wsUrl, "Runtime.evaluate", {
      expression:
        "({ title: document.title || '', origin: location.origin || '', snippet: (document.body?.innerText || '').replace(/\\s+/g, ' ').slice(0, 260) })",
      returnByValue: true,
    });
    const info = res?.result?.value ?? { title: "", origin: "", snippet: "" };
    return sanitizeScreenOutput(
      `Title: ${info.title}\nOrigin: ${info.origin}\nText: ${info.snippet}`,
    );
  }
}
