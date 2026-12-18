import { SecurityInvariantError, sanitizeScreenOutput } from "../guard/index.mjs";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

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
      quality: 75,
    });
    return `data:image/jpeg;base64,${result.data}`;
  }

  async clickAt(wsUrl, x, y, viewportWidth = 1280, viewportHeight = 800) {
    let width = viewportWidth;
    let height = viewportHeight;
    try {
      const dims = await this.sendCommand(wsUrl, "Runtime.evaluate", {
        expression: "({ w: window.innerWidth || 1280, h: window.innerHeight || 800 })",
        returnByValue: true,
      });
      if (dims?.result?.value?.w && dims?.result?.value?.h) {
        width = dims.result.value.w;
        height = dims.result.value.h;
      }
    } catch {
      // Fallback to default viewport geometry
    }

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

    return { clicked: true, x: px, y: py, label: `CDP (${px}, ${py})` };
  }

  /**
   * Injects a sensitive credential or OTP directly into the active DOM element
   * without logging or returning the plaintext value.
   */
  async injectBlindSecret(wsUrl, selector, secret) {
    const payloadJson = JSON.stringify({ selector, secret });
    const expression = `(() => {
      const { selector, secret } = ${payloadJson};
      const el = document.querySelector(selector);
      if (!el) return { injected: false, selector };
      el.focus();
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
      if (setter) setter.call(el, secret);
      else el.value = secret;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return { injected: true, selector };
    })()`;

    const res = await this.sendCommand(wsUrl, "Runtime.evaluate", {
      expression,
      returnByValue: true,
    });
    return {
      injected: Boolean(res?.result?.value?.injected),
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
