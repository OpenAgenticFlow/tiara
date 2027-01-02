import crypto from "node:crypto";
import { SecurityInvariantError, sanitizeScreenOutput } from "../guard/index.mjs";
import { normalizePageStateSnapshot } from "../core/binding.mjs";

const DEFAULT_CLAIM_TTL_MS = 15_000;
const DEFAULT_COMMAND_TIMEOUT_MS = 8_000;

/**
 * Loopback Hub coordinator for the Zero-CDP-flag MV3 Chrome Extension bridge
 * (`opentiara native-host`).
 *
 * Security invariant: plaintext secrets NEVER travel over SSE. For `blind_inject`,
 * the Hub parks the secret in memory under a short-lived, single-use `claimId`,
 * emits only `{ claimId, origin, selector }` over SSE, and deletes the secret
 * immediately when claimed over loopback Bearer-authenticated POST.
 */
export class ExtensionBridgeNode {
  #bridgeRes = null;
  #bridgeSessionId = null;
  #extensionId = null;
  #connectedAt = null;
  #pending = new Map();
  #secretClaims = new Map();

  isConnected() {
    return Boolean(this.#bridgeRes && !this.#bridgeRes.writableEnded && !this.#bridgeRes.destroyed);
  }

  status() {
    return {
      connected: this.isConnected(),
      extensionId: this.isConnected() ? this.#extensionId : null,
      connectedAt: this.isConnected() ? this.#connectedAt : null,
      pendingCommands: this.#pending.size,
    };
  }

  attachBridge(res, { extensionId = null } = {}) {
    if (this.#bridgeRes && this.#bridgeRes !== res) {
      this.detachBridge(this.#bridgeRes);
    }
    this.#bridgeRes = res;
    this.#bridgeSessionId = crypto.randomBytes(16).toString("base64url");
    this.#extensionId = extensionId ? String(extensionId).slice(0, 64) : null;
    this.#connectedAt = new Date().toISOString();
    res.on?.("close", () => this.detachBridge(res));
    return this.#bridgeSessionId;
  }

  detachBridge(res = null) {
    if (res && this.#bridgeRes !== res) return;
    const prev = this.#bridgeRes;
    this.#bridgeRes = null;
    this.#bridgeSessionId = null;
    this.#extensionId = null;
    this.#connectedAt = null;
    if (prev && !prev.writableEnded && !prev.destroyed) {
      try {
        prev.end();
      } catch {
        // ignore close error
      }
    }
    for (const [reqId, entry] of this.#pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(
        new SecurityInvariantError("Chrome extension bridge disconnected.", {
          code: "EXTENSION_BRIDGE_DISCONNECTED",
          statusCode: 503,
        }),
      );
      this.#pending.delete(reqId);
    }
  }

  #pruneExpiredClaims() {
    const now = Date.now();
    for (const [id, entry] of this.#secretClaims.entries()) {
      if (entry.expiresAt <= now) {
        entry.secret = "";
        this.#secretClaims.delete(id);
      }
    }
  }

  parkSecretClaim(secret, ttlMs = DEFAULT_CLAIM_TTL_MS) {
    this.#pruneExpiredClaims();
    const claimId = crypto.randomBytes(18).toString("base64url");
    this.#secretClaims.set(claimId, {
      secret: String(secret ?? ""),
      bridgeSessionId: this.#bridgeSessionId,
      expiresAt: Date.now() + Math.max(1000, Number(ttlMs) || DEFAULT_CLAIM_TTL_MS),
    });
    return claimId;
  }

  claimSecret(claimId, { bridgeSessionId = null } = {}) {
    this.#pruneExpiredClaims();
    const key = String(claimId || "").trim();
    const entry = this.#secretClaims.get(key);
    if (!entry || entry.expiresAt <= Date.now()) {
      this.#secretClaims.delete(key);
      throw new SecurityInvariantError("Secret claim not found or already consumed.", {
        code: "CLAIM_NOT_FOUND",
        statusCode: 404,
      });
    }
    if (
      entry.bridgeSessionId &&
      bridgeSessionId &&
      entry.bridgeSessionId !== bridgeSessionId
    ) {
      throw new SecurityInvariantError("Secret claim does not belong to this bridge session.", {
        code: "CLAIM_SESSION_MISMATCH",
        statusCode: 403,
      });
    }
    const secret = entry.secret;
    entry.secret = "";
    this.#secretClaims.delete(key);
    return { secret };
  }

  handleReply(reply = {}) {
    if (!reply || typeof reply !== "object") return { ok: false, matched: false };
    const reqId = String(reply.requestId || "").trim();
    const entry = this.#pending.get(reqId);
    if (!entry) return { ok: true, matched: false };
    this.#pending.delete(reqId);
    clearTimeout(entry.timer);
    if (reply.type === "error") {
      entry.reject(
        new SecurityInvariantError(reply.message || reply.code || "Extension bridge error", {
          code: reply.code || "EXTENSION_BRIDGE_ERROR",
          statusCode: 409,
        }),
      );
    } else {
      entry.resolve(reply);
    }
    return { ok: true, matched: true };
  }

  sendCommand(type, payload = {}, { timeoutMs = DEFAULT_COMMAND_TIMEOUT_MS } = {}) {
    if (!this.isConnected()) {
      return Promise.reject(
        new SecurityInvariantError("No Chrome extension native-host bridge connected.", {
          code: "EXTENSION_BRIDGE_OFFLINE",
          statusCode: 503,
        }),
      );
    }
    const requestId = crypto.randomUUID();
    const msg = { type, requestId, ...payload };

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(requestId);
        reject(
          new SecurityInvariantError(`Extension bridge command timed out (${type}).`, {
            code: "EXTENSION_BRIDGE_TIMEOUT",
            statusCode: 504,
          }),
        );
      }, timeoutMs);
      timer.unref?.();
      this.#pending.set(requestId, { resolve, reject, timer });
      try {
        this.#bridgeRes.write(`event: extension_cmd\ndata: ${JSON.stringify(msg)}\n\n`);
      } catch (err) {
        clearTimeout(timer);
        this.#pending.delete(requestId);
        reject(err);
      }
    });
  }

  async listTabs() {
    const res = await this.sendCommand("list_tabs");
    return Array.isArray(res?.tabs) ? res.tabs : [];
  }

  async findTabByUrl(targetUrlOrOrigin = null) {
    if (!this.isConnected()) return null;
    try {
      const tabs = await this.listTabs();
      if (tabs.length === 0) return null;
      if (!targetUrlOrOrigin) return tabs[0];

      let wantedOrigin = null;
      try {
        wantedOrigin = new URL(targetUrlOrOrigin).origin;
      } catch {
        wantedOrigin = null;
      }
      if (wantedOrigin) {
        const exact = tabs.find((t) => {
          try {
            return (t.origin || new URL(t.url).origin) === wantedOrigin;
          } catch {
            return false;
          }
        });
        if (exact) return exact;
      }
      return tabs.find((t) => String(t.url || "").includes(targetUrlOrOrigin)) || null;
    } catch {
      return null;
    }
  }

  async captureScreenshot(tabId, { quality = 65, expectedOrigin = null } = {}) {
    const safeQuality = Math.max(25, Math.min(95, Math.round(Number(quality) || 65)));
    const res = await this.sendCommand("capture_frame", {
      tabId,
      quality: safeQuality,
      origin: expectedOrigin,
    });
    if (!res?.dataUri || typeof res.dataUri !== "string") {
      throw new SecurityInvariantError("Extension failed to capture visible tab frame.", {
        code: "EXTENSION_CAPTURE_FAILED",
        statusCode: 502,
      });
    }
    return res.dataUri;
  }

  async injectBlindSecret(tabId, selector, secret, expectedOrigin = null, opts = {}) {
    const claimId = this.parkSecretClaim(secret);
    try {
      const res = await this.sendCommand("blind_inject", {
        tabId,
        selector,
        origin: expectedOrigin,
        claimId,
        maskInput: opts?.maskInput !== false,
        autoSubmit: Boolean(opts?.autoSubmit),
      });
      return {
        injected: Boolean(res?.injected),
        reason: res?.reason || null,
        selector,
        masked: Boolean(res?.masked),
        splitCount: Number(res?.splitCount) || 1,
        submitted: Boolean(res?.submitted),
      };
    } finally {
      // Ensure unclaimed secret bytes are wiped immediately if extension failed before claiming
      const leftover = this.#secretClaims.get(claimId);
      if (leftover) {
        leftover.secret = "";
        this.#secretClaims.delete(claimId);
      }
    }
  }

  async clickAt(tabId, x, y, expectedOrigin = null) {
    const res = await this.sendCommand("takeover_action", {
      tabId,
      origin: expectedOrigin,
      action: { type: "click", x: Number(x), y: Number(y) },
    });
    return {
      clicked: Boolean(res?.ok !== false),
      x: Number(x),
      y: Number(y),
      label: res?.label || `Extension click (${Math.round(Number(x) * 100)}%, ${Math.round(Number(y) * 100)}%)`,
    };
  }

  async dragAt(tabId, x1, y1, x2, y2, steps = 10, expectedOrigin = null) {
    const res = await this.sendCommand("takeover_action", {
      tabId,
      origin: expectedOrigin,
      action: {
        type: "drag",
        x1: Number(x1),
        y1: Number(y1),
        x2: Number(x2),
        y2: Number(y2),
        steps: Math.max(2, Math.min(30, Number(steps) || 10)),
      },
    });
    return {
      dragged: Boolean(res?.ok !== false),
      label: res?.label || `Extension drag (${Math.round(Number(x1) * 100)}%, ${Math.round(Number(y1) * 100)}%) → (${Math.round(Number(x2) * 100)}%, ${Math.round(Number(y2) * 100)}%)`,
    };
  }

  async typeText(tabId, text, expectedOrigin = null) {
    await this.sendCommand("takeover_action", {
      tabId,
      origin: expectedOrigin,
      action: { type: "type", text: String(text ?? "") },
    });
    return { typed: true, length: String(text ?? "").length };
  }

  async pressKey(tabId, key, expectedOrigin = null) {
    await this.sendCommand("takeover_action", {
      tabId,
      origin: expectedOrigin,
      action: { type: "key", key: String(key || "Enter") },
    });
    return { pressed: true, key: String(key || "Enter") };
  }

  async scrollAt(tabId, x = 0.5, y = 0.5, deltaY = 320, expectedOrigin = null) {
    await this.sendCommand("takeover_action", {
      tabId,
      origin: expectedOrigin,
      action: { type: "scroll", x: Number(x), y: Number(y), deltaY: Number(deltaY) || 320 },
    });
    return { scrolled: true, deltaY: Number(deltaY) || 320 };
  }

  async readDomText(tabId, selector, expectedOrigin = null) {
    if (typeof selector !== "string" || selector.trim().length === 0) {
      throw new SecurityInvariantError("DOM selector is required.", {
        code: "INVALID_DOM_SELECTOR",
        statusCode: 400,
      });
    }
    const trimmed = selector.trim();
    if (
      /(?:password|passcode|passwd|pwd|otp|totp|one-time-code|2fa|mfa|\bpin\b|cvv|cvc|cc-|secret|token|authcode|verify-?code)/i.test(
        trimmed,
      ) ||
      /(?:^|[\s>+~,(])(?:input|textarea|select|option|script|style|noscript)\b/i.test(trimmed) ||
      /contenteditable/i.test(trimmed)
    ) {
      throw new SecurityInvariantError("Refusing to read DOM text from sensitive or input selector.", {
        code: "FORBIDDEN_DOM_SELECTOR",
        statusCode: 403,
      });
    }
    const res = await this.sendCommand("read_dom_text", {
      tabId,
      selector: trimmed,
      origin: expectedOrigin,
    });
    if (res?.forbidden) {
      throw new SecurityInvariantError("Refusing to read DOM text from sensitive or input element.", {
        code: "FORBIDDEN_DOM_SELECTOR",
        statusCode: 403,
      });
    }
    return {
      found: Boolean(res?.found),
      originMismatch: Boolean(res?.originMismatch),
      text: String(res?.text || ""),
      selector: trimmed,
    };
  }

  async capturePageState(tabId, expectedOrigin = null) {
    const res = await this.sendCommand("capture_page_state", {
      tabId,
      origin: expectedOrigin,
    });
    if (res?.originMismatch) {
      return { captured: false, originMismatch: true, snapshot: null };
    }
    const snapshot = normalizePageStateSnapshot(res?.snapshot);
    return {
      captured: Boolean(res?.captured && snapshot),
      originMismatch: false,
      snapshot,
    };
  }

  async readSanitizedSummary(tabId, expectedOrigin = null) {
    const res = await this.sendCommand("read_summary", { tabId, origin: expectedOrigin });
    return sanitizeScreenOutput(
      `Title: ${res?.title || ""}\nOrigin: ${res?.origin || ""}\nText: ${res?.snippet || ""}`,
    );
  }

  close() {
    this.detachBridge();
    for (const entry of this.#secretClaims.values()) {
      entry.secret = "";
    }
    this.#secretClaims.clear();
  }
}
