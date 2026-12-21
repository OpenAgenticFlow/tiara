import crypto from "node:crypto";
import { generateApprovalNonce } from "../crypto/device-signing.mjs";
import {
  PAUSE_STATE,
  SecurityInvariantError,
  requiresHumanApproval,
  sanitizeScreenOutput,
} from "../guard/index.mjs";
import { normalizeOrigin } from "../vault/index.mjs";

const TERMINAL_STATUSES = new Set([
  "COMPLETED",
  "APPROVED",
  "REJECTED",
  "HANDED_BACK",
  "EXPIRED",
  "KILLED",
  "FAILED",
]);

/**
 * Layer 2 (tiara-core): Concurrent multi-agent Handoff Queue powering the
 * Human Handoff Protocol (HHP v0.1) across MCP stdio and HTTP callers.
 */
export class HandoffQueue extends EventTarget {
  #tickets = new Map();
  #controllers = new Map();
  #vault;
  #simulatorNode;
  #chromeCdpNode;
  #secretResolver;
  #frameIntervalMs;
  #cdpProxy;

  constructor({
    vault,
    simulatorNode,
    chromeCdpNode,
    secretResolver = null,
    cdpProxy = null,
    frameIntervalMs = 400,
  }) {
    super();
    this.#vault = vault;
    this.#simulatorNode = simulatorNode;
    this.#chromeCdpNode = chromeCdpNode;
    this.#secretResolver = secretResolver;
    this.#cdpProxy = cdpProxy;
    this.#frameIntervalMs = frameIntervalMs;
  }

  listTickets() {
    return Array.from(this.#tickets.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((t) => structuredClone(t));
  }

  getTicket(ticketId) {
    const t = this.#tickets.get(ticketId);
    return t ? structuredClone(t) : null;
  }

  async requestBlindOtp({
    agent = "mcp-agent",
    origin,
    selector,
    tabUrl = null,
    serviceHint = "",
    timeoutSec = 120,
  } = {}) {
    const normalizedOrigin = normalizeOrigin(origin);
    if (typeof selector !== "string" || selector.trim().length === 0) {
      throw new SecurityInvariantError("CSS selector is required for tiara_request_blind_otp.", {
        code: "INVALID_SELECTOR",
        statusCode: 400,
      });
    }

    const ttlMs = Math.max(5, Math.min(600, Number(timeoutSec) || 120)) * 1000;
    const tab = await this.#resolveTab(tabUrl || normalizedOrigin);
    const ticketId = crypto.randomUUID();

    let resolveWait;
    const waitPromise = new Promise((resolve) => {
      resolveWait = resolve;
    });

    const ticket = {
      id: ticketId,
      kind: "blind_otp",
      agent: String(agent || "mcp-agent"),
      status: "AWAITING_OTP",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      finishedAt: null,
      expiresAt: Date.now() + ttlMs,
      origin: normalizedOrigin,
      selector: selector.trim(),
      serviceHint: String(serviceHint || ""),
      tabWsUrl: tab?.wsUrl || null,
      tabUrl: tab?.url || tabUrl || normalizedOrigin,
      action: "blind_otp",
      summary: serviceHint || `Inject scoped SMS/Push OTP into ${normalizedOrigin}`,
      riskLevel: "high",
      masked: null,
      actionsPerformed: 0,
      durationMs: null,
      decision: null,
      note: "",
      selectedSlot: null,
      cursor: null,
      viewport: null,
      timeline: [
        this.#entry(
          "otp",
          `[${agent}] Awaiting Blind OTP for ${normalizedOrigin} (${selector.trim()}) — 0 bytes exposed to LLM`,
        ),
      ],
    };

    const ctrl = {
      startedAtMs: Date.now(),
      resolveWait,
      timer: null,
      frameTimer: null,
      fillResolve: null,
    };

    this.#tickets.set(ticketId, ticket);
    this.#controllers.set(ticketId, ctrl);
    this.#cdpProxy?.shieldOrigin(normalizedOrigin);

    this.#vault.registerChallenge({
      runId: ticketId,
      allowedOrigin: normalizedOrigin,
      targetSelector: selector.trim(),
      serviceHint: ticket.serviceHint,
      ttlMs,
      onInject: async ({ selector: sel, origin: orig, code }) => {
        this.#cdpProxy?.registerEphemeralSecret(code, ttlMs);
        if (ticket.tabWsUrl) {
          const res = await this.#chromeCdpNode.injectBlindSecret(
            ticket.tabWsUrl,
            sel,
            code,
            orig,
          );
          if (!res.injected) {
            throw new SecurityInvariantError(
              `Blind OTP DOM injection aborted (${res.reason || "unknown"})`,
              { code: res.reason || "DOM_INJECT_FAILED", statusCode: 409 },
            );
          }
        } else {
          await this.#simulatorNode.injectBlindSecret({ selector: sel, origin: orig, code });
        }

        const masked = "•".repeat(code.length);
        this.#clearTimers(ctrl);
        ticket.masked = masked;
        ticket.status = "COMPLETED";
        ticket.finishedAt = new Date().toISOString();
        ticket.updatedAt = ticket.finishedAt;
        ticket.durationMs = Date.now() - ctrl.startedAtMs;
        ticket.timeline.push(
          this.#entry(
            "success",
            `Blind OTP ${masked} injected directly into ${orig} (${sel}) — 0 bytes exposed to LLM`,
          ),
        );
        ticket.viewport = await this.#captureViewport(ticket, "hotel", "Blind OTP Injected");
        this.#emit("update", ticket);

        ctrl.resolveWait?.({
          status: "injected",
          ticketId: ticket.id,
          origin: orig,
          selector: sel,
          masked,
        });
        ctrl.resolveWait = null;
      },
    });

    ctrl.timer = setTimeout(() => {
      if (TERMINAL_STATUSES.has(ticket.status)) return;
      this.#vault.cancelChallenge(ticketId);
      ticket.status = "EXPIRED";
      ticket.finishedAt = new Date().toISOString();
      ticket.updatedAt = ticket.finishedAt;
      ticket.timeline.push(this.#entry("danger", "Blind OTP challenge expired before delivery."));
      this.#emit("update", ticket);
      ctrl.resolveWait?.({ status: "expired", ticketId: ticket.id });
      ctrl.resolveWait = null;
    }, ttlMs);
    ctrl.timer.unref?.();

    ticket.viewport = await this.#captureViewport(ticket, "hotel", ticket.summary);
    this.#emit("update", ticket);

    return {
      ticket: structuredClone(ticket),
      wait: () => waitPromise,
    };
  }

  async requestBlindFill({
    agent = "mcp-agent",
    origin,
    vaultRef,
    selector,
    tabUrl = null,
    requireApproval = true,
    timeoutSec = 120,
  } = {}) {
    const normalizedOrigin = normalizeOrigin(origin);
    if (!vaultRef || typeof vaultRef !== "string") {
      throw new SecurityInvariantError("vault_ref is required for tiara_request_blind_fill.", {
        code: "INVALID_VAULT_REF",
        statusCode: 400,
      });
    }
    if (!selector || typeof selector !== "string") {
      throw new SecurityInvariantError("selector is required for tiara_request_blind_fill.", {
        code: "INVALID_SELECTOR",
        statusCode: 400,
      });
    }

    const ttlMs = Math.max(5, Math.min(600, Number(timeoutSec) || 120)) * 1000;
    const tab = await this.#resolveTab(tabUrl || normalizedOrigin);
    const ticketId = crypto.randomUUID();

    let resolveWait;
    const waitPromise = new Promise((resolve) => {
      resolveWait = resolve;
    });

    const ticket = {
      id: ticketId,
      kind: "blind_fill",
      agent: String(agent || "mcp-agent"),
      status: PAUSE_STATE,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      finishedAt: null,
      expiresAt: Date.now() + ttlMs,
      origin: normalizedOrigin,
      vaultRef: vaultRef.trim(),
      selector: selector.trim(),
      tabWsUrl: tab?.wsUrl || null,
      tabUrl: tab?.url || tabUrl || normalizedOrigin,
      action: "blind_fill",
      summary: `Blind-fill local vault entry "${vaultRef.trim()}" into ${normalizedOrigin}`,
      riskLevel: "high",
      masked: null,
      actionsPerformed: 0,
      durationMs: null,
      decision: null,
      note: "",
      approvalNonce: generateApprovalNonce(),
      approvalAttestation: null,
      viewport: null,
      timeline: [
        this.#entry(
          "hitl",
          `[${agent}] ${PAUSE_STATE}: approve local blind-fill "${vaultRef.trim()}" → ${normalizedOrigin}`,
        ),
      ],
    };

    const ctrl = {
      startedAtMs: Date.now(),
      resolveWait,
      timer: null,
      frameTimer: null,
      onApproveFill: async ({ note, attestation = null }) => {
        this.#clearTimers(ctrl);
        let rawResult = null;
        if (typeof this.#secretResolver === "function") {
          try {
            rawResult = await this.#secretResolver({
              vaultRef: ticket.vaultRef,
              origin: normalizedOrigin,
            });
          } catch (err) {
            rawResult = {
              ok: false,
              secret: null,
              code: err?.code || "VAULT_ERROR",
              message: err?.message || "Vault secret lookup failed.",
              status: "missing",
            };
          }
        }

        let resolved;
        if (typeof rawResult === "string" && rawResult.length > 0) {
          resolved = { ok: true, secret: rawResult };
        } else if (rawResult == null || rawResult === "") {
          resolved = {
            ok: false,
            secret: null,
            code: "UNCONFIGURED",
            status: "unconfigured",
            message: `Approved blind-fill "${ticket.vaultRef}", but no local vault provider is configured yet.`,
          };
        } else if (typeof rawResult === "object") {
          if (rawResult.ok === true && typeof rawResult.secret === "string" && rawResult.secret.length > 0) {
            resolved = { ok: true, secret: rawResult.secret };
          } else {
            const errCode = rawResult.code || "KEYCHAIN_ITEM_NOT_FOUND";
            const defaultStatus =
              errCode === "UNSUPPORTED_PLATFORM"
                ? "unavailable"
                : errCode === "UNCONFIGURED"
                  ? "unconfigured"
                  : "missing";
            resolved = {
              ok: false,
              secret: null,
              code: errCode,
              status: rawResult.status || defaultStatus,
              message: rawResult.message || `No vault entry matched "${ticket.vaultRef}".`,
            };
          }
        } else {
          resolved = {
            ok: false,
            secret: null,
            code: "UNCONFIGURED",
            status: "unconfigured",
            message: `Approved blind-fill "${ticket.vaultRef}", but no local vault provider is configured yet.`,
          };
        }

        if (!resolved.ok) {
          ticket.status = "COMPLETED";
          ticket.decision = "approved";
          ticket.note = note || "";
          ticket.errorCode = resolved.code;
          ticket.finishedAt = new Date().toISOString();
          ticket.updatedAt = ticket.finishedAt;
          ticket.durationMs = Date.now() - ctrl.startedAtMs;
          ticket.timeline.push(this.#entry("info", resolved.message));
          this.#emit("update", ticket);
          ctrl.resolveWait?.({
            status: resolved.status,
            code: resolved.code,
            message: resolved.message,
            ticketId: ticket.id,
            origin: normalizedOrigin,
            vaultRef: ticket.vaultRef,
            secretExposedToLlm: false,
          });
          ctrl.resolveWait = null;
          return;
        }

        let secret = resolved.secret;
        resolved.secret = null;
        if (rawResult && typeof rawResult === "object") {
          rawResult = null;
        }
        this.#cdpProxy?.shieldOrigin(normalizedOrigin);
        this.#cdpProxy?.registerEphemeralSecret(secret, ttlMs);

        try {
          if (ticket.tabWsUrl) {
            const res = await this.#chromeCdpNode.injectBlindSecret(
              ticket.tabWsUrl,
              ticket.selector,
              secret,
              normalizedOrigin,
            );
            if (!res.injected) {
              throw new SecurityInvariantError(
                `Blind fill aborted (${res.reason || "unknown"})`,
                { code: res.reason || "DOM_INJECT_FAILED", statusCode: 409 },
              );
            }
          } else {
            await this.#simulatorNode.injectBlindSecret({
              selector: ticket.selector,
              origin: normalizedOrigin,
              code: secret,
            });
          }

          ticket.status = "COMPLETED";
          ticket.decision = "approved";
          ticket.note = note || "";
          ticket.approvalAttestation = attestation || null;
          ticket.masked = "••••••••";
          ticket.finishedAt = new Date().toISOString();
          ticket.updatedAt = ticket.finishedAt;
          ticket.durationMs = Date.now() - ctrl.startedAtMs;
          ticket.timeline.push(
            this.#entry(
              "success",
              `Blind-filled "${ticket.vaultRef}" into ${normalizedOrigin} — 0 bytes exposed to LLM`,
            ),
          );
          this.#emit("update", ticket);
          ctrl.resolveWait?.({
            status: "filled",
            ticketId: ticket.id,
            origin: normalizedOrigin,
            vaultRef: ticket.vaultRef,
            secretExposedToLlm: false,
          });
          ctrl.resolveWait = null;
        } catch (err) {
          const errorCode = err?.code || "DOM_INJECT_FAILED";
          const errorMessage = err?.message || "Blind fill injection failed.";
          ticket.status = "FAILED";
          ticket.decision = "approved";
          ticket.note = note || "";
          ticket.errorCode = errorCode;
          ticket.finishedAt = new Date().toISOString();
          ticket.updatedAt = ticket.finishedAt;
          ticket.durationMs = Date.now() - ctrl.startedAtMs;
          ticket.timeline.push(
            this.#entry("danger", `Blind-fill failed (${errorCode}): ${errorMessage}`),
          );
          this.#emit("update", ticket);
          ctrl.resolveWait?.({
            status: "failed",
            code: errorCode,
            message: errorMessage,
            ticketId: ticket.id,
            origin: normalizedOrigin,
            vaultRef: ticket.vaultRef,
            secretExposedToLlm: false,
          });
          ctrl.resolveWait = null;
        } finally {
          secret = null;
        }
      },
    };

    this.#tickets.set(ticketId, ticket);
    this.#controllers.set(ticketId, ctrl);

    ctrl.timer = setTimeout(() => {
      if (TERMINAL_STATUSES.has(ticket.status)) return;
      ticket.status = "EXPIRED";
      ticket.finishedAt = new Date().toISOString();
      ticket.updatedAt = ticket.finishedAt;
      ticket.timeline.push(this.#entry("danger", "Blind-fill approval timed out."));
      this.#emit("update", ticket);
      ctrl.resolveWait?.({
        status: "expired",
        ticketId: ticket.id,
        origin: normalizedOrigin,
        vaultRef: ticket.vaultRef,
        secretExposedToLlm: false,
      });
      ctrl.resolveWait = null;
    }, ttlMs);
    ctrl.timer.unref?.();

    ticket.viewport = await this.#captureViewport(ticket, "pdf_upload", ticket.summary);
    this.#emit("update", ticket);

    // Always enforce PAUSED_FOR_HUMAN for vault fills unless requireApproval is explicitly false
    // AND no immutable guard pattern matches (vault fill always remains human-approved by default).
    void requireApproval;

    return {
      ticket: structuredClone(ticket),
      wait: () => waitPromise,
    };
  }

  async requestApproval({
    agent = "mcp-agent",
    action,
    summary,
    origin = "",
    riskLevel = "high",
    tabUrl = null,
    timeoutSec = 300,
  } = {}) {
    if (typeof action !== "string" || action.trim().length === 0) {
      throw new SecurityInvariantError("action is required for tiara_request_approval.", {
        code: "INVALID_ACTION",
        statusCode: 400,
      });
    }
    if (typeof summary !== "string" || summary.trim().length === 0) {
      throw new SecurityInvariantError("summary is required for tiara_request_approval.", {
        code: "INVALID_SUMMARY",
        statusCode: 400,
      });
    }

    const ttlMs = Math.max(5, Math.min(900, Number(timeoutSec) || 300)) * 1000;
    const guardCheck = requiresHumanApproval(`${action} ${summary}`);
    const tab = await this.#resolveTab(tabUrl || origin || null);
    const ticketId = crypto.randomUUID();

    let resolveWait;
    const waitPromise = new Promise((resolve) => {
      resolveWait = resolve;
    });

    const ticket = {
      id: ticketId,
      kind: "approval",
      agent: String(agent || "mcp-agent"),
      status: PAUSE_STATE,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      finishedAt: null,
      expiresAt: Date.now() + ttlMs,
      origin: String(origin || tab?.url || ""),
      tabWsUrl: tab?.wsUrl || null,
      action: action.trim(),
      summary: summary.trim(),
      riskLevel: ["medium", "high", "critical"].includes(riskLevel) ? riskLevel : "high",
      guardReason: guardCheck.blocked ? guardCheck.reason : "Explicit agent HITL gate",
      decision: null,
      note: "",
      approvalNonce: generateApprovalNonce(),
      approvalAttestation: null,
      durationMs: null,
      viewport: null,
      timeline: [
        this.#entry(
          "hitl",
          `[${agent}] ${PAUSE_STATE}: "${action.trim()}" — ${summary.trim()}`,
        ),
      ],
    };

    const ctrl = {
      startedAtMs: Date.now(),
      resolveWait,
      timer: null,
      frameTimer: null,
    };

    this.#tickets.set(ticketId, ticket);
    this.#controllers.set(ticketId, ctrl);

    ctrl.timer = setTimeout(() => {
      if (TERMINAL_STATUSES.has(ticket.status)) return;
      ticket.status = "EXPIRED";
      ticket.decision = "expired";
      ticket.finishedAt = new Date().toISOString();
      ticket.updatedAt = ticket.finishedAt;
      ticket.timeline.push(this.#entry("danger", "Approval ticket expired before human tap."));
      this.#emit("update", ticket);
      ctrl.resolveWait?.({
        decision: "expired",
        ticketId: ticket.id,
        action: ticket.action,
        signedBy: null,
        note: "",
      });
      ctrl.resolveWait = null;
    }, ttlMs);
    ctrl.timer.unref?.();

    ticket.viewport = await this.#captureViewport(ticket, "budget_gmail", ticket.summary);
    this.#emit("update", ticket);

    return {
      ticket: structuredClone(ticket),
      wait: () => waitPromise,
    };
  }

  async requestTakeover({
    agent = "mcp-agent",
    reason,
    tabUrl = null,
    maxDurationSec = 180,
  } = {}) {
    if (typeof reason !== "string" || reason.trim().length === 0) {
      throw new SecurityInvariantError("reason is required for tiara_request_takeover.", {
        code: "INVALID_REASON",
        statusCode: 400,
      });
    }

    const ttlMs = Math.max(5, Math.min(600, Number(maxDurationSec) || 180)) * 1000;
    const tab = await this.#resolveTab(tabUrl);
    const ticketId = crypto.randomUUID();

    let resolveWait;
    const waitPromise = new Promise((resolve) => {
      resolveWait = resolve;
    });

    const ticket = {
      id: ticketId,
      kind: "takeover",
      agent: String(agent || "mcp-agent"),
      status: "LIVE_TAKEOVER",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      finishedAt: null,
      expiresAt: Date.now() + ttlMs,
      origin: tab?.url || String(tabUrl || ""),
      tabWsUrl: tab?.wsUrl || null,
      action: "live_takeover",
      summary: reason.trim(),
      reason: reason.trim(),
      riskLevel: "medium",
      actionsPerformed: 0,
      durationMs: null,
      selectedSlot: null,
      cursor: null,
      note: "",
      viewport: null,
      timeline: [
        this.#entry(
          "takeover",
          `[${agent}] Live Touch Takeover active (${tab ? "Live Chrome CDP" : "Simulator"}): ${reason.trim()}`,
        ),
      ],
    };

    const ctrl = {
      startedAtMs: Date.now(),
      resolveWait,
      timer: null,
      frameTimer: null,
    };

    this.#tickets.set(ticketId, ticket);
    this.#controllers.set(ticketId, ctrl);

    ticket.viewport = await this.#captureViewport(ticket, "clinic_takeover", ticket.reason);

    if (ticket.tabWsUrl && this.#frameIntervalMs > 0) {
      ctrl.frameTimer = setInterval(async () => {
        if (ticket.status !== "LIVE_TAKEOVER") {
          clearInterval(ctrl.frameTimer);
          ctrl.frameTimer = null;
          return;
        }
        try {
          ticket.viewport = await this.#chromeCdpNode.captureScreenshot(ticket.tabWsUrl);
          ticket.updatedAt = new Date().toISOString();
          this.#emit("update", ticket);
        } catch {
          // Skip transient frame capture errors
        }
      }, this.#frameIntervalMs);
      ctrl.frameTimer.unref?.();
    }

    ctrl.timer = setTimeout(() => {
      if (TERMINAL_STATUSES.has(ticket.status)) return;
      this.#clearTimers(ctrl);
      ticket.status = "EXPIRED";
      ticket.finishedAt = new Date().toISOString();
      ticket.updatedAt = ticket.finishedAt;
      ticket.timeline.push(this.#entry("danger", "Live Takeover expired before Hand Back."));
      this.#emit("update", ticket);
      ctrl.resolveWait?.({
        status: "expired",
        ticketId: ticket.id,
        actionsPerformed: ticket.actionsPerformed,
        durationMs: Date.now() - ctrl.startedAtMs,
        note: "",
        sanitizedSummary: sanitizeScreenOutput("Takeover expired before human handback."),
      });
      ctrl.resolveWait = null;
    }, ttlMs);
    ctrl.timer.unref?.();

    this.#emit("update", ticket);

    return {
      ticket: structuredClone(ticket),
      wait: () => waitPromise,
    };
  }

  async approve(ticketId, { note = "", attestation = null } = {}) {
    const ticket = this.#tickets.get(ticketId);
    const ctrl = this.#controllers.get(ticketId);
    if (!ticket || !ctrl || ticket.status !== PAUSE_STATE) {
      throw new SecurityInvariantError("Handoff ticket is not currently in PAUSED_FOR_HUMAN.", {
        code: "NOT_PAUSED_FOR_HUMAN",
        statusCode: 409,
      });
    }

    if (ticket.kind === "blind_fill" && typeof ctrl.onApproveFill === "function") {
      await ctrl.onApproveFill({ note, attestation });
      return this.getTicket(ticketId);
    }

    this.#clearTimers(ctrl);
    ticket.status = "APPROVED";
    ticket.decision = "approved";
    ticket.note = String(note || "");
    ticket.approvalAttestation = attestation || null;
    ticket.finishedAt = new Date().toISOString();
    ticket.updatedAt = ticket.finishedAt;
    ticket.durationMs = Date.now() - ctrl.startedAtMs;
    const signLabel = attestation?.verified
      ? `Approved by hardware-signed companion (${attestation.algorithm}, key ${attestation.keyId}).`
      : "Approved by human on Pocket Inbox.";
    ticket.timeline.push(this.#entry("success", signLabel));
    this.#emit("update", ticket);

    ctrl.resolveWait?.({
      decision: "approved",
      ticketId: ticket.id,
      action: ticket.action,
      signedBy: attestation?.verified ? `device:${attestation.keyId}` : "pocket_tap",
      approvalAttestation: ticket.approvalAttestation,
      note: ticket.note,
    });
    ctrl.resolveWait = null;
    return this.getTicket(ticketId);
  }

  reject(ticketId, { note = "" } = {}) {
    const ticket = this.#tickets.get(ticketId);
    const ctrl = this.#controllers.get(ticketId);
    if (!ticket || !ctrl || ticket.status !== PAUSE_STATE) {
      throw new SecurityInvariantError("Handoff ticket is not currently in PAUSED_FOR_HUMAN.", {
        code: "NOT_PAUSED_FOR_HUMAN",
        statusCode: 409,
      });
    }

    this.#clearTimers(ctrl);
    ticket.status = "REJECTED";
    ticket.decision = "rejected";
    ticket.note = String(note || "");
    ticket.finishedAt = new Date().toISOString();
    ticket.updatedAt = ticket.finishedAt;
    ticket.durationMs = Date.now() - ctrl.startedAtMs;
    ticket.timeline.push(this.#entry("danger", `Rejected by human at PAUSED_FOR_HUMAN gate.`));
    this.#emit("update", ticket);

    if (ticket.kind === "blind_fill") {
      ctrl.resolveWait?.({
        status: "rejected",
        ticketId: ticket.id,
        origin: ticket.origin,
        vaultRef: ticket.vaultRef,
        secretExposedToLlm: false,
      });
    } else {
      ctrl.resolveWait?.({
        decision: "rejected",
        ticketId: ticket.id,
        action: ticket.action,
        signedBy: "pocket_tap",
        note: ticket.note,
      });
    }
    ctrl.resolveWait = null;
    return this.getTicket(ticketId);
  }

  async handleTakeoverAction(ticketId, payload = {}) {
    const ticket = this.#tickets.get(ticketId);
    if (!ticket || ticket.status !== "LIVE_TAKEOVER") {
      throw new SecurityInvariantError("Handoff ticket is not currently in LIVE_TAKEOVER.", {
        code: "NOT_IN_TAKEOVER",
        statusCode: 409,
      });
    }

    const type = String(payload.type || "click");
    let detail = "";

    if (type === "click") {
      const nx = Math.max(0, Math.min(1, Number(payload.x)));
      const ny = Math.max(0, Math.min(1, Number(payload.y)));
      if (Number.isNaN(nx) || Number.isNaN(ny)) {
        throw new SecurityInvariantError("Valid normalized coordinates (x, y) required.", {
          code: "INVALID_COORDINATES",
          statusCode: 400,
        });
      }
      const res = ticket.tabWsUrl
        ? await this.#chromeCdpNode.clickAt(ticket.tabWsUrl, nx, ny)
        : await this.#simulatorNode.clickAt({ x: nx, y: ny, scene: "clinic_takeover" });
      ticket.cursor = { x: nx, y: ny };
      if (!ticket.tabWsUrl && res.label) ticket.selectedSlot = res.label;
      detail = `Tap: ${res.label}`;
    } else if (type === "type") {
      const text = String(payload.text ?? "");
      if (ticket.tabWsUrl) {
        await this.#chromeCdpNode.typeText(ticket.tabWsUrl, text);
      }
      detail = `Typed ${text.length} char(s) during Live Takeover`;
    } else if (type === "key") {
      const key = String(payload.key || "Enter");
      if (ticket.tabWsUrl) {
        await this.#chromeCdpNode.pressKey(ticket.tabWsUrl, key);
      }
      detail = `Key pressed: ${key}`;
    } else if (type === "scroll") {
      const deltaY = Number(payload.deltaY) || 320;
      if (ticket.tabWsUrl) {
        await this.#chromeCdpNode.scrollAt(ticket.tabWsUrl, 0.5, 0.5, deltaY);
      }
      detail = `Scrolled ${deltaY > 0 ? "down" : "up"} (${deltaY}px)`;
    } else {
      throw new SecurityInvariantError(`Unsupported takeover action type: ${type}`, {
        code: "INVALID_TAKEOVER_ACTION",
        statusCode: 400,
      });
    }

    ticket.actionsPerformed += 1;
    ticket.updatedAt = new Date().toISOString();
    ticket.timeline.push(this.#entry("takeover", detail));
    ticket.viewport = await this.#captureViewport(ticket, "clinic_takeover", detail);
    this.#emit("update", ticket);

    return this.getTicket(ticketId);
  }

  async handBack(ticketId, { note = "" } = {}) {
    const ticket = this.#tickets.get(ticketId);
    const ctrl = this.#controllers.get(ticketId);
    if (!ticket || !ctrl || ticket.status !== "LIVE_TAKEOVER") {
      throw new SecurityInvariantError("Handoff ticket is not currently in LIVE_TAKEOVER.", {
        code: "NOT_IN_TAKEOVER",
        statusCode: 409,
      });
    }

    this.#clearTimers(ctrl);

    let sanitizedSummary;
    if (ticket.tabWsUrl) {
      try {
        sanitizedSummary = await this.#chromeCdpNode.readSanitizedSummary(ticket.tabWsUrl);
      } catch {
        sanitizedSummary = sanitizeScreenOutput(
          `Human handed back control after ${ticket.actionsPerformed} action(s).`,
        );
      }
    } else {
      sanitizedSummary = sanitizeScreenOutput(
        `Human handed back control after ${ticket.actionsPerformed} action(s)${ticket.selectedSlot ? ` (selected: ${ticket.selectedSlot})` : ""}.`,
      );
    }

    ticket.status = "HANDED_BACK";
    ticket.note = String(note || "");
    ticket.finishedAt = new Date().toISOString();
    ticket.updatedAt = ticket.finishedAt;
    ticket.durationMs = Date.now() - ctrl.startedAtMs;
    ticket.timeline.push(
      this.#entry(
        "success",
        `Handed back to [${ticket.agent}] after ${ticket.actionsPerformed} action(s) (${ticket.durationMs} ms).`,
      ),
    );
    ticket.viewport = await this.#captureViewport(ticket, "clinic_takeover", "Handed Back to Agent");
    this.#emit("update", ticket);

    ctrl.resolveWait?.({
      status: "handed_back",
      ticketId: ticket.id,
      actionsPerformed: ticket.actionsPerformed,
      durationMs: ticket.durationMs,
      note: ticket.note,
      sanitizedSummary,
    });
    ctrl.resolveWait = null;
    return this.getTicket(ticketId);
  }

  killTicket(ticketId) {
    const ticket = this.#tickets.get(ticketId);
    const ctrl = this.#controllers.get(ticketId);
    if (!ticket) {
      throw new SecurityInvariantError(`Unknown handoff ticket "${ticketId}".`, {
        code: "UNKNOWN_HANDOFF",
        statusCode: 404,
      });
    }
    if (TERMINAL_STATUSES.has(ticket.status)) {
      return this.getTicket(ticketId);
    }
    this.#terminateTicket(ticket, ctrl, "Handoff halted via Kill Switch");
    return this.getTicket(ticketId);
  }

  killAll() {
    const stoppedIds = [];
    for (const [id, ticket] of this.#tickets.entries()) {
      if (!TERMINAL_STATUSES.has(ticket.status)) {
        this.#terminateTicket(ticket, this.#controllers.get(id), "Global Kill Switch engaged");
        stoppedIds.push(id);
      }
    }
    return stoppedIds;
  }

  #terminateTicket(ticket, ctrl, reason) {
    if (ctrl) this.#clearTimers(ctrl);
    this.#vault.cancelChallenge(ticket.id);
    ticket.status = "KILLED";
    ticket.finishedAt = new Date().toISOString();
    ticket.updatedAt = ticket.finishedAt;
    ticket.timeline.push(this.#entry("danger", reason));
    this.#emit("update", ticket);

    if (ctrl?.resolveWait) {
      if (ticket.kind === "approval") {
        ctrl.resolveWait({
          decision: "killed",
          ticketId: ticket.id,
          action: ticket.action,
          signedBy: null,
          note: reason,
        });
      } else {
        ctrl.resolveWait({
          status: "killed",
          ticketId: ticket.id,
        });
      }
      ctrl.resolveWait = null;
    }
  }

  #clearTimers(ctrl) {
    if (ctrl.timer) {
      clearTimeout(ctrl.timer);
      ctrl.timer = null;
    }
    if (ctrl.frameTimer) {
      clearInterval(ctrl.frameTimer);
      ctrl.frameTimer = null;
    }
  }

  async #resolveTab(targetUrl) {
    if (!this.#chromeCdpNode || typeof this.#chromeCdpNode.findTabByUrl !== "function") {
      return null;
    }
    try {
      return await this.#chromeCdpNode.findTabByUrl(targetUrl);
    } catch {
      return null;
    }
  }

  async #captureViewport(ticket, fallbackScene, stepTitle) {
    if (ticket.tabWsUrl) {
      try {
        return await this.#chromeCdpNode.captureScreenshot(ticket.tabWsUrl);
      } catch {
        // Fallback smoothly to annotated SVG viewport
      }
    }
    return this.#simulatorNode.renderViewportDataUri({
      scene: fallbackScene,
      status: ticket.status === "LIVE_TAKEOVER" ? "TAKEOVER" : ticket.status,
      stepTitle,
      otpMasked: ticket.masked,
      selectedSlot: ticket.selectedSlot,
      cursor: ticket.cursor,
      hitlTitle: ticket.action || ticket.summary,
    });
  }

  #entry(level, message) {
    return { at: new Date().toISOString(), level, message };
  }

  #emit(type, ticket) {
    this.dispatchEvent(new CustomEvent(type, { detail: structuredClone(ticket) }));
  }
}
