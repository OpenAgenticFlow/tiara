import crypto from "node:crypto";
import { AuditLog } from "./audit-log.mjs";
import {
  canonicalizeBoundParams,
  computeApprovalDigest,
  computePageStateDigest,
  extractCheckoutRiskWarnings,
  normalizeIdempotencyKey,
  normalizePageStateSnapshot,
  verifyExecutionBinding,
} from "./binding.mjs";
import {
  assertOriginNotBlocked,
  extractNumericAmount,
  evaluateApprovalPolicy,
  evaluateVaultBinding,
} from "./policy.mjs";
import { buildExecutionReceipt, listExecutionReceipts } from "./receipt.mjs";
import { SpendingLedger } from "./spending-ledger.mjs";
import { generateApprovalNonce } from "../crypto/device-signing.mjs";
import { resolveTotpCode } from "../crypto/totp.mjs";
import { validateElicitationFormContent } from "../mcp/elicitation.mjs";
import { verifyLiveActionState } from "../interop/normalizer/live-state.mjs";
import {
  PAUSE_STATE,
  SecurityInvariantError,
  requiresHumanApproval,
  sanitizeScreenOutput,
} from "../guard/index.mjs";
import { normalizeOrigin } from "../vault/index.mjs";
import { redactSnippet } from "../firewall/attribution.mjs";
import {
  TERMINAL_STATUSES,
  decodeDataUriBinary,
  normalizeOptionalOrigin,
} from "./handoff/ticket-media.mjs";
import {
  cloneTicket,
  compactTicketStore,
} from "./handoff/ticket-compaction.mjs";

/**
 * Layer 2 (tiara-core): Concurrent multi-agent Handoff Queue powering the
 * Human Handoff Protocol (HHP v1.0) across MCP stdio and HTTP callers.
 */
export class HandoffQueue extends EventTarget {
  #tickets = new Map();
  #controllers = new Map();
  #idempotencyIndex = new Map();
  #vault;
  #simulatorNode;
  #chromeCdpNode;
  #secretResolver;
  #frameIntervalMs;
  #cdpProxy;
  #auditLog;
  #policy;
  #spendingLedger;
  #extensionBridge;
  #ephemeralSecrets = new Map();
  #recentBlindSelectors = new Map();
  #domRecheckAttempts = new Map();
  #inFlightExecutions = new Set();
  #firewallEvents = [];
  #firewallBlockCount = 0;
  #maxRetainedTickets;
  #maxTerminalViewports;
  #approvalSecurity = {
    deviceKeyRegistry: null,
    requireDeviceSignature: false,
    enforceSignedCritical: false,
  };

  constructor({
    vault,
    simulatorNode,
    chromeCdpNode,
    extensionBridge = null,
    secretResolver = null,
    cdpProxy = null,
    auditLog = null,
    policy = null,
    spendingLedger = null,
    frameIntervalMs = 400,
    maxRetainedTickets = 512,
    maxTerminalViewports = 16,
  }) {
    super();
    this.#vault = vault;
    this.#simulatorNode = simulatorNode;
    this.#chromeCdpNode = chromeCdpNode;
    this.#extensionBridge = extensionBridge || null;
    this.#secretResolver = secretResolver;
    this.#cdpProxy = cdpProxy;
    this.#auditLog = auditLog || new AuditLog();
    this.#policy = policy || null;
    this.#spendingLedger = spendingLedger || new SpendingLedger({ filePath: null });
    this.#frameIntervalMs = frameIntervalMs;
    this.#maxRetainedTickets = Math.max(16, Number(maxRetainedTickets) || 512);
    this.#maxTerminalViewports = Math.max(0, Number(maxTerminalViewports) || 16);
  }

  getExtensionBridge() {
    return this.#extensionBridge;
  }

  getSpendingLedger() {
    return this.#spendingLedger;
  }

  getPolicy() {
    return this.#policy;
  }

  setPolicy(policy) {
    this.#policy = policy || null;
  }

  setApprovalSecurity({
    deviceKeyRegistry = null,
    requireDeviceSignature = false,
    enforceSignedCritical = false,
  } = {}) {
    this.#approvalSecurity = {
      deviceKeyRegistry: deviceKeyRegistry || null,
      requireDeviceSignature: Boolean(requireDeviceSignature),
      enforceSignedCritical: Boolean(enforceSignedCritical),
    };
  }

  getTicketFrameBinary(ticketId) {
    const ticket = this.#tickets.get(ticketId);
    return ticket ? decodeDataUriBinary(ticket.viewport) : null;
  }

  /**
   * Captures a fresh binary frame directly for adaptive 10-15fps streaming during
   * active LIVE_TAKEOVER, falling back to the cached viewport snapshot otherwise.
   */
  async captureTicketFrameBinary(ticketId, { quality = 62 } = {}) {
    const ticket = this.#tickets.get(ticketId);
    if (!ticket) return null;
    if (ticket.status === "LIVE_TAKEOVER") {
      try {
        if (ticket.tabWsUrl) {
          ticket.viewport = await this.#chromeCdpNode.captureScreenshot(ticket.tabWsUrl, { quality });
          ticket.updatedAt = new Date().toISOString();
        } else if (ticket.extensionTabId && this.#extensionBridge?.isConnected()) {
          ticket.viewport = await this.#extensionBridge.captureScreenshot(ticket.extensionTabId, {
            quality,
            expectedOrigin: ticket.origin || null,
          });
          ticket.updatedAt = new Date().toISOString();
        }
      } catch {
        // Fallback to cached frame below on transient capture failure
      }
    }
    const bin = this.getTicketFrameBinary(ticketId);
    if (!bin) return null;
    return { ...bin, capturedAtMs: Date.now() };
  }

  getAuditLog() {
    return this.#auditLog;
  }

  listTickets({ light = false } = {}) {
    return Array.from(this.#tickets.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((t) => cloneTicket(t, { light }));
  }

  getTicket(ticketId, { light = false } = {}) {
    const t = this.#tickets.get(ticketId);
    return t ? cloneTicket(t, { light }) : null;
  }

  #compactTickets() {
    compactTicketStore(this.#tickets, {
      maxRetainedTickets: this.#maxRetainedTickets,
      maxTerminalViewports: this.#maxTerminalViewports,
      onEvict: (victim) => {
        this.#controllers.delete(victim.id);
        this.#domRecheckAttempts.delete(victim.id);
        if (victim.idempotencyKey && this.#idempotencyIndex.get(victim.idempotencyKey) === victim.id) {
          this.#idempotencyIndex.delete(victim.idempotencyKey);
        }
      },
    });
  }

  async requestBlindOtp({
    agent = "mcp-agent",
    origin,
    selector,
    tabUrl = null,
    serviceHint = "",
    autoSubmit = false,
    timeoutSec = 120,
  } = {}) {
    const normalizedOrigin = normalizeOrigin(origin);
    if (typeof selector !== "string" || selector.trim().length === 0) {
      throw new SecurityInvariantError("CSS selector is required for tiara_request_blind_otp.", {
        code: "INVALID_SELECTOR",
        statusCode: 400,
      });
    }
    try {
      assertOriginNotBlocked(this.#policy, normalizedOrigin, "Blind OTP request");
    } catch (err) {
      this.#auditLog.record({
        event: "policy_denied",
        agent: String(agent || "mcp-agent"),
        origin: normalizedOrigin,
        action: "blind_otp",
        status: "DENIED",
        note: err?.message || "Origin blocked by policy",
        meta: { code: err?.code || "POLICY_DENIED" },
      });
      throw err;
    }

    const ttlMs = Math.max(5, Math.min(600, Number(timeoutSec) || 120)) * 1000;
    const tab = await this.#resolveTab(tabUrl || normalizedOrigin, { allowInteractiveWs: true });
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
      autoSubmit: Boolean(autoSubmit),
      tabWsUrl: tab?.wsUrl || null,
      extensionTabId: tab?.extensionTabId ?? null,
      transport: tab?.transport || "simulator",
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
        this.#recordBlindSecretContext(orig, sel, code, ttlMs);
        if (ticket.tabWsUrl) {
          const res = await this.#chromeCdpNode.injectBlindSecret(
            ticket.tabWsUrl,
            sel,
            code,
            orig,
            { maskInput: true, autoSubmit: Boolean(ticket.autoSubmit) },
          );
          if (!res.injected) {
            throw new SecurityInvariantError(
              `Blind OTP DOM injection aborted (${res.reason || "unknown"})`,
              { code: res.reason || "DOM_INJECT_FAILED", statusCode: 409 },
            );
          }
        } else if (ticket.extensionTabId && this.#extensionBridge?.isConnected()) {
          const res = await this.#extensionBridge.injectBlindSecret(
            ticket.extensionTabId,
            sel,
            code,
            orig,
            { maskInput: true, autoSubmit: Boolean(ticket.autoSubmit) },
          );
          if (!res.injected) {
            throw new SecurityInvariantError(
              `Blind OTP extension injection aborted (${res.reason || "unknown"})`,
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
        this.#auditLog.record({
          event: "blind_otp_injected",
          agent: ticket.agent,
          ticketId: ticket.id,
          origin: orig,
          action: "blind_otp",
          status: ticket.status,
          meta: { selector: sel, masked },
        });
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
    autoSubmit = false,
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

    try {
      assertOriginNotBlocked(this.#policy, normalizedOrigin, "Blind Fill request");
      evaluateVaultBinding(this.#policy, {
        vaultRef: vaultRef.trim(),
        origin: normalizedOrigin,
      });
    } catch (err) {
      this.#auditLog.record({
        event: "policy_denied",
        agent: String(agent || "mcp-agent"),
        origin: normalizedOrigin,
        action: "blind_fill",
        status: "DENIED",
        note: err?.message || "Vault origin binding denied",
        meta: { code: err?.code || "VAULT_ORIGIN_MISMATCH", vaultRef: vaultRef.trim() },
      });
      throw err;
    }

    const ttlMs = Math.max(5, Math.min(600, Number(timeoutSec) || 120)) * 1000;
    const tab = await this.#resolveTab(tabUrl || normalizedOrigin, { allowInteractiveWs: true });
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
      autoSubmit: Boolean(autoSubmit),
      tabWsUrl: tab?.wsUrl || null,
      extensionTabId: tab?.extensionTabId ?? null,
      transport: tab?.transport || "simulator",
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
        this.#recordBlindSecretContext(normalizedOrigin, ticket.selector, secret, ttlMs);

        try {
          if (ticket.tabWsUrl) {
            const res = await this.#chromeCdpNode.injectBlindSecret(
              ticket.tabWsUrl,
              ticket.selector,
              secret,
              normalizedOrigin,
              { maskInput: true, autoSubmit: Boolean(ticket.autoSubmit) },
            );
            if (!res.injected) {
              throw new SecurityInvariantError(
                `Blind fill aborted (${res.reason || "unknown"})`,
                { code: res.reason || "DOM_INJECT_FAILED", statusCode: 409 },
              );
            }
          } else if (ticket.extensionTabId && this.#extensionBridge?.isConnected()) {
            const res = await this.#extensionBridge.injectBlindSecret(
              ticket.extensionTabId,
              ticket.selector,
              secret,
              normalizedOrigin,
              { maskInput: true, autoSubmit: Boolean(ticket.autoSubmit) },
            );
            if (!res.injected) {
              throw new SecurityInvariantError(
                `Blind fill extension aborted (${res.reason || "unknown"})`,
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
          this.#auditLog.record({
            event: "blind_fill_completed",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: normalizedOrigin,
            action: "blind_fill",
            status: ticket.status,
            decision: ticket.decision,
            meta: { vaultRef: ticket.vaultRef, selector: ticket.selector },
          });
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
      this.#spendingLedger.release({ ticketId: ticket.id, reason: "expired" });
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

  async requestBlindTotp({
    agent = "mcp-agent",
    origin,
    vaultRef,
    selector,
    tabUrl = null,
    requireApproval = undefined,
    autoSubmit = false,
    timeoutSec = 60,
  } = {}) {
    const normalizedOrigin = normalizeOrigin(origin);
    if (!vaultRef || typeof vaultRef !== "string") {
      throw new SecurityInvariantError("vault_ref is required for tiara_request_blind_totp.", {
        code: "INVALID_VAULT_REF",
        statusCode: 400,
      });
    }
    if (!selector || typeof selector !== "string") {
      throw new SecurityInvariantError("selector is required for tiara_request_blind_totp.", {
        code: "INVALID_SELECTOR",
        statusCode: 400,
      });
    }

    let vaultBinding;
    try {
      assertOriginNotBlocked(this.#policy, normalizedOrigin, "Blind TOTP request");
      vaultBinding = evaluateVaultBinding(this.#policy, {
        vaultRef: vaultRef.trim(),
        origin: normalizedOrigin,
      });
    } catch (err) {
      this.#auditLog.record({
        event: "policy_denied",
        agent: String(agent || "mcp-agent"),
        origin: normalizedOrigin,
        action: "blind_totp",
        status: "DENIED",
        note: err?.message || "Vault origin binding denied",
        meta: { code: err?.code || "VAULT_ORIGIN_MISMATCH", vaultRef: vaultRef.trim() },
      });
      throw err;
    }

    const ttlMs = Math.max(5, Math.min(300, Number(timeoutSec) || 60)) * 1000;
    const tab = await this.#resolveTab(tabUrl || normalizedOrigin, { allowInteractiveWs: true });
    const ticketId = crypto.randomUUID();
    // Unbound (vault_ref, origin) pairs ALWAYS require PAUSED_FOR_HUMAN approval (`OT-SEC-2026-017`).
    const needsApproval =
      !vaultBinding.explicitlyBound ||
      (requireApproval !== undefined ? Boolean(requireApproval) : false);

    let resolveWait;
    const waitPromise = new Promise((resolve) => {
      resolveWait = resolve;
    });

    const ticket = {
      id: ticketId,
      kind: "blind_totp",
      agent: String(agent || "mcp-agent"),
      status: needsApproval ? PAUSE_STATE : "AWAITING_OTP",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      finishedAt: null,
      expiresAt: Date.now() + ttlMs,
      origin: normalizedOrigin,
      vaultRef: vaultRef.trim(),
      selector: selector.trim(),
      autoSubmit: Boolean(autoSubmit),
      tabWsUrl: tab?.wsUrl || null,
      extensionTabId: tab?.extensionTabId ?? null,
      transport: tab?.transport || "simulator",
      tabUrl: tab?.url || tabUrl || normalizedOrigin,
      action: "blind_totp",
      summary: `Blind TOTP "${vaultRef.trim()}" → ${normalizedOrigin}`,
      riskLevel: "medium",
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
          needsApproval ? "hitl" : "otp",
          `[${agent}] Blind TOTP requested for "${vaultRef.trim()}" → ${normalizedOrigin} (0 B to LLM)`,
        ),
      ],
    };

    const ctrl = {
      startedAtMs: Date.now(),
      resolveWait,
      timer: null,
      frameTimer: null,
      onApproveFill: async ({ note = "", attestation = null } = {}) => {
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
              message: err?.message || "Vault TOTP lookup failed.",
              status: "missing",
            };
          }
        }

        let rawSecret = null;
        let provider = null;
        let errInfo = null;
        if (typeof rawResult === "string" && rawResult.length > 0) {
          rawSecret = rawResult;
        } else if (rawResult && typeof rawResult === "object" && rawResult.ok === true && rawResult.secret) {
          rawSecret = rawResult.secret;
          provider = rawResult.provider || null;
        } else {
          errInfo = {
            code: rawResult?.code || "UNCONFIGURED",
            status: rawResult?.status || (rawResult ? "missing" : "unconfigured"),
            message: rawResult?.message || `No vault TOTP secret matched "${ticket.vaultRef}".`,
          };
        }

        if (errInfo || !rawSecret) {
          ticket.status = "FAILED";
          ticket.decision = needsApproval ? "approved" : "auto";
          ticket.note = note || "";
          ticket.errorCode = errInfo?.code || "TOTP_UNAVAILABLE";
          ticket.finishedAt = new Date().toISOString();
          ticket.updatedAt = ticket.finishedAt;
          ticket.durationMs = Date.now() - ctrl.startedAtMs;
          ticket.timeline.push(this.#entry("danger", errInfo?.message || "TOTP unavailable."));
          this.#auditLog.record({
            event: "blind_totp_failed",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: normalizedOrigin,
            action: "blind_totp",
            status: ticket.status,
            meta: { code: ticket.errorCode, vaultRef: ticket.vaultRef },
          });
          this.#emit("update", ticket);
          ctrl.resolveWait?.({
            status: errInfo?.status || "failed",
            code: ticket.errorCode,
            message: errInfo?.message || "TOTP unavailable.",
            ticketId: ticket.id,
            origin: normalizedOrigin,
            vaultRef: ticket.vaultRef,
            secretExposedToLlm: false,
          });
          ctrl.resolveWait = null;
          return;
        }

        let liveCode = null;
        try {
          const totp = resolveTotpCode(rawSecret);
          liveCode = totp.code;
          rawSecret = null;
          if (rawResult && typeof rawResult === "object") rawResult = null;

          this.#cdpProxy?.shieldOrigin(normalizedOrigin);
          this.#cdpProxy?.registerEphemeralSecret(liveCode, Math.max(30_000, ttlMs));
          this.#recordBlindSecretContext(
            normalizedOrigin,
            ticket.selector,
            liveCode,
            Math.max(30_000, ttlMs),
          );

          if (ticket.tabWsUrl) {
            const res = await this.#chromeCdpNode.injectBlindSecret(
              ticket.tabWsUrl,
              ticket.selector,
              liveCode,
              normalizedOrigin,
              { maskInput: true, autoSubmit: Boolean(ticket.autoSubmit) },
            );
            if (!res.injected) {
              throw new SecurityInvariantError(
                `Blind TOTP injection aborted (${res.reason || "unknown"})`,
                { code: res.reason || "DOM_INJECT_FAILED", statusCode: 409 },
              );
            }
          } else if (ticket.extensionTabId && this.#extensionBridge?.isConnected()) {
            const res = await this.#extensionBridge.injectBlindSecret(
              ticket.extensionTabId,
              ticket.selector,
              liveCode,
              normalizedOrigin,
              { maskInput: true, autoSubmit: Boolean(ticket.autoSubmit) },
            );
            if (!res.injected) {
              throw new SecurityInvariantError(
                `Blind TOTP extension injection aborted (${res.reason || "unknown"})`,
                { code: res.reason || "DOM_INJECT_FAILED", statusCode: 409 },
              );
            }
          } else {
            await this.#simulatorNode.injectBlindSecret({
              selector: ticket.selector,
              origin: normalizedOrigin,
              code: liveCode,
            });
          }

          const masked = "•".repeat(totp.digits);
          ticket.status = "COMPLETED";
          ticket.decision = needsApproval ? "approved" : "auto";
          ticket.note = note || "";
          ticket.approvalAttestation = attestation || null;
          ticket.masked = masked;
          ticket.finishedAt = new Date().toISOString();
          ticket.updatedAt = ticket.finishedAt;
          ticket.durationMs = Date.now() - ctrl.startedAtMs;
          ticket.timeline.push(
            this.#entry(
              "success",
              `Blind TOTP ${masked} injected directly into ${normalizedOrigin} (${ticket.selector}) — 0 bytes exposed to LLM`,
            ),
          );
          this.#auditLog.record({
            event: "blind_totp_injected",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: normalizedOrigin,
            action: "blind_totp",
            status: ticket.status,
            decision: ticket.decision,
            meta: { vaultRef: ticket.vaultRef, selector: ticket.selector, masked, provider },
          });
          this.#emit("update", ticket);
          ctrl.resolveWait?.({
            status: "injected",
            ticketId: ticket.id,
            origin: normalizedOrigin,
            selector: ticket.selector,
            vaultRef: ticket.vaultRef,
            masked,
            provider,
            secretExposedToLlm: false,
          });
          ctrl.resolveWait = null;
        } catch (err) {
          const errorCode = err?.code || "TOTP_INJECT_FAILED";
          const errorMessage = err?.message || "Blind TOTP injection failed.";
          ticket.status = "FAILED";
          ticket.errorCode = errorCode;
          ticket.finishedAt = new Date().toISOString();
          ticket.updatedAt = ticket.finishedAt;
          ticket.durationMs = Date.now() - ctrl.startedAtMs;
          ticket.timeline.push(this.#entry("danger", `Blind TOTP failed (${errorCode}): ${errorMessage}`));
          this.#auditLog.record({
            event: "blind_totp_failed",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: normalizedOrigin,
            action: "blind_totp",
            status: ticket.status,
            meta: { code: errorCode, vaultRef: ticket.vaultRef },
          });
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
          rawSecret = null;
          liveCode = null;
        }
      },
    };

    this.#tickets.set(ticketId, ticket);
    this.#controllers.set(ticketId, ctrl);

    if (needsApproval) {
      ctrl.timer = setTimeout(() => {
        if (TERMINAL_STATUSES.has(ticket.status)) return;
        ticket.status = "EXPIRED";
        ticket.finishedAt = new Date().toISOString();
        ticket.updatedAt = ticket.finishedAt;
        ticket.timeline.push(this.#entry("danger", "Blind TOTP approval timed out."));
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
      ticket.viewport = await this.#captureViewport(ticket, "hotel", ticket.summary);
      this.#emit("update", ticket);
    } else {
      await ctrl.onApproveFill({ note: "Zero-wait Blind TOTP" });
    }

    return {
      ticket: structuredClone(ticket),
      wait: () => waitPromise,
    };
  }

  #sweepExpiredExecutionLeases(nowMs = Date.now()) {
    for (const ticket of this.#tickets.values()) {
      if (
        ticket.executionState === "EXECUTING" &&
        Number.isFinite(ticket.executionLeaseExpiresAt) &&
        nowMs > ticket.executionLeaseExpiresAt
      ) {
        ticket.executionState = "UNKNOWN_OUTCOME";
        ticket.updatedAt = new Date(nowMs).toISOString();
        ticket.timeline.push(
          this.#entry(
            "danger",
            "Execution lease expired without confirmed outcome — locked in UNKNOWN_OUTCOME until reconciled.",
          ),
        );
        this.#auditLog.record({
          event: "execution_lease_expired_unknown_outcome",
          agent: ticket.agent,
          ticketId: ticket.id,
          origin: ticket.origin,
          action: ticket.action,
          status: ticket.status,
          approvalDigest: ticket.approvalDigest || "",
          meta: { executionState: "UNKNOWN_OUTCOME" },
        });
        this.#emit("update", ticket);
      }
    }
  }

  #normalizeOriginKey(rawOrigin) {
    const raw = String(rawOrigin || "").trim();
    if (!raw) return "";
    try {
      return new URL(raw).origin.toLowerCase();
    } catch {
      return raw.toLowerCase();
    }
  }

  async requestApproval({
    agent = "mcp-agent",
    action,
    summary,
    origin = "",
    riskLevel = "high",
    tabUrl = null,
    timeoutSec = 300,
    boundParams = null,
    idempotencyKey = null,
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

    const normIdemKey = normalizeIdempotencyKey(idempotencyKey);
    this.#sweepExpiredExecutionLeases();
    const ttlMs = Math.max(5, Math.min(900, Number(timeoutSec) || 300)) * 1000;
    const guardCheck = requiresHumanApproval(`${action} ${summary}`);
    const tab = await this.#resolveTab(tabUrl || origin || null, {
      allowInteractiveWs: Boolean(tabUrl),
    });
    const ticketId = crypto.randomUUID();

    let resolveWait;
    const waitPromise = new Promise((resolve) => {
      resolveWait = resolve;
    });

    const canonBound = canonicalizeBoundParams(boundParams);
    const resolvedOrigin = String(origin || tab?.url || "");
    const capturedState = await this.#capturePageStateForTarget({
      tabWsUrl: tab?.wsUrl || null,
      extensionTabId: tab?.extensionTabId ?? null,
      origin: resolvedOrigin,
    });
    const pageState = capturedState?.captured ? capturedState.snapshot : null;
    const pageStateDigest = capturedState?.captured ? capturedState.digest : null;
    const approvalDigest = computeApprovalDigest({
      action: action.trim(),
      origin: resolvedOrigin,
      boundParams: canonBound ? canonBound.canonicalObject : null,
      pageStateDigest,
    });

    // Post-approval idempotency deduplication & reconciliation check (#71)
    if (normIdemKey && this.#idempotencyIndex.has(normIdemKey)) {
      const existingId = this.#idempotencyIndex.get(normIdemKey);
      const existing = this.#tickets.get(existingId);
      if (existing) {
        if (existing.approvalDigest !== approvalDigest) {
          throw new SecurityInvariantError(
            `idempotency_key "${normIdemKey}" is already bound to a different approval payload.`,
            {
              code: "IDEMPOTENCY_CONFLICT",
              statusCode: 409,
              details: { existingTicketId: existing.id, idempotencyKey: normIdemKey },
            },
          );
        }
        if (existing.executionState === "COMMITTED") {
          return {
            ticket: structuredClone(existing),
            deduplicated: true,
            wait: () =>
              Promise.resolve({
                decision: "already_committed",
                deduplicated: true,
                ticketId: existing.id,
                action: existing.action,
                approvalDigest: existing.approvalDigest,
                executionState: "COMMITTED",
                outcome: existing.executionOutcome,
              }),
          };
        }
        if (
          existing.executionState === "EXECUTING" ||
          existing.executionState === "UNKNOWN_OUTCOME"
        ) {
          existing.executionState = "UNKNOWN_OUTCOME";
          existing.updatedAt = new Date().toISOString();
          existing.timeline.push(
            this.#entry(
              "danger",
              `Duplicate request detected while execution in flight (idempotency_key="${normIdemKey}") — frozen in UNKNOWN_OUTCOME for reconciliation.`,
            ),
          );
          this.#auditLog.record({
            event: "execution_reconciliation_required",
            agent: existing.agent,
            ticketId: existing.id,
            origin: existing.origin,
            action: existing.action,
            status: existing.status,
            approvalDigest: existing.approvalDigest,
            meta: { idempotencyKey: normIdemKey, executionState: "UNKNOWN_OUTCOME" },
          });
          this.#emit("update", existing);
          throw new SecurityInvariantError(
            `Execution for idempotency_key "${normIdemKey}" has an unconfirmed outcome; reconcile via tiara_record_outcome before retrying.`,
            {
              code: "RECONCILIATION_REQUIRED",
              statusCode: 409,
              details: {
                ticketId: existing.id,
                idempotencyKey: normIdemKey,
                executionState: "UNKNOWN_OUTCOME",
              },
            },
          );
        }
        if (existing.status === PAUSE_STATE) {
          const existingCtrl = this.#controllers.get(existing.id);
          return {
            ticket: structuredClone(existing),
            deduplicated: true,
            wait: () =>
              existingCtrl?.waitPromise ||
              Promise.resolve({
                decision: "pending",
                deduplicated: true,
                ticketId: existing.id,
                action: existing.action,
              }),
          };
        }
        if (existing.status === "APPROVED" && existing.executionState === "APPROVED") {
          return {
            ticket: structuredClone(existing),
            deduplicated: true,
            wait: () =>
              Promise.resolve({
                decision: "approved",
                deduplicated: true,
                ticketId: existing.id,
                action: existing.action,
                approvalDigest: existing.approvalDigest,
                approvalAttestation: existing.approvalAttestation,
              }),
          };
        }
      }
    }

    let policyDecision;
    try {
      policyDecision = evaluateApprovalPolicy(this.#policy, {
        action: action.trim(),
        origin: resolvedOrigin,
        riskLevel,
        boundParams: canonBound ? canonBound.canonicalObject : null,
      });
    } catch (err) {
      this.#auditLog.record({
        event: "policy_denied",
        agent: String(agent || "mcp-agent"),
        ticketId,
        origin: resolvedOrigin,
        action: action.trim(),
        status: "DENIED",
        note: err?.message || "Blocked by policy",
        meta: { code: err?.code || "POLICY_DENIED" },
      });
      throw err;
    }

    let capEval = { allowed: true, identityChanged: false, tier: "probation", matchedRules: [] };
    if (
      policyDecision.spendingCaps &&
      policyDecision.extractedAmount !== null &&
      policyDecision.extractedAmount > 0
    ) {
      try {
        capEval = this.#spendingLedger.evaluateCaps(policyDecision.spendingCaps, {
          merchantId: policyDecision.merchantId,
          merchantFingerprint: policyDecision.merchantFingerprint,
          riskGroup: policyDecision.riskGroup,
          amount: policyDecision.extractedAmount,
        });
      } catch (err) {
        this.#auditLog.record({
          event: "spending_cap_exceeded",
          agent: String(agent || "mcp-agent"),
          ticketId,
          origin: resolvedOrigin,
          action: action.trim(),
          status: "DENIED",
          note: err?.message || "Spending cap exceeded",
          meta: {
            code: err?.code || "SPENDING_CAP_EXCEEDED",
            ...(err?.details ? { details: err.details } : {}),
          },
        });
        throw err;
      }
      this.#spendingLedger.reserve({
        ticketId,
        merchantId: policyDecision.merchantId,
        merchantFingerprint: policyDecision.merchantFingerprint,
        riskGroup: policyDecision.riskGroup,
        amount: policyDecision.extractedAmount,
        origin: resolvedOrigin,
      });
    }

    // Keyless UNKNOWN_OUTCOME retry lock (@slooppzs / u/Red_Tomato_Sauce):
    // Refuse retries for the same (origin, action) while an earlier ticket is stuck in UNKNOWN_OUTCOME.
    const originKey = this.#normalizeOriginKey(resolvedOrigin);
    const trimmedAction = action.trim();
    for (const existing of this.#tickets.values()) {
      if (existing.executionState !== "UNKNOWN_OUTCOME") continue;
      if (existing.action !== trimmedAction) continue;
      if (this.#normalizeOriginKey(existing.origin) !== originKey) continue;
      const sameKey = Boolean(normIdemKey && existing.idempotencyKey === normIdemKey);
      const sameMerchant = Boolean(
        canonBound?.canonicalObject?.merchant_id &&
          existing.boundParams?.merchant_id &&
          String(canonBound.canonicalObject.merchant_id) === String(existing.boundParams.merchant_id),
      );
      const sameDigest = existing.approvalDigest === approvalDigest;
      if (sameKey || sameMerchant || sameDigest || (!normIdemKey && !existing.idempotencyKey)) {
        throw new SecurityInvariantError(
          `Previous execution for "${trimmedAction}" at "${resolvedOrigin || "local"}" has an unconfirmed UNKNOWN_OUTCOME (ticket ${existing.id}); reconcile via tiara_record_outcome before retrying.`,
          {
            code: "UNKNOWN_OUTCOME_RECONCILIATION_REQUIRED",
            statusCode: 409,
            details: {
              ticketId: existing.id,
              executionState: "UNKNOWN_OUTCOME",
              origin: existing.origin,
              action: existing.action,
            },
          },
        );
      }
    }

    const effectiveRiskLevel = (() => {
      let level = capEval.identityChanged ? "critical" : policyDecision.effectiveRiskLevel;
      const rawWarnings = extractCheckoutRiskWarnings({
        title: pageState?.title,
        heading: pageState?.heading,
        summary: summary.trim(),
        primaryButtons: pageState?.primaryButtons,
        riskWarnings: pageState?.riskWarnings,
      });
      const paramWarnings = canonBound ? extractCheckoutRiskWarnings(canonBound.canonicalJson) : [];
      const merged = Array.from(new Set([...rawWarnings, ...paramWarnings])).sort();
      if (merged.length > 0 && level === "medium") level = "high";
      if (
        (merged.includes("NON_REFUNDABLE") || merged.includes("FINAL_SALE")) &&
        policyDecision.extractedAmount !== null
      ) {
        level = "critical";
      }
      return { level, riskWarnings: merged };
    })();
    const combinedRules = [...policyDecision.matchedRules, ...capEval.matchedRules];
    const requiredApprovals = (() => {
      const quorum = this.#policy?.quorum;
      if (!quorum) return 1;
      if (effectiveRiskLevel.level === "critical") return Math.max(1, Number(quorum.critical_approvals) || 1);
      if (effectiveRiskLevel.level === "high") return Math.max(1, Number(quorum.high_approvals) || 1);
      return 1;
    })();

    const ticket = {
      id: ticketId,
      kind: "approval",
      agent: String(agent || "mcp-agent"),
      status: PAUSE_STATE,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      finishedAt: null,
      expiresAt: Date.now() + ttlMs,
      origin: resolvedOrigin,
      tabWsUrl: tab?.wsUrl || null,
      extensionTabId: tab?.extensionTabId ?? null,
      transport: tab?.transport || "simulator",
      action: action.trim(),
      summary: summary.trim(),
      riskLevel: effectiveRiskLevel.level,
      ...(effectiveRiskLevel.riskWarnings.length > 0
        ? { riskWarnings: effectiveRiskLevel.riskWarnings }
        : {}),
      requiredApprovals,
      approvals: [],
      quorumRemaining: requiredApprovals,
      policyRules: combinedRules,
      merchantId: policyDecision.merchantId || null,
      riskGroup: policyDecision.riskGroup || "default",
      probationMinCommits: policyDecision.spendingCaps?.probation_min_commits || null,
      guardReason: guardCheck.blocked ? guardCheck.reason : "Explicit agent HITL gate",
      boundParams: canonBound ? canonBound.canonicalObject : null,
      pageState,
      pageStateDigest,
      approvalDigest,
      idempotencyKey: normIdemKey,
      executionState: "PENDING",
      executionLeaseExpiresAt: null,
      executionOutcome: null,
      executionConsumedAt: null,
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
        ...(capEval.identityChanged
          ? [
              this.#entry(
                "danger",
                `Merchant identity fingerprint changed for "${policyDecision.merchantId}" — demoted to probation and elevated to critical for re-verification.`,
              ),
            ]
          : []),
      ],
    };

    this.#auditLog.record({
      event: "approval_requested",
      agent: ticket.agent,
      ticketId: ticket.id,
      origin: ticket.origin,
      action: ticket.action,
      status: ticket.status,
      approvalDigest: ticket.approvalDigest,
      meta:
        ticket.boundParams || ticket.pageStateDigest
          ? {
              ...(ticket.boundParams ? { boundParams: ticket.boundParams } : {}),
              ...(ticket.pageStateDigest ? { pageStateDigest: ticket.pageStateDigest } : {}),
            }
          : null,
    });

    const ctrl = {
      startedAtMs: Date.now(),
      resolveWait,
      waitPromise,
      timer: null,
      frameTimer: null,
      escalationTimer: null,
    };

    this.#tickets.set(ticketId, ticket);
    this.#controllers.set(ticketId, ctrl);
    if (normIdemKey) {
      this.#idempotencyIndex.set(normIdemKey, ticketId);
    }

    if (policyDecision.escalateAfterSec && policyDecision.escalationChannels.length > 0) {
      const escalateMs = Math.max(10, Math.round(policyDecision.escalateAfterSec * 1000));
      ctrl.escalationTimer = setTimeout(() => {
        if (TERMINAL_STATUSES.has(ticket.status)) return;
        ticket.escalatedAt = new Date().toISOString();
        ticket.updatedAt = ticket.escalatedAt;
        ticket.timeline.push(
          this.#entry(
            "hitl",
            `Policy escalation triggered after ${policyDecision.escalateAfterSec}s → [${policyDecision.escalationChannels.join(", ")}]`,
          ),
        );
        this.#auditLog.record({
          event: "policy_escalated",
          agent: ticket.agent,
          ticketId: ticket.id,
          origin: ticket.origin,
          action: ticket.action,
          status: ticket.status,
          meta: {
            afterSec: policyDecision.escalateAfterSec,
            channels: policyDecision.escalationChannels,
          },
        });
        this.dispatchEvent(
          new CustomEvent("escalate", {
            detail: {
              ticket: structuredClone(ticket),
              channels: policyDecision.escalationChannels,
              afterSec: policyDecision.escalateAfterSec,
            },
          }),
        );
        this.#emit("update", ticket);
      }, escalateMs);
      ctrl.escalationTimer.unref?.();
    }

    ctrl.timer = setTimeout(() => {
      if (TERMINAL_STATUSES.has(ticket.status)) return;
      this.#spendingLedger.release({ ticketId: ticket.id, reason: "expired" });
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
    const tab = await this.#resolveTab(tabUrl, { allowInteractiveWs: true });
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
      origin: normalizeOptionalOrigin(tab?.url || tabUrl),
      tabUrl: tab?.url || String(tabUrl || ""),
      tabWsUrl: tab?.wsUrl || null,
      extensionTabId: tab?.extensionTabId ?? null,
      transport: tab?.transport || "simulator",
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
          `[${agent}] Live Touch Takeover active (${tab?.transport === "chrome-extension" ? "Zero-CDP Chrome Extension" : tab ? "Live Chrome CDP" : "Simulator"}): ${reason.trim()}`,
        ),
      ],
    };

    const ctrl = {
      startedAtMs: Date.now(),
      resolveWait,
      waitPromise,
      timer: null,
      frameTimer: null,
      escalationTimer: null,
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

  async approve(ticketId, { note = "", attestation = null, elicitationContent = null, approverId = null } = {}) {
    const ticket = this.#tickets.get(ticketId);
    const ctrl = this.#controllers.get(ticketId);
    if (
      ticket &&
      ticket.status === PAUSE_STATE &&
      Number.isFinite(ticket.expiresAt) &&
      Date.now() > ticket.expiresAt
    ) {
      // Guard against a delayed expiry timer: an approval whose expiresAt has passed
      // must never become APPROVED.
      this.#spendingLedger.release({ ticketId: ticket.id, reason: "expired" });
      ticket.status = "EXPIRED";
      ticket.decision = "expired";
      ticket.finishedAt = new Date().toISOString();
      ticket.updatedAt = ticket.finishedAt;
      ticket.timeline.push(this.#entry("danger", "Approval ticket expired before human tap."));
      this.#emit("update", ticket);
      ctrl?.resolveWait?.({
        decision: "expired",
        ticketId: ticket.id,
        action: ticket.action,
        signedBy: null,
        note: "",
      });
      if (ctrl) ctrl.resolveWait = null;
    }
    if (!ticket || !ctrl || ticket.status !== PAUSE_STATE) {
      throw new SecurityInvariantError("Handoff ticket is not currently in PAUSED_FOR_HUMAN.", {
        code: "NOT_PAUSED_FOR_HUMAN",
        statusCode: 409,
      });
    }

    const sec = this.#approvalSecurity;
    const mustSign =
      Boolean(sec.requireDeviceSignature) ||
      (Boolean(sec.enforceSignedCritical) &&
        (sec.deviceKeyRegistry?.count?.() || 0) > 0 &&
        ticket.riskLevel === "critical");
    if (mustSign && !attestation?.verified) {
      throw new SecurityInvariantError(
        "Hardware/device ECDSA P-256 signature is required to approve this ticket.",
        { code: "DEVICE_SIGNATURE_REQUIRED", statusCode: 403 },
      );
    }

    let validatedElicitationContent = null;
    if (
      ticket.boundParams?.elicitationMode === "form" &&
      ticket.boundParams?.requestedSchema
    ) {
      validatedElicitationContent = validateElicitationFormContent(
        ticket.boundParams.requestedSchema,
        elicitationContent || {},
      );
    }

    if ((ticket.kind === "blind_fill" || ticket.kind === "blind_totp") && typeof ctrl.onApproveFill === "function") {
      await ctrl.onApproveFill({ note, attestation });
      return this.getTicket(ticketId);
    }

    // M-of-N quorum approval check (#119)
    const requiredQuorum = Math.max(1, Number(ticket.requiredApprovals) || 1);
    const actorId = attestation?.verified
      ? `device:${attestation.keyId}`
      : String(approverId || "local-operator").trim();
    if (!Array.isArray(ticket.approvals)) ticket.approvals = [];
    if (requiredQuorum > 1) {
      if (ticket.approvals.some((a) => a.actorId === actorId)) {
        throw new SecurityInvariantError(
          `Approver "${actorId}" already approved ticket ${ticket.id}. Distinct approvers are required for ${requiredQuorum}-of-N quorum.`,
          { code: "DUPLICATE_QUORUM_APPROVER", statusCode: 409 },
        );
      }
      ticket.approvals.push({
        actorId,
        approvedAt: new Date().toISOString(),
        note: String(note || ""),
        attestation: attestation || null,
      });
      ticket.quorumRemaining = Math.max(0, requiredQuorum - ticket.approvals.length);
      ticket.updatedAt = new Date().toISOString();
      if (ticket.approvals.length < requiredQuorum) {
        ticket.timeline.push(
          this.#entry(
            "hitl",
            `Quorum approval ${ticket.approvals.length}/${requiredQuorum} recorded from ${actorId} — waiting for ${ticket.quorumRemaining} more distinct approver(s).`,
          ),
        );
        this.#auditLog.record({
          event: "quorum_partial_approval",
          agent: ticket.agent,
          ticketId: ticket.id,
          origin: ticket.origin,
          action: ticket.action,
          status: ticket.status,
          decision: "partial",
          approvalDigest: ticket.approvalDigest || "",
          meta: {
            actorId,
            received: ticket.approvals.length,
            required: requiredQuorum,
            remaining: ticket.quorumRemaining,
          },
        });
        this.#emit("update", ticket);
        return this.getTicket(ticketId);
      }
    }

    this.#clearTimers(ctrl);
    const approvedIso = new Date().toISOString();
    ticket.status = "APPROVED";
    ticket.executionState = "APPROVED";
    ticket.decision = "approved";
    ticket.note = String(note || "");
    ticket.approvalAttestation = attestation || null;
    if (validatedElicitationContent) {
      ticket.elicitationContent = validatedElicitationContent;
    }
    ticket.approvedAt = approvedIso;
    ticket.signedBy = attestation?.deviceLabel || "paired-phone";
    ticket.finishedAt = approvedIso;
    ticket.updatedAt = ticket.finishedAt;
    ticket.durationMs = Date.now() - ctrl.startedAtMs;
    const signLabel = attestation?.verified
      ? `Approved by hardware-signed companion (${attestation.algorithm}, key ${attestation.keyId}).`
      : "Approved by human on Pocket Inbox.";
    ticket.timeline.push(this.#entry("success", signLabel));
    this.#auditLog.record({
      event: "approval_decided",
      agent: ticket.agent,
      ticketId: ticket.id,
      origin: ticket.origin,
      action: ticket.action,
      status: ticket.status,
      decision: "approved",
      approvalDigest: ticket.approvalDigest || "",
      note: ticket.note,
    });
    this.#emit("update", ticket);

    ctrl.resolveWait?.({
      decision: "approved",
      ticketId: ticket.id,
      action: ticket.action,
      approvalDigest: ticket.approvalDigest || null,
      signedBy: attestation?.verified ? `device:${attestation.keyId}` : "pocket_tap",
      approvalAttestation: ticket.approvalAttestation,
      ...(validatedElicitationContent ? { elicitationContent: validatedElicitationContent } : {}),
      note: ticket.note,
    });
    ctrl.resolveWait = null;
    return this.getTicket(ticketId);
  }

  async verifyApprovedExecution(
    ticketId,
    {
      action,
      origin,
      params,
      idempotencyKey = null,
      leaseSec = 60,
      domTotalSelector = null,
      domTotalTolerance = 0,
    } = {},
  ) {
    const ticket = this.#tickets.get(ticketId);
    this.#sweepExpiredExecutionLeases();
    const normIdemKey = normalizeIdempotencyKey(idempotencyKey);

    // Reject concurrent double-submit of the same approval before any await can
    // interleave two executions of the same ticket.
    if (ticket && this.#inFlightExecutions.has(ticket.id)) {
      throw new SecurityInvariantError(
        `Execution for ticket ${ticket.id} is already in progress — duplicate submit blocked.`,
        {
          code: "EXECUTION_IN_PROGRESS",
          statusCode: 409,
          details: { ticketId: ticket.id },
        },
      );
    }

    if (ticket && ticket.status === "APPROVED" && Number.isFinite(ticket.expiresAt) && Date.now() > ticket.expiresAt) {
      ticket.status = "EXPIRED";
      ticket.decision = "expired";
      ticket.finishedAt = new Date().toISOString();
      ticket.updatedAt = ticket.finishedAt;
      ticket.timeline.push(this.#entry("danger", "Approval ticket expired before execution verification."));
      this.#emit("update", ticket);
    }

    // Handle post-approval idempotency retries cleanly (#71)
    if (ticket && normIdemKey && ticket.idempotencyKey === normIdemKey) {
      if (ticket.executionState === "COMMITTED") {
        return {
          verified: false,
          deduplicated: true,
          ticketId: ticket.id,
          action: ticket.action,
          origin: ticket.origin,
          approvalDigest: ticket.approvalDigest || null,
          executionState: "COMMITTED",
          outcome: ticket.executionOutcome,
        };
      }
      if (
        ticket.executionState === "EXECUTING" ||
        ticket.executionState === "UNKNOWN_OUTCOME"
      ) {
        ticket.executionState = "UNKNOWN_OUTCOME";
        ticket.updatedAt = new Date().toISOString();
        ticket.timeline.push(
          this.#entry(
            "danger",
            `Retry received after timeout/lease start (idempotency_key="${normIdemKey}") — frozen in UNKNOWN_OUTCOME for reconciliation.`,
          ),
        );
        this.#auditLog.record({
          event: "execution_reconciliation_required",
          agent: ticket.agent,
          ticketId: ticket.id,
          origin: ticket.origin,
          action: ticket.action,
          status: ticket.status,
          approvalDigest: ticket.approvalDigest || "",
          meta: { idempotencyKey: normIdemKey, executionState: "UNKNOWN_OUTCOME" },
        });
        this.#emit("update", ticket);
        throw new SecurityInvariantError(
          `Execution for ticket ${ticket.id} is unconfirmed (${ticket.executionState}); reconcile via tiara_record_outcome before retrying.`,
          {
            code: "RECONCILIATION_REQUIRED",
            statusCode: 409,
            details: {
              ticketId: ticket.id,
              idempotencyKey: normIdemKey,
              executionState: "UNKNOWN_OUTCOME",
            },
          },
        );
      }
    }

    if (ticket) this.#inFlightExecutions.add(ticket.id);
    try {
      const receipt = verifyExecutionBinding(ticket, {
        action,
        origin,
        params,
        idempotencyKey: normIdemKey,
      });

      // Live local disk/git/env TOCTOU re-check (TIARA-STATE-V1 -> 409 ACTION_STATE_DRIFT)
      const boundLiveState = ticket.boundParams?.liveActionState ?? null;
      if (boundLiveState && typeof boundLiveState === "object") {
        verifyLiveActionState(boundLiveState, {
          kind: ticket.boundParams?.actionKind || "shell",
          target: ticket.boundParams?.target || "",
          cwd: boundLiveState.cwd,
        });
      }

      // Live Chrome DOM checkout total re-check (#73)
      let liveDomAmount = null;
      if (domTotalSelector !== null && domTotalSelector !== undefined && String(domTotalSelector).trim()) {
        const selector = String(domTotalSelector).trim();
        const boundSel =
          ticket.boundParams?.dom_total_selector ?? ticket.boundParams?.domTotalSelector ?? null;
        if (boundSel !== null && String(boundSel).trim() && String(boundSel).trim() !== selector) {
          throw new SecurityInvariantError(
            `dom_total_selector "${selector}" does not match approval-bound selector.`,
            { code: "FORBIDDEN_DOM_SELECTOR", statusCode: 403 },
          );
        }
        const allowedSelectors = Array.isArray(this.#policy?.dom_total_selectors)
          ? this.#policy.dom_total_selectors
          : [];
        if (allowedSelectors.length > 0 && !allowedSelectors.includes(selector)) {
          throw new SecurityInvariantError(
            `dom_total_selector "${selector}" is not in policy.yaml dom_total_selectors allowlist.`,
            { code: "FORBIDDEN_DOM_SELECTOR", statusCode: 403 },
          );
        }
        const approvedAmount = extractNumericAmount(ticket.boundParams);
        if (approvedAmount === null) {
          throw new SecurityInvariantError(
            "dom_total_selector requires a numeric bound amount in ticket.boundParams.",
            { code: "INVALID_DOM_RECHECK", statusCode: 400 },
          );
        }
        let expectedOrigin = null;
        try {
          if (ticket.origin) expectedOrigin = new URL(ticket.origin).origin;
        } catch {
          expectedOrigin = null;
        }
        if (this.#isRecentBlindSelector(expectedOrigin || ticket.origin, selector)) {
          throw new SecurityInvariantError(
            "Refusing to read DOM text from a selector recently targeted by blind secret injection.",
            { code: "FORBIDDEN_DOM_SELECTOR", statusCode: 403 },
          );
        }
        const priorAttempts = this.#domRecheckAttempts.get(ticket.id) || 0;
        if (priorAttempts >= 3) {
          throw new SecurityInvariantError(
            "Live DOM total re-check retry limit exceeded for this approval ticket.",
            { code: "DOM_RECHECK_LIMIT_EXCEEDED", statusCode: 429 },
          );
        }
        let domRes;
        try {
          domRes = ticket.tabWsUrl
            ? await this.#chromeCdpNode.readDomText(ticket.tabWsUrl, selector, expectedOrigin)
            : ticket.extensionTabId && this.#extensionBridge?.isConnected()
            ? await this.#extensionBridge.readDomText(ticket.extensionTabId, selector, expectedOrigin)
            : await this.#simulatorNode.readDomText({ selector, origin: expectedOrigin });
        } catch (readErr) {
          if (readErr?.code !== "FORBIDDEN_DOM_SELECTOR") {
            this.#domRecheckAttempts.set(ticket.id, priorAttempts + 1);
          }
          this.#auditLog.record({
            event: "dom_total_unverifiable",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: ticket.origin,
            action: ticket.action,
            status: ticket.status,
            note: readErr?.message || "DOM read failed",
            meta: { selector },
          });
          throw new SecurityInvariantError(
            `Unable to verify live DOM total at "${selector}": ${readErr?.message || "DOM read error"}.`,
            { code: readErr?.code === "FORBIDDEN_DOM_SELECTOR" ? "FORBIDDEN_DOM_SELECTOR" : "DOM_TOTAL_UNVERIFIABLE", statusCode: readErr?.statusCode || 409 },
          );
        }

        if (!domRes || domRes.originMismatch || domRes.forbidden || !domRes.found) {
          if (!domRes?.forbidden) {
            this.#domRecheckAttempts.set(ticket.id, priorAttempts + 1);
          }
          const reason = domRes?.originMismatch
            ? "DOM origin mismatch"
            : domRes?.forbidden
            ? "Forbidden sensitive or input selector"
            : "Selector not found in live DOM";
          this.#auditLog.record({
            event: "dom_total_unverifiable",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: ticket.origin,
            action: ticket.action,
            status: ticket.status,
            note: reason,
            meta: { selector },
          });
          throw new SecurityInvariantError(
            `Live DOM checkout total could not be verified (${reason}). Execution halted without consuming approval.`,
            {
              code: domRes?.forbidden ? "FORBIDDEN_DOM_SELECTOR" : "DOM_TOTAL_UNVERIFIABLE",
              statusCode: domRes?.forbidden ? 403 : 409,
              details: { ticketId: ticket.id, selector, reason },
            },
          );
        }

        if (this.#containsActiveSecret(domRes.text)) {
          this.#auditLog.record({
            event: "dom_total_unverifiable",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: ticket.origin,
            action: ticket.action,
            status: ticket.status,
            note: "DOM text matched a protected ephemeral secret and was blocked.",
            meta: { selector },
          });
          throw new SecurityInvariantError(
            "DOM text matched a protected secret and was blocked.",
            { code: "FORBIDDEN_DOM_SELECTOR", statusCode: 403 },
          );
        }

        liveDomAmount = extractNumericAmount(domRes.text);
        if (liveDomAmount === null) {
          this.#domRecheckAttempts.set(ticket.id, priorAttempts + 1);
          this.#auditLog.record({
            event: "dom_total_unverifiable",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: ticket.origin,
            action: ticket.action,
            status: ticket.status,
            note: "No numeric total found in DOM text",
            meta: { selector },
          });
          throw new SecurityInvariantError(
            `Live DOM element "${selector}" did not contain a parseable numeric total.`,
            { code: "DOM_TOTAL_UNVERIFIABLE", statusCode: 409, details: { ticketId: ticket.id, selector } },
          );
        }

        const tolerance = Math.max(0, Number(domTotalTolerance) || 0);
        if (liveDomAmount > approvedAmount + tolerance) {
          const nowIso = new Date().toISOString();
          ticket.status = "DRIFT_BLOCKED";
          ticket.executionState = "DRIFT_BLOCKED";
          ticket.liveDomAmount = liveDomAmount;
          ticket.executionConsumedAt = nowIso;
          ticket.updatedAt = nowIso;
          ticket.timeline.push(
            this.#entry(
              "danger",
              `Live DOM total drifted (${approvedAmount} → ${liveDomAmount} at ${selector}) — execution blocked & re-approval required.`,
            ),
          );
          if (ticket.merchantId) {
            this.#spendingLedger.demoteMerchant(ticket.merchantId, {
              reason: "dom_total_drift",
            });
          }
          this.#spendingLedger.release({ ticketId: ticket.id, reason: "dom_total_drift" });

          let reapprovalTicketId = null;
          let reapprovalBlockedCode = null;
          try {
            const fresh = await this.requestApproval({
              agent: ticket.agent,
              action: ticket.action,
              origin: ticket.origin,
              riskLevel: "critical",
              tabUrl: ticket.origin,
              summary: `Live DOM checkout total drifted (${approvedAmount} → ${liveDomAmount} at ${selector}) — re-approval required.`,
              boundParams: {
                ...(ticket.boundParams || {}),
                amount: liveDomAmount,
                previousApprovedAmount: approvedAmount,
                previousTicketId: ticket.id,
              },
            });
            reapprovalTicketId = fresh.ticket.id;
          } catch (reErr) {
            reapprovalBlockedCode = reErr?.code || "REAPPROVAL_BLOCKED";
          }

          this.#auditLog.record({
            event: "dom_total_drift",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: ticket.origin,
            action: ticket.action,
            status: "DRIFT_BLOCKED",
            approvalDigest: ticket.approvalDigest || "",
            note: `Drifted from ${approvedAmount} to ${liveDomAmount} at ${selector}`,
            meta: {
              approvedAmount,
              liveDomAmount,
              selector,
              reapprovalTicketId,
              reapprovalBlockedCode,
            },
          });
          this.#emit("update", ticket);

          throw new SecurityInvariantError(
            `Live DOM checkout total drifted from approved ${approvedAmount} to ${liveDomAmount} at "${selector}". Execution blocked.`,
            {
              code: "DOM_TOTAL_DRIFT",
              statusCode: 409,
              details: {
                ticketId: ticket.id,
                approvedAmount,
                liveDomAmount,
                selector,
                reapprovalTicketId,
                reapprovalBlockedCode,
              },
            },
          );
        }
      }

      // Sidecar-captured page/DOM state drift verification (#92)
      let livePageStateDigest = null;
      if (ticket.pageStateDigest) {
        let liveCapture;
        try {
          liveCapture = await this.#capturePageStateForTarget({
            tabWsUrl: ticket.tabWsUrl,
            extensionTabId: ticket.extensionTabId,
            origin: ticket.origin,
          });
        } catch (capErr) {
          this.#auditLog.record({
            event: "dom_state_unverifiable",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: ticket.origin,
            action: ticket.action,
            status: ticket.status,
            note: capErr?.message || "Page state capture failed",
          });
          throw new SecurityInvariantError(
            `Unable to verify live page state: ${capErr?.message || "capture error"}. Execution halted without consuming approval.`,
            { code: "DOM_STATE_UNVERIFIABLE", statusCode: 409, details: { ticketId: ticket.id } },
          );
        }

        if (!liveCapture || liveCapture.originMismatch || !liveCapture.captured || !liveCapture.digest) {
          const reason = liveCapture?.originMismatch
            ? "DOM origin mismatch"
            : "Live page state unavailable";
          this.#auditLog.record({
            event: "dom_state_unverifiable",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: ticket.origin,
            action: ticket.action,
            status: ticket.status,
            note: reason,
          });
          throw new SecurityInvariantError(
            `Live page state could not be verified (${reason}). Execution halted without consuming approval.`,
            { code: "DOM_STATE_UNVERIFIABLE", statusCode: 409, details: { ticketId: ticket.id, reason } },
          );
        }

        livePageStateDigest = liveCapture.digest;
        const expectedPsd = Buffer.from(String(ticket.pageStateDigest), "utf8");
        const actualPsd = Buffer.from(String(livePageStateDigest), "utf8");
        if (expectedPsd.length !== actualPsd.length || !crypto.timingSafeEqual(expectedPsd, actualPsd)) {
          const nowIso = new Date().toISOString();
          ticket.status = "DRIFT_BLOCKED";
          ticket.executionState = "DRIFT_BLOCKED";
          ticket.livePageStateDigest = livePageStateDigest;
          ticket.executionConsumedAt = nowIso;
          ticket.updatedAt = nowIso;
          ticket.timeline.push(
            this.#entry(
              "danger",
              `Live page/DOM state drifted (${ticket.pageStateDigest.slice(0, 18)}… → ${livePageStateDigest.slice(0, 18)}…) — execution blocked & re-approval required.`,
            ),
          );
          if (ticket.merchantId) {
            this.#spendingLedger.demoteMerchant(ticket.merchantId, {
              reason: "dom_state_drift",
            });
          }
          this.#spendingLedger.release({ ticketId: ticket.id, reason: "dom_state_drift" });

          let reapprovalTicketId = null;
          let reapprovalBlockedCode = null;
          try {
            const fresh = await this.requestApproval({
              agent: ticket.agent,
              action: ticket.action,
              origin: ticket.origin,
              riskLevel: "critical",
              tabUrl: ticket.origin,
              summary: `Page/DOM state drifted since approval — re-approval required.`,
              boundParams: {
                ...(ticket.boundParams || {}),
                previousPageStateDigest: ticket.pageStateDigest,
                livePageStateDigest,
                previousTicketId: ticket.id,
              },
            });
            reapprovalTicketId = fresh.ticket.id;
          } catch (reErr) {
            reapprovalBlockedCode = reErr?.code || "REAPPROVAL_BLOCKED";
          }

          this.#auditLog.record({
            event: "dom_state_drift",
            agent: ticket.agent,
            ticketId: ticket.id,
            origin: ticket.origin,
            action: ticket.action,
            status: "DRIFT_BLOCKED",
            approvalDigest: ticket.approvalDigest || "",
            note: `Page state hash drifted`,
            meta: {
              approvedPageStateDigest: ticket.pageStateDigest,
              livePageStateDigest,
              reapprovalTicketId,
              reapprovalBlockedCode,
            },
          });
          this.#emit("update", ticket);

          throw new SecurityInvariantError(
            `Live page/DOM state drifted from approved snapshot. Execution blocked.`,
            {
              code: "DOM_STATE_DRIFT",
              statusCode: 409,
              details: {
                ticketId: ticket.id,
                approvedPageStateDigest: ticket.pageStateDigest,
                livePageStateDigest,
                reapprovalTicketId,
                reapprovalBlockedCode,
              },
            },
          );
        }
      }

      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();
      const leaseMs = Math.max(5, Math.min(600, Number(leaseSec) || 60)) * 1000;
      ticket.executionState = "EXECUTING";
      ticket.executionConsumedAt = nowIso;
      ticket.executionLeaseExpiresAt = nowMs + leaseMs;
      ticket.liveDomAmount = liveDomAmount;
      ticket.livePageStateDigest = livePageStateDigest;
      ticket.updatedAt = nowIso;
      if (ticket.origin) {
        this.#cdpProxy?.grantExecutionPass?.(ticket.origin, leaseMs);
      }
      ticket.timeline.push(
        this.#entry(
          "success",
          `Sidecar execution binding verified (${ticket.approvalDigest || "digest-ok"})${liveDomAmount !== null ? ` · DOM total=${liveDomAmount}` : ""}.`,
        ),
      );
      this.#auditLog.record({
        event: "execution_verified",
        agent: ticket.agent,
        ticketId: ticket.id,
        origin: ticket.origin,
        action: ticket.action,
        status: ticket.status,
        decision: "approved",
        approvalDigest: ticket.approvalDigest || "",
        meta: {
          executionState: "EXECUTING",
          ...(ticket.idempotencyKey ? { idempotencyKey: ticket.idempotencyKey } : {}),
          ...(liveDomAmount !== null ? { liveDomAmount } : {}),
        },
      });
      this.#emit("update", ticket);
      return {
        ...receipt,
        executionState: "EXECUTING",
        idempotencyKey: ticket.idempotencyKey || null,
        executionLeaseExpiresAt: ticket.executionLeaseExpiresAt,
        liveDomAmount,
        pageStateDigest: ticket.pageStateDigest || null,
        livePageStateDigest,
      };
    } catch (err) {
      if (
        err?.code !== "DOM_TOTAL_DRIFT" &&
        err?.code !== "DOM_TOTAL_UNVERIFIABLE" &&
        err?.code !== "DOM_STATE_DRIFT" &&
        err?.code !== "DOM_STATE_UNVERIFIABLE" &&
        err?.code !== "FORBIDDEN_DOM_SELECTOR"
      ) {
        this.#auditLog.record({
          event: "binding_mismatch",
          agent: ticket?.agent || "",
          ticketId: String(ticketId || ""),
          origin: String(origin || ticket?.origin || ""),
          action: String(action || ticket?.action || ""),
          status: ticket?.status || "MISSING",
          approvalDigest: ticket?.approvalDigest || "",
          note: err?.message || "Binding mismatch",
          meta: { code: err?.code || "APPROVAL_BINDING_MISMATCH" },
        });
      }
      throw err;
    } finally {
      this.#inFlightExecutions.delete(ticketId);
    }
  }

  /**
   * Records or reconciles the terminal outcome of an approved execution (#71).
   * Commits or releases the associated SpendingLedger reservation atomically.
   */
  recordExecutionOutcome(
    ticketId,
    {
      status,
      idempotencyKey = null,
      externalRef = "",
      summary = "",
      reconciledBy = null,
      trustedReconciler = null,
    } = {},
  ) {
    const ticket = this.#tickets.get(ticketId);
    if (!ticket) {
      throw new SecurityInvariantError("Approval ticket not found.", {
        code: "TICKET_NOT_FOUND",
        statusCode: 404,
      });
    }
    const normStatus = String(status || "").trim().toUpperCase();
    if (!["COMMITTED", "FAILED", "UNKNOWN_OUTCOME"].includes(normStatus)) {
      throw new SecurityInvariantError(
        `Invalid execution outcome status "${status}". Use committed, failed, or unknown_outcome.`,
        { code: "INVALID_OUTCOME_STATUS", statusCode: 400 },
      );
    }
    const normIdemKey = normalizeIdempotencyKey(idempotencyKey);
    if (ticket.idempotencyKey && normIdemKey && normIdemKey !== ticket.idempotencyKey) {
      throw new SecurityInvariantError(
        `idempotency_key mismatch when recording outcome for ticket ${ticket.id}.`,
        { code: "IDEMPOTENCY_KEY_MISMATCH", statusCode: 403 },
      );
    }
    const isHumanReconciled =
      trustedReconciler === true ||
      (trustedReconciler !== false && Boolean(reconciledBy && String(reconciledBy).trim()));

    if (!["EXECUTING", "UNKNOWN_OUTCOME"].includes(ticket.executionState)) {
      if (ticket.executionState === "COMMITTED" && normStatus === "COMMITTED") {
        if (isHumanReconciled && !ticket.executionOutcome?.reconciledBy) {
          this.#spendingLedger.commit({
            ticketId: ticket.id,
            reason: externalRef || "human_reconciled_commit",
            probationMinCommits: ticket.probationMinCommits || null,
            allowProbationPromotion: true,
          });
          ticket.executionOutcome = {
            ...(ticket.executionOutcome || {}),
            reconciledBy: String(reconciledBy || "human").slice(0, 64),
            reconciledAt: new Date().toISOString(),
          };
          this.#emit("update", ticket);
        }
        return {
          ok: true,
          deduplicated: true,
          ticketId: ticket.id,
          executionState: "COMMITTED",
          outcome: ticket.executionOutcome,
        };
      }
      throw new SecurityInvariantError(
        `Cannot record outcome "${normStatus}" from executionState "${ticket.executionState}".`,
        { code: "INVALID_EXECUTION_TRANSITION", statusCode: 409 },
      );
    }

    const nowIso = new Date().toISOString();
    const hasLedgerReservation = Boolean(this.#spendingLedger.getReservation(ticket.id));
    const deferCapRelease = normStatus === "FAILED" && !isHumanReconciled && hasLedgerReservation;
    const effectiveState = deferCapRelease ? "UNKNOWN_OUTCOME" : normStatus;

    ticket.executionState = effectiveState;
    ticket.executionOutcome = {
      status: effectiveState,
      reportedStatus: normStatus,
      externalRef: String(externalRef || "").slice(0, 128),
      summary: String(summary || "").slice(0, 280),
      reconciledBy: isHumanReconciled ? String(reconciledBy || "human").slice(0, 64) : null,
      ...(deferCapRelease ? { capReleaseDeferred: true } : {}),
      recordedAt: nowIso,
    };
    ticket.updatedAt = nowIso;
    ticket.timeline.push(
      this.#entry(
        effectiveState === "COMMITTED" ? "success" : "danger",
        deferCapRelease
          ? `Untrusted failure report parked in UNKNOWN_OUTCOME — human reconciliation required before releasing spending cap.`
          : `Execution outcome recorded: ${effectiveState}${externalRef ? ` (ref=${externalRef})` : ""}.`,
      ),
    );

    if (effectiveState === "COMMITTED") {
      this.#spendingLedger.commit({
        ticketId: ticket.id,
        reason: externalRef || "execution_committed",
        probationMinCommits: ticket.probationMinCommits || null,
        allowProbationPromotion: isHumanReconciled,
      });
      if (ticket.origin) {
        this.#cdpProxy?.revokeExecutionPass?.(ticket.origin);
      }
    } else if (normStatus === "FAILED") {
      if (!deferCapRelease) {
        this.#spendingLedger.release({
          ticketId: ticket.id,
          reason: isHumanReconciled ? "human_reconciled_failed" : "execution_failed",
        });
      }
      if (ticket.origin) {
        this.#cdpProxy?.revokeExecutionPass?.(ticket.origin);
      }
    }

    this.#auditLog.record({
      event: "execution_outcome_recorded",
      agent: ticket.agent,
      ticketId: ticket.id,
      origin: ticket.origin,
      action: ticket.action,
      status: ticket.status,
      approvalDigest: ticket.approvalDigest || "",
      note: ticket.executionOutcome.summary,
      meta: {
        executionState: effectiveState,
        externalRef: ticket.executionOutcome.externalRef || undefined,
        reconciledBy: ticket.executionOutcome.reconciledBy || undefined,
        ...(deferCapRelease ? { capReleaseDeferred: true } : {}),
        ...(ticket.idempotencyKey ? { idempotencyKey: ticket.idempotencyKey } : {}),
      },
    });
    this.#emit("update", ticket);

    return {
      ok: true,
      ticketId: ticket.id,
      executionState: effectiveState,
      ...(deferCapRelease ? { reconciliationRequired: true, capReleaseDeferred: true } : {}),
      outcome: structuredClone(ticket.executionOutcome),
    };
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
    this.#spendingLedger.release({ ticketId: ticket.id, reason: "rejected" });
    ticket.status = "REJECTED";
    ticket.decision = "rejected";
    ticket.note = String(note || "");
    ticket.finishedAt = new Date().toISOString();
    ticket.updatedAt = ticket.finishedAt;
    ticket.durationMs = Date.now() - ctrl.startedAtMs;
    ticket.timeline.push(this.#entry("danger", `Rejected by human at PAUSED_FOR_HUMAN gate.`));
    this.#auditLog.record({
      event: "approval_decided",
      agent: ticket.agent,
      ticketId: ticket.id,
      origin: ticket.origin,
      action: ticket.action,
      status: ticket.status,
      decision: "rejected",
      approvalDigest: ticket.approvalDigest || "",
      note: ticket.note,
    });
    this.#emit("update", ticket);

    if (ticket.kind === "blind_fill" || ticket.kind === "blind_totp") {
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
      const useExt = Boolean(!ticket.tabWsUrl && ticket.extensionTabId && this.#extensionBridge?.isConnected());
      const res = ticket.tabWsUrl
        ? await this.#chromeCdpNode.clickAt(ticket.tabWsUrl, nx, ny)
        : useExt
        ? await this.#extensionBridge.clickAt(ticket.extensionTabId, nx, ny, ticket.origin || null)
        : await this.#simulatorNode.clickAt({ x: nx, y: ny, scene: "clinic_takeover" });
      ticket.cursor = { x: nx, y: ny };
      if (!ticket.tabWsUrl && !useExt && res.label) ticket.selectedSlot = res.label;
      detail = `Tap: ${res.label}`;
    } else if (type === "drag") {
      const nx1 = Math.max(0, Math.min(1, Number(payload.x1)));
      const ny1 = Math.max(0, Math.min(1, Number(payload.y1)));
      const nx2 = Math.max(0, Math.min(1, Number(payload.x2)));
      const ny2 = Math.max(0, Math.min(1, Number(payload.y2)));
      if ([nx1, ny1, nx2, ny2].some((v) => Number.isNaN(v))) {
        throw new SecurityInvariantError(
          "Valid normalized coordinates (x1, y1, x2, y2) required for drag.",
          { code: "INVALID_COORDINATES", statusCode: 400 },
        );
      }
      const steps = Math.max(2, Math.min(30, Number(payload.steps) || 10));
      const useExt = Boolean(!ticket.tabWsUrl && ticket.extensionTabId && this.#extensionBridge?.isConnected());
      const res = ticket.tabWsUrl
        ? await this.#chromeCdpNode.dragAt(ticket.tabWsUrl, nx1, ny1, nx2, ny2, steps)
        : useExt
        ? await this.#extensionBridge.dragAt(ticket.extensionTabId, nx1, ny1, nx2, ny2, steps, ticket.origin || null)
        : await this.#simulatorNode.dragAt({
            x1: nx1,
            y1: ny1,
            x2: nx2,
            y2: ny2,
            scene: "clinic_takeover",
          });
      ticket.cursor = { x: nx2, y: ny2 };
      detail = `Drag: ${res.label}`;
    } else if (type === "type") {
      const text = String(payload.text ?? "");
      if (ticket.tabWsUrl) {
        await this.#chromeCdpNode.typeText(ticket.tabWsUrl, text);
      } else if (ticket.extensionTabId && this.#extensionBridge?.isConnected()) {
        await this.#extensionBridge.typeText(ticket.extensionTabId, text, ticket.origin || null);
      }
      detail = `Typed ${text.length} char(s) during Live Takeover`;
    } else if (type === "key") {
      const key = String(payload.key || "Enter");
      if (ticket.tabWsUrl) {
        await this.#chromeCdpNode.pressKey(ticket.tabWsUrl, key);
      } else if (ticket.extensionTabId && this.#extensionBridge?.isConnected()) {
        await this.#extensionBridge.pressKey(ticket.extensionTabId, key, ticket.origin || null);
      }
      detail = `Key pressed: ${key}`;
    } else if (type === "scroll") {
      const deltaY = Number(payload.deltaY) || 320;
      if (ticket.tabWsUrl) {
        await this.#chromeCdpNode.scrollAt(ticket.tabWsUrl, 0.5, 0.5, deltaY);
      } else if (ticket.extensionTabId && this.#extensionBridge?.isConnected()) {
        await this.#extensionBridge.scrollAt(ticket.extensionTabId, 0.5, 0.5, deltaY, ticket.origin || null);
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
    this.dispatchEvent(new CustomEvent("frame", { detail: { ticketId: ticket.id } }));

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
    } else if (ticket.extensionTabId && this.#extensionBridge?.isConnected()) {
      try {
        sanitizedSummary = await this.#extensionBridge.readSanitizedSummary(
          ticket.extensionTabId,
          ticket.origin || null,
        );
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

  getTicketReceipt(ticketId) {
    const ticket = this.#tickets.get(ticketId);
    if (!ticket) return null;
    return buildExecutionReceipt(ticket, this.#auditLog.list({ limit: 2000 }));
  }

  listReceipts({ limit = 50 } = {}) {
    return listExecutionReceipts(Array.from(this.#tickets.values()), this.#auditLog.list({ limit: 2000 }), {
      limit,
    });
  }

  killAll() {
    this.#cdpProxy?.revokeAllExecutionPasses?.();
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
    this.#vault?.cancelChallenge?.(ticket.id);
    this.#spendingLedger.release({ ticketId: ticket.id, reason: "killed" });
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

  #recordBlindSecretContext(origin, selector, secret, ttlMs = 120_000) {
    const expiresAt = Date.now() + Math.max(30_000, Math.min(600_000, Number(ttlMs) || 120_000));
    if (typeof secret === "string" && secret.length >= 4) {
      this.#ephemeralSecrets.set(secret, expiresAt);
    }
    const origKey = normalizeOptionalOrigin(origin) || String(origin || "").trim().toLowerCase();
    const selKey = String(selector || "").trim();
    if (origKey && selKey) {
      let selMap = this.#recentBlindSelectors.get(origKey);
      if (!selMap) {
        selMap = new Map();
        this.#recentBlindSelectors.set(origKey, selMap);
      }
      selMap.set(selKey, expiresAt);
    }
  }

  #isRecentBlindSelector(origin, selector) {
    const origKey = normalizeOptionalOrigin(origin) || String(origin || "").trim().toLowerCase();
    const selKey = String(selector || "").trim();
    if (!origKey || !selKey) return false;
    const selMap = this.#recentBlindSelectors.get(origKey);
    if (!selMap) return false;
    const exp = selMap.get(selKey);
    if (!exp) return false;
    if (exp <= Date.now()) {
      selMap.delete(selKey);
      return false;
    }
    return true;
  }

  #containsActiveSecret(rawText) {
    const text = String(rawText ?? "");
    if (!text) return false;
    const now = Date.now();
    const compact = text.replace(/[\s-]+/g, "");
    for (const [secret, exp] of this.#ephemeralSecrets) {
      if (exp <= now) {
        this.#ephemeralSecrets.delete(secret);
        continue;
      }
      if (text.includes(secret)) return true;
      if (/^\d{4,10}$/.test(secret) && compact.includes(secret)) return true;
    }
    if (this.#cdpProxy?.firewall?.containsEphemeralSecret?.(text)) {
      return true;
    }
    return false;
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
    if (ctrl.escalationTimer) {
      clearTimeout(ctrl.escalationTimer);
      ctrl.escalationTimer = null;
    }
  }

  async #resolveTab(targetUrl, { allowInteractiveWs = false } = {}) {
    if (this.#chromeCdpNode && typeof this.#chromeCdpNode.findTabByUrl === "function") {
      try {
        const cdpTab = await this.#chromeCdpNode.findTabByUrl(targetUrl, { allowInteractiveWs });
        if (cdpTab) return { ...cdpTab, transport: "cdp" };
      } catch {
        // fall through to Zero-CDP extension bridge
      }
    }
    if (this.#extensionBridge?.isConnected()) {
      try {
        const extTab = await this.#extensionBridge.findTabByUrl(targetUrl);
        if (extTab) {
          return {
            id: extTab.id,
            title: extTab.title || "Chrome Tab",
            url: extTab.url || "",
            origin: extTab.origin || "",
            wsUrl: null,
            extensionTabId: extTab.id,
            transport: "chrome-extension",
          };
        }
      } catch {
        // fall through to simulator
      }
    }
    return null;
  }

  async #capturePageStateForTarget({ tabWsUrl, extensionTabId, origin }) {
    let expectedOrigin = null;
    try {
      if (origin) expectedOrigin = new URL(origin).origin;
    } catch {
      expectedOrigin = null;
    }
    let res = null;
    try {
      if (tabWsUrl && typeof this.#chromeCdpNode?.capturePageState === "function") {
        res = await this.#chromeCdpNode.capturePageState(tabWsUrl, expectedOrigin);
      } else if (
        extensionTabId &&
        this.#extensionBridge?.isConnected() &&
        typeof this.#extensionBridge.capturePageState === "function"
      ) {
        res = await this.#extensionBridge.capturePageState(extensionTabId, expectedOrigin);
      } else if (typeof this.#simulatorNode?.capturePageState === "function") {
        res = await this.#simulatorNode.capturePageState({ origin: expectedOrigin || origin || "" });
      }
    } catch {
      return null;
    }
    if (!res) return null;
    if (res.originMismatch) {
      return { captured: false, originMismatch: true, snapshot: null, digest: null };
    }
    const snapshot = normalizePageStateSnapshot(res.snapshot);
    const digest = snapshot ? computePageStateDigest(snapshot) : null;
    if (!res.captured || !snapshot || !digest) {
      return { captured: false, originMismatch: false, snapshot: null, digest: null };
    }
    return { captured: true, originMismatch: false, snapshot, digest };
  }

  async #captureViewport(ticket, fallbackScene, stepTitle) {
    if (ticket.tabWsUrl) {
      try {
        return await this.#chromeCdpNode.captureScreenshot(ticket.tabWsUrl);
      } catch {
        // Fallback smoothly to annotated SVG viewport
      }
    } else if (ticket.extensionTabId && this.#extensionBridge?.isConnected()) {
      try {
        return await this.#extensionBridge.captureScreenshot(ticket.extensionTabId, {
          expectedOrigin: ticket.origin || null,
        });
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

  recordFirewallEvent(input = {}) {
    const decisionRaw = String(input?.decision || "block").trim().toLowerCase();
    const decision = ["allow", "block", "require_approval"].includes(decisionRaw)
      ? decisionRaw
      : "block";
    const severityRaw = String(input?.severity || "critical").trim().toLowerCase();
    const severity = ["none", "low", "medium", "high", "critical"].includes(severityRaw)
      ? severityRaw
      : "critical";

    const attrRaw = input?.attribution && typeof input.attribution === "object" ? input.attribution : null;
    const attribution = attrRaw
      ? {
          sourceType: String(attrRaw.sourceType || "unknown").slice(0, 32),
          label: String(attrRaw.label || "unknown").slice(0, 160),
          file: attrRaw.file ? String(attrRaw.file).slice(0, 200) : null,
          line: Number.isInteger(attrRaw.line) && attrRaw.line > 0 ? attrRaw.line : null,
          snippet: attrRaw.snippet ? redactSnippet(attrRaw.snippet, 140) : null,
          server: attrRaw.server ? String(attrRaw.server).slice(0, 80) : null,
          tool: attrRaw.tool ? String(attrRaw.tool).slice(0, 80) : null,
        }
      : null;

    const event = {
      id: `fw_${crypto.randomBytes(6).toString("hex")}`,
      ts: new Date().toISOString(),
      agent: String(input?.agent || "unknown").slice(0, 64),
      toolName: String(input?.toolName || input?.tool_name || "unknown").slice(0, 96),
      decision,
      severity,
      category: input?.category ? String(input.category).slice(0, 64) : "policy",
      ruleId: input?.ruleId ? String(input.ruleId).slice(0, 32) : "FW-000",
      reason: redactSnippet(input?.reason || "Blocked by OpenTiara Firewall", 180),
      targetSummary: redactSnippet(input?.targetSummary || input?.matchedText || "", 140),
      attribution,
      latencyMs: Number.isFinite(Number(input?.latencyMs)) ? Number(input.latencyMs) : null,
    };

    if (decision === "block" || decision === "require_approval") {
      this.#firewallBlockCount += 1;
    }

    this.#firewallEvents.push(event);
    if (this.#firewallEvents.length > 200) {
      this.#firewallEvents.splice(0, this.#firewallEvents.length - 200);
    }

    this.#auditLog.record({
      event: "FIREWALL_EVENT",
      ticketId: event.id,
      agent: event.agent,
      action: `${event.ruleId}:${event.toolName}`,
      status: event.decision.toUpperCase(),
      note: `${event.category} (${event.attribution?.label || event.agent})`,
    });

    this.#emit("firewall", event);
    return structuredClone(event);
  }

  getFirewallStats() {
    return {
      blockCount: this.#firewallBlockCount,
      recentCount: this.#firewallEvents.length,
    };
  }

  listFirewallEvents({ limit = 50 } = {}) {
    const cap = Math.max(1, Math.min(200, Number(limit) || 50));
    return this.#firewallEvents.slice(-cap).reverse().map((e) => structuredClone(e));
  }

  #entry(level, message) {
    return { at: new Date().toISOString(), level, message };
  }

  #emit(type, ticket) {
    if (type === "update") {
      this.#compactTickets();
    }
    this.dispatchEvent(new CustomEvent(type, { detail: structuredClone(ticket) }));
  }
}
