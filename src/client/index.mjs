import fs from "node:fs";
import { resolveRuntimePath } from "../core/paths.mjs";

export const DEFAULT_RUNTIME_PATH = resolveRuntimePath();

/**
 * Loads the active local OpenVeto Hub connection metadata from `~/.openveto/runtime.json`.
 */
export function loadRuntimeConfig(runtimePath = DEFAULT_RUNTIME_PATH) {
  if (!runtimePath || !fs.existsSync(runtimePath)) {
    throw new Error(
      `OpenVeto runtime file not found at ${runtimePath}. Start the Hub with "npx -y opentiara" or pass { baseUrl, token }.`,
    );
  }
  const raw = JSON.parse(fs.readFileSync(runtimePath, "utf8"));
  if (!raw || typeof raw !== "object" || !raw.baseUrl || !raw.token) {
    throw new Error(`Invalid OpenVeto runtime config at ${runtimePath}.`);
  }
  return {
    baseUrl: String(raw.baseUrl).replace(/\/+$/, ""),
    publicUrl: raw.publicUrl ? String(raw.publicUrl).replace(/\/+$/, "") : null,
    token: String(raw.token),
    pid: typeof raw.pid === "number" ? raw.pid : null,
  };
}

/**
 * Zero-dependency Node.js / ESM client SDK for the OpenVeto HHP v1.0 Human Sidecar.
 * Secrets are never returned to callers; only masked receipts and approval decisions cross the wire.
 */
export class OpenVetoClient {
  #baseUrl;
  #token;
  #fetchFn;

  constructor({ baseUrl, token, runtimePath = DEFAULT_RUNTIME_PATH, fetchFn = globalThis.fetch } = {}) {
    if (typeof fetchFn !== "function") {
      throw new Error("OpenVetoClient requires a fetch implementation (Node.js 22+).");
    }
    if (baseUrl && token) {
      this.#baseUrl = String(baseUrl).replace(/\/+$/, "");
      this.#token = String(token);
    } else {
      const cfg = loadRuntimeConfig(runtimePath);
      this.#baseUrl = baseUrl ? String(baseUrl).replace(/\/+$/, "") : cfg.baseUrl;
      this.#token = token ? String(token) : cfg.token;
    }
    this.#fetchFn = fetchFn;
  }

  get baseUrl() {
    return this.#baseUrl;
  }

  async #request(method, endpoint, body = null) {
    const res = await this.#fetchFn(`${this.#baseUrl}${endpoint}`, {
      method,
      headers: {
        Authorization: `Bearer ${this.#token}`,
        "Content-Type": "application/json",
      },
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `OpenVeto Hub HTTP ${res.status}`);
      err.status = res.status;
      err.code = data.code || "HUB_ERROR";
      throw err;
    }
    return data;
  }

  async status({ light = false } = {}) {
    return this.#request("GET", light ? "/api/status?light=1" : "/api/status");
  }

  async listHandoffs() {
    const data = await this.#request("GET", "/api/handoffs");
    return data.handoffs || [];
  }

  async getTicket(ticketId) {
    if (!ticketId) throw new Error("ticketId is required.");
    const data = await this.#request("GET", `/api/handoffs/${encodeURIComponent(ticketId)}`);
    return data.ticket;
  }

  async requestBlindOtp({
    origin,
    selector,
    agent = "openveto-sdk",
    tabUrl,
    serviceHint,
    timeoutSec,
    wait = true,
  } = {}) {
    return this.#request("POST", "/api/handoffs", {
      kind: "blind_otp",
      origin,
      selector,
      agent,
      tabUrl,
      serviceHint,
      timeoutSec,
      wait,
    });
  }

  async requestBlindFill({
    origin,
    vaultRef,
    selector,
    agent = "openveto-sdk",
    tabUrl,
    requireApproval = true,
    timeoutSec,
    wait = true,
  } = {}) {
    return this.#request("POST", "/api/handoffs", {
      kind: "blind_fill",
      origin,
      vaultRef,
      selector,
      agent,
      tabUrl,
      requireApproval,
      timeoutSec,
      wait,
    });
  }

  async requestBlindTotp({
    origin,
    vaultRef,
    selector,
    agent = "openveto-sdk",
    tabUrl,
    requireApproval = false,
    timeoutSec,
    wait = true,
  } = {}) {
    return this.#request("POST", "/api/handoffs", {
      kind: "blind_totp",
      origin,
      vaultRef,
      selector,
      agent,
      tabUrl,
      requireApproval,
      timeoutSec,
      wait,
    });
  }

  async requestApproval({
    action,
    summary,
    origin,
    riskLevel = "high",
    boundParams = null,
    idempotencyKey = null,
    agent = "openveto-sdk",
    tabUrl,
    timeoutSec,
    wait = true,
  } = {}) {
    return this.#request("POST", "/api/handoffs", {
      kind: "approval",
      action,
      summary,
      origin,
      riskLevel,
      boundParams,
      idempotencyKey,
      agent,
      tabUrl,
      timeoutSec,
      wait,
    });
  }

  async verifyExecution(
    ticketId,
    {
      action,
      origin,
      params,
      idempotencyKey = null,
      leaseSec,
      domTotalSelector = null,
      domTotalTolerance = 0,
    } = {},
  ) {
    if (!ticketId) throw new Error("ticketId is required.");
    return this.#request("POST", `/api/handoffs/${encodeURIComponent(ticketId)}/verify-execution`, {
      action,
      origin,
      params,
      idempotencyKey,
      leaseSec,
      domTotalSelector,
      domTotalTolerance,
    });
  }

  async recordExecutionOutcome(
    ticketId,
    { status, idempotencyKey = null, externalRef = "", summary = "", reconciledBy = null } = {},
  ) {
    if (!ticketId) throw new Error("ticketId is required.");
    return this.#request("POST", `/api/handoffs/${encodeURIComponent(ticketId)}/outcome`, {
      status,
      idempotencyKey,
      externalRef,
      summary,
      reconciledBy,
    });
  }

  async ledger() {
    return this.#request("GET", "/api/ledger");
  }

  async audit({ limit = 100 } = {}) {
    return this.#request("GET", `/api/audit?limit=${encodeURIComponent(limit)}`);
  }

  async requestTakeover({
    reason,
    agent = "openveto-sdk",
    tabUrl,
    maxDurationSec,
    wait = true,
  } = {}) {
    return this.#request("POST", "/api/handoffs", {
      kind: "takeover",
      reason,
      agent,
      tabUrl,
      maxDurationSec,
      wait,
    });
  }

  async killAll() {
    return this.#request("POST", "/api/kill-all", {});
  }
}

export default OpenVetoClient;

// Backward-compatible alias for legacy OpenTiara callers
export const OpenTiaraClient = OpenVetoClient;
