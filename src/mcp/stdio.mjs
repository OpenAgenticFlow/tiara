/**
 * Zero-dependency MCP stdio (newline-delimited JSON-RPC 2.0) bridge exposing
 * the Human Handoff Protocol (HHP v1.0) tools to Claude Code, browser-use,
 * DeskDive, OpenClaw, Cursor, and any MCP-compatible agent.
 *
 * CRITICAL: stdout is strictly reserved for JSON-RPC 2.0 messages.
 */

import { StringDecoder } from "node:string_decoder";
import {
  buildElicitationCompleteNotification,
  buildUrlElicitationRequest,
} from "./elicitation.mjs";

const MAX_STDIO_LINE_BYTES = 1024 * 1024;

export const MCP_TOOLS = Object.freeze([
  {
    name: "veto_request_blind_otp",
    description:
      "Request a single-use 4-8 digit SMS/Push OTP scoped to an exact origin and inject it directly into the browser DOM without ever exposing the plaintext code to the LLM.",
    inputSchema: {
      type: "object",
      required: ["origin", "selector"],
      properties: {
        origin: { type: "string", description: "Exact HTTPS or loopback HTTP origin (e.g. https://booking.example.com)" },
        selector: { type: "string", description: "CSS selector for the OTP input field (e.g. input[name=\"otp\"])" },
        agent: { type: "string", description: "Calling agent label (e.g. claude-code, browser-use, freefall)" },
        tab_url: { type: "string", description: "Optional Chrome tab URL hint for CDP lookup" },
        service_hint: { type: "string", description: "Optional human-readable hint shown on the Pocket Inbox card" },
        auto_submit: { type: "boolean", description: "Optional: submit the enclosing form immediately after blind injection (default false)" },
        timeout_sec: { type: "number", description: "Challenge TTL in seconds (default 120)" },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "veto_request_blind_fill",
    description:
      "Request a local secret vault fill (Keychain / 1Password CLI / Bitwarden CLI) gated behind PAUSED_FOR_HUMAN approval with zero secret bytes returned to the LLM.",
    inputSchema: {
      type: "object",
      required: ["origin", "vault_ref", "selector"],
      properties: {
        origin: { type: "string", description: "Exact HTTPS or loopback HTTP origin" },
        vault_ref: { type: "string", description: "Logical vault entry name" },
        selector: { type: "string", description: "CSS selector for target input element" },
        agent: { type: "string" },
        tab_url: { type: "string" },
        require_approval: { type: "boolean", description: "Default true" },
        auto_submit: { type: "boolean", description: "Optional: submit the enclosing form immediately after blind injection (default false)" },
        timeout_sec: { type: "number", description: "Default 120" },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "veto_request_blind_totp",
    description:
      "Generate a live RFC 6238 Authenticator TOTP code locally from OS Keychain / 1Password / Bitwarden and inject it directly into an origin-pinned Chrome DOM field with 0 secret bytes exposed to the LLM and 0s phone wait.",
    inputSchema: {
      type: "object",
      required: ["origin", "vault_ref", "selector"],
      properties: {
        origin: { type: "string", description: "Exact HTTPS or loopback HTTP origin" },
        vault_ref: { type: "string", description: "Vault reference storing an otpauth:// URI, Base32 secret, or op://<vault>/<item>/totp / bw:<item>/totp" },
        selector: { type: "string", description: "CSS selector for the TOTP input field" },
        agent: { type: "string" },
        tab_url: { type: "string" },
        require_approval: { type: "boolean", description: "Optional PAUSED_FOR_HUMAN gate (default false for ephemeral TOTP)" },
        auto_submit: { type: "boolean", description: "Optional: submit the enclosing form immediately after blind injection (default false)" },
        timeout_sec: { type: "number", description: "Default 60" },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "veto_request_approval",
    description:
      "Hard-halt execution in PAUSED_FOR_HUMAN and push an approval card (with scoped screenshot and optional parameter binding) to the user's paired phone before any irreversible action (payment, transfer, email send, deletion, prod deploy).",
    inputSchema: {
      type: "object",
      required: ["action", "summary"],
      properties: {
        action: { type: "string", description: "Action identifier (e.g. confirm_booking, checkout, send_email, deploy_prod)" },
        summary: { type: "string", description: "Plain-language summary of what will happen if approved" },
        agent: { type: "string" },
        origin: { type: "string" },
        risk_level: { type: "string", enum: ["medium", "high", "critical"] },
        bound_params: { type: "object", description: "Optional structured parameters (e.g. amount, recipient) cryptographically bound to this approval" },
        idempotency_key: { type: "string", description: "Optional 1-128 char idempotency key to prevent duplicate approvals/executions after network timeouts" },
        tab_url: { type: "string" },
        timeout_sec: { type: "number", description: "Default 300" },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "veto_verify_execution",
    description:
      "Verify and consume a single-use human-approved ticket against exact execution action, origin, bound_params, and optional live Chrome DOM checkout total before executing an irreversible step (sidecar anti-tampering & idempotency enforcement).",
    inputSchema: {
      type: "object",
      required: ["ticket_id"],
      properties: {
        ticket_id: { type: "string", description: "Previously APPROVED ticket ID" },
        action: { type: "string", description: "Action about to be executed" },
        origin: { type: "string", description: "Target origin about to be acted upon" },
        params: { type: "object", description: "Exact parameters about to be submitted (must match bound_params digest)" },
        idempotency_key: { type: "string", description: "Optional idempotency key matching the approval ticket" },
        lease_sec: { type: "number", description: "Execution lease window in seconds (default 60)" },
        dom_total_selector: { type: "string", description: "Optional CSS selector to re-read live checkout total from the pinned Chrome tab before execution" },
        dom_total_tolerance: { type: "number", description: "Optional numeric rounding tolerance for live DOM total comparison (default 0)" },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "veto_record_outcome",
    description:
      "Record or reconcile the terminal outcome (committed, failed, unknown_outcome) of an approved execution ticket to prevent duplicate actions after timeouts and settle the spending cap ledger.",
    inputSchema: {
      type: "object",
      required: ["ticket_id", "status"],
      properties: {
        ticket_id: { type: "string", description: "Approval ticket ID" },
        status: { type: "string", enum: ["committed", "failed", "unknown_outcome"] },
        idempotency_key: { type: "string" },
        external_ref: { type: "string", description: "Optional external order/transaction ID for reconciliation" },
        summary: { type: "string", description: "Optional sanitized outcome summary" },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "veto_request_takeover",
    description:
      "Open a scoped Live Touch Takeover mirror of the target Chrome tab on the user's phone so they can solve a CAPTCHA, Passkey prompt, or ambiguous UI pick and tap Hand Back to Agent.",
    inputSchema: {
      type: "object",
      required: ["reason"],
      properties: {
        reason: { type: "string", description: "Why human touch takeover is needed" },
        agent: { type: "string" },
        tab_url: { type: "string" },
        max_duration_sec: { type: "number", description: "Default 180" },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "veto_status",
    description:
      "Inspect OpenVeto Hub health, connected Chrome CDP tabs, and active sanitized handoff tickets (never returns secrets).",
    inputSchema: {
      type: "object",
      properties: {},
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
]);

export function normalizeMcpToolName(name) {
  if (typeof name !== "string") return "";
  return name.startsWith("tiara_") ? `veto_${name.slice("tiara_".length)}` : name;
}

export async function handleMcpJsonRpc(
  msg,
  { executeTool, serverVersion = "1.1.0", toolContext = null } = {},
) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
    return {
      isNotification: false,
      response: {
        jsonrpc: "2.0",
        id: msg?.id ?? null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      },
    };
  }

  const { id, method, params } = msg;
  const isNotification = id === undefined || id === null;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return { isNotification: true, response: null };
  }

  if (method === "initialize") {
    return {
      isNotification,
      response: isNotification
        ? null
        : {
            jsonrpc: "2.0",
            id,
            result: {
              protocolVersion: params?.protocolVersion || "2025-06-18",
              capabilities: { tools: {} },
              serverInfo: {
                name: "openveto",
                version: serverVersion,
              },
            },
          },
    };
  }

  if (method === "ping") {
    return { isNotification, response: isNotification ? null : { jsonrpc: "2.0", id, result: {} } };
  }

  if (method === "tools/list") {
    return {
      isNotification,
      response: isNotification ? null : { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } },
    };
  }

  if (method === "tools/call") {
    const rawToolName = params?.name;
    const toolName = normalizeMcpToolName(rawToolName);
    const toolArgs = params?.arguments ?? {};
    const known = MCP_TOOLS.some((t) => t.name === toolName);
    if (!known) {
      return {
        isNotification,
        response: isNotification
          ? null
          : {
              jsonrpc: "2.0",
              id,
              error: { code: -32602, message: `Unknown tool: ${rawToolName}` },
            },
      };
    }

    try {
      const result = toolContext
        ? await executeTool(toolName, toolArgs, toolContext)
        : await executeTool(toolName, toolArgs);
      return {
        isNotification,
        response: isNotification
          ? null
          : {
              jsonrpc: "2.0",
              id,
              result: {
                content: [{ type: "text", text: JSON.stringify(result) }],
                isError: false,
              },
            },
      };
    } catch (err) {
      return {
        isNotification,
        response: isNotification
          ? null
          : {
              jsonrpc: "2.0",
              id,
              result: {
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      error: err?.message || "Tool execution failed",
                      code: err?.code || "TOOL_ERROR",
                    }),
                  },
                ],
                isError: true,
              },
            },
      };
    }
  }

  return {
    isNotification,
    response: isNotification
      ? null
      : {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Method not found: ${method}` },
        },
  };
}

export function createMcpBridge({
  executeTool,
  input = process.stdin,
  output = process.stdout,
  serverVersion = "1.1.0",
} = {}) {
  if (typeof executeTool !== "function") {
    throw new Error("createMcpBridge requires an executeTool(name, args) function.");
  }

  let buffer = "";
  let stopped = false;
  let clientCapabilities = {};
  let nextServerReqId = 1;
  const pendingServerRequests = new Map();
  const decoder = new StringDecoder("utf8");

  function send(msg) {
    if (stopped || output.writableEnded) return;
    output.write(`${JSON.stringify(msg)}\n`);
  }

  function sendNotification(method, params = {}) {
    send({ jsonrpc: "2.0", method, params });
  }

  function sendServerRequest(method, params = {}, { timeoutMs = 120_000 } = {}) {
    return new Promise((resolve, reject) => {
      if (stopped || output.writableEnded) {
        reject(new Error("MCP stdio bridge is stopped."));
        return;
      }
      const reqId = `tiara-srv-${nextServerReqId++}`;
      const timer = setTimeout(() => {
        pendingServerRequests.delete(reqId);
        reject(new Error(`Server-initiated MCP request "${method}" timed out.`));
      }, Math.max(100, Number(timeoutMs) || 120_000));
      timer.unref?.();
      pendingServerRequests.set(reqId, { resolve, reject, timer });
      send({ jsonrpc: "2.0", id: reqId, method, params });
    });
  }

  function supportsUrlElicitation() {
    return Boolean(clientCapabilities?.elicitation?.url);
  }

  const toolContext = {
    get clientCapabilities() {
      return structuredClone(clientCapabilities);
    },
    get supportsUrlElicitation() {
      return supportsUrlElicitation();
    },
    requestUrlElicitation: async ({ elicitationId, url, message, timeoutMs = 120_000 }) => {
      const reqId = `tiara-elicit-${nextServerReqId++}`;
      const frame = buildUrlElicitationRequest({ id: reqId, elicitationId, url, message });
      return new Promise((resolve, reject) => {
        if (stopped || output.writableEnded) {
          reject(new Error("MCP stdio bridge is stopped."));
          return;
        }
        const timer = setTimeout(() => {
          pendingServerRequests.delete(reqId);
          reject(new Error("Client URL elicitation timed out."));
        }, Math.max(100, Number(timeoutMs) || 120_000));
        timer.unref?.();
        pendingServerRequests.set(reqId, { resolve, reject, timer });
        send(frame);
      });
    },
    sendElicitationComplete: (elicitationId) => {
      send(buildElicitationCompleteNotification(elicitationId));
    },
  };

  async function handleMessage(msg) {
    if (
      msg &&
      typeof msg === "object" &&
      !msg.method &&
      msg.id !== undefined &&
      msg.id !== null &&
      (Object.hasOwn(msg, "result") || Object.hasOwn(msg, "error"))
    ) {
      const pending = pendingServerRequests.get(msg.id);
      if (pending) {
        clearTimeout(pending.timer);
        pendingServerRequests.delete(msg.id);
        if (msg.error) {
          const err = new Error(msg.error.message || "Client JSON-RPC error");
          err.code = msg.error.code;
          pending.reject(err);
        } else {
          pending.resolve(msg.result);
        }
      }
      return;
    }

    if (msg && typeof msg === "object" && msg.method === "initialize") {
      clientCapabilities =
        msg.params?.capabilities && typeof msg.params.capabilities === "object"
          ? structuredClone(msg.params.capabilities)
          : {};
    }

    const { response } = await handleMcpJsonRpc(msg, {
      executeTool,
      serverVersion,
      toolContext,
    });
    if (response) send(response);
  }

  function onData(chunk) {
    buffer += Buffer.isBuffer(chunk) ? decoder.write(chunk) : String(chunk ?? "");
    if (Buffer.byteLength(buffer, "utf8") > MAX_STDIO_LINE_BYTES && !buffer.includes("\n")) {
      buffer = "";
      send({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request: line exceeds 1 MB cap" },
      });
      return;
    }
    let nlIdx;
    while ((nlIdx = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, nlIdx).trim();
      buffer = buffer.slice(nlIdx + 1);
      if (!line) continue;
      if (Buffer.byteLength(line, "utf8") > MAX_STDIO_LINE_BYTES) {
        send({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Invalid Request: line exceeds 1 MB cap" },
        });
        continue;
      }
      let parsed;
      try {
        parsed = JSON.parse(line);
      } catch {
        send({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: invalid JSON" },
        });
        continue;
      }
      void handleMessage(parsed);
    }
  }

  return {
    start() {
      input.on("data", onData);
      input.resume?.();
    },
    stop() {
      stopped = true;
      input.off("data", onData);
      for (const [, pending] of pendingServerRequests) {
        clearTimeout(pending.timer);
        pending.reject(new Error("MCP stdio bridge stopped."));
      }
      pendingServerRequests.clear();
    },
    getClientCapabilities() {
      return structuredClone(clientCapabilities);
    },
    supportsUrlElicitation,
    sendNotification,
    sendServerRequest,
  };
}
