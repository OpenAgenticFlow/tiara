/**
 * Zero-dependency MCP stdio (newline-delimited JSON-RPC 2.0) bridge exposing
 * the Human Handoff Protocol (HHP v1.0) tools to Claude Code, browser-use,
 * DeskDive, OpenClaw, Cursor, and any MCP-compatible agent.
 *
 * CRITICAL: stdout is strictly reserved for JSON-RPC 2.0 messages.
 */

export const MCP_TOOLS = Object.freeze([
  {
    name: "tiara_request_blind_otp",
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
        timeout_sec: { type: "number", description: "Challenge TTL in seconds (default 120)" },
      },
    },
  },
  {
    name: "tiara_request_blind_fill",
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
        timeout_sec: { type: "number", description: "Default 120" },
      },
    },
  },
  {
    name: "tiara_request_approval",
    description:
      "Hard-halt execution in PAUSED_FOR_HUMAN and push an approval card (with scoped screenshot) to the user's paired phone before any irreversible action (payment, transfer, email send, deletion, prod deploy).",
    inputSchema: {
      type: "object",
      required: ["action", "summary"],
      properties: {
        action: { type: "string", description: "Action identifier (e.g. confirm_booking, checkout, send_email, deploy_prod)" },
        summary: { type: "string", description: "Plain-language summary of what will happen if approved" },
        agent: { type: "string" },
        origin: { type: "string" },
        risk_level: { type: "string", enum: ["medium", "high", "critical"] },
        tab_url: { type: "string" },
        timeout_sec: { type: "number", description: "Default 300" },
      },
    },
  },
  {
    name: "tiara_request_takeover",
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
  },
  {
    name: "tiara_status",
    description:
      "Inspect OpenTiara Hub health, connected Chrome CDP tabs, and active sanitized handoff tickets (never returns secrets).",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
]);

export async function handleMcpJsonRpc(
  msg,
  { executeTool, serverVersion = "0.4.0" } = {},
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
                name: "opentiara",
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
    const toolName = params?.name;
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
              error: { code: -32602, message: `Unknown tool: ${toolName}` },
            },
      };
    }

    try {
      const result = await executeTool(toolName, toolArgs);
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
  serverVersion = "0.4.0",
} = {}) {
  if (typeof executeTool !== "function") {
    throw new Error("createMcpBridge requires an executeTool(name, args) function.");
  }

  let buffer = "";
  let stopped = false;

  function send(msg) {
    if (stopped || output.writableEnded) return;
    output.write(`${JSON.stringify(msg)}\n`);
  }

  async function handleMessage(msg) {
    const { response } = await handleMcpJsonRpc(msg, { executeTool, serverVersion });
    if (response) send(response);
  }

  function onData(chunk) {
    buffer += chunk.toString("utf8");
    let nlIdx;
    while ((nlIdx = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, nlIdx).trim();
      buffer = buffer.slice(nlIdx + 1);
      if (!line) continue;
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
    },
  };
}
