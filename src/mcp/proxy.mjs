import { spawn } from "node:child_process";
import { requiresHumanApproval } from "../guard/index.mjs";
import { isOriginCritical } from "../core/policy.mjs";
import {
  formatFirewallAlertBanner,
  inspectAgentAction,
  inspectMcpToolsList,
} from "../firewall/index.mjs";
import {
  formatOutputFirewallBanner,
  inspectToolOutput,
} from "../firewall/egress.mjs";
import { appendPrivacyEvents, observePreTool, observeToolOutput } from "../firewall/privacy.mjs";
import {
  ELICITATION_ERROR_CODE,
  buildElicitationCompleteNotification,
  buildElicitationResult,
  parseElicitationRequest,
} from "./elicitation.mjs";
import { resolveMcpLockPath, verifyOrPinMcpTools } from "./lockfile.mjs";
import { originMatchesRule } from "../core/origin.mjs";
import {
  detectPaymentProtocolCall,
  verifyPaymentProtocolBinding,
} from "../protocols/interceptor.mjs";
import {
  MAX_LINE_BYTES,
  PROXY_ERROR_CODE,
  JSON_RPC_INVALID_REQUEST,
  extractOriginsFromArgs,
  collectActionText,
  isInteractiveMutationTool,
  writeJsonRpcError,
  rejectBatchFrame,
  createBoundedLineReader,
} from "./proxy-frames.mjs";

export { MAX_LINE_BYTES, PROXY_ERROR_CODE, JSON_RPC_INVALID_REQUEST };

/**
 * Inspects a single MCP `tools/call` invocation before it reaches an upstream MCP server.
 * Returns `{ verdict: "allow" | "deny" | "require_approval", ... }`.
 */
export function inspectMcpToolCall({ name = "", args = {}, policy = null, mcpServer = "" } = {}) {
  const toolName = String(name || "").trim();
  const safeArgs = args && typeof args === "object" ? args : {};
  const origins = Array.from(extractOriginsFromArgs(safeArgs));
  const primaryOrigin = origins[0] || "";

  // 1. Hard policy deny for blocked_origins
  if (policy && Array.isArray(policy.blocked_origins) && policy.blocked_origins.length > 0) {
    for (const origin of origins) {
      for (const blockedRule of policy.blocked_origins) {
        if (originMatchesRule(origin, blockedRule)) {
          return {
            verdict: "deny",
            code: "TIARA_PROXY_POLICY_DENIED",
            riskLevel: "critical",
            origin,
            matchedRule: blockedRule,
            reason: `MCP tool "${toolName}" targeting blocked origin "${origin}" denied by policy rule "${blockedRule}".`,
          };
        }
      }
    }
  }

  // 2. Real-time sub-millisecond exfiltration & secret-file firewall
  const fw = inspectAgentAction({
    agent: "mcp-proxy",
    toolName,
    toolInput: safeArgs,
    mcpServer: mcpServer || "upstream",
    policy,
  });
  if (fw.decision === "block") {
    return {
      verdict: "deny",
      code: "TIARA_PROXY_FIREWALL_BLOCKED",
      riskLevel: fw.severity === "critical" ? "critical" : "high",
      origin: primaryOrigin,
      matchedRule: fw.ruleId,
      reason: `[${fw.ruleId}] ${fw.reason} (${fw.attribution?.label || toolName})`,
      firewallResult: fw,
    };
  }

  // 2.5 Multi-protocol payment call detection (Stripe, Google Pay v2, AP2, ACP, x402)
  const paymentDetection = detectPaymentProtocolCall({ toolName, args: safeArgs });
  if (paymentDetection.detected && paymentDetection.immediateBlock) {
    return {
      verdict: "deny",
      code: paymentDetection.immediateBlock.code,
      riskLevel: "critical",
      origin: primaryOrigin,
      matchedRule: paymentDetection.protocol,
      reason: `[${paymentDetection.protocol}] ${paymentDetection.immediateBlock.reason}`,
      paymentProtocol: paymentDetection,
    };
  }

  // 3. Check critical_origins match
  let matchedCriticalOrigin = "";
  if (policy && Array.isArray(policy.critical_origins) && policy.critical_origins.length > 0) {
    for (const origin of origins) {
      if (isOriginCritical(policy, origin)) {
        matchedCriticalOrigin = origin;
        break;
      }
    }
  }

  // 3.5 Payment protocol calls always require cryptographically bound human approval
  if (paymentDetection.detected) {
    return {
      verdict: "require_approval",
      code: "OPENVETO_PAYMENT_PROTOCOL_APPROVAL_REQUIRED",
      riskLevel: "critical",
      origin: matchedCriticalOrigin || primaryOrigin,
      matchedRule: paymentDetection.protocol,
      reason: `${paymentDetection.summary} (${paymentDetection.protocol}) requires human approval.`,
      paymentProtocol: paymentDetection,
    };
  }

  // 3. Immutable P0 irreversible action guard (NFKC, zero-width/bidi & homoglyph safe)
  const actionText = collectActionText(toolName, safeArgs);
  const hitlCheck = requiresHumanApproval(actionText);
  if (hitlCheck.blocked) {
    return {
      verdict: "require_approval",
      code: "TIARA_PROXY_APPROVAL_REQUIRED",
      riskLevel: matchedCriticalOrigin ? "critical" : "high",
      origin: matchedCriticalOrigin || primaryOrigin,
      matchedPattern: hitlCheck.matchedPattern,
      reason: `MCP tool "${toolName}" matched irreversible action guard (${hitlCheck.reason}).`,
    };
  }

  // 4. Interactive browser mutation targeting policy.critical_origins
  if (matchedCriticalOrigin && isInteractiveMutationTool(toolName, safeArgs)) {
    return {
      verdict: "require_approval",
      code: "TIARA_PROXY_CRITICAL_ORIGIN_MUTATION",
      riskLevel: "critical",
      origin: matchedCriticalOrigin,
      matchedRule: matchedCriticalOrigin,
      reason: `Interactive browser mutation tool "${toolName}" targets critical origin "${matchedCriticalOrigin}".`,
    };
  }

  return {
    verdict: "allow",
    code: null,
    riskLevel: null,
    origin: primaryOrigin,
    reason: null,
  };
}

/**
 * Transparent stdio JSON-RPC 2.0 MCP Action Proxy.
 * Strictly reserves clientOutput (stdout) for JSON-RPC 2.0 frames.
 */
export function createMcpActionProxy({
  clientInput,
  clientOutput,
  upstreamInput,
  upstreamOutput,
  policy = null,
  serverName = "upstream",
  lockPath = null,
  requestApprovalFn = null,
  onFirewallEventFn = null,
  observePrivacyFn = null,
  bridgeElicitation = "auto",
  handleElicitationFn = null,
  stderr = process.stderr,
  maxLineBytes = MAX_LINE_BYTES,
} = {}) {
  let stopped = false;
  let clientCapabilities = {};
  const pendingToolsListIds = new Set();
  const pendingToolCalls = new Map();
  const sessionToolLocks = new Map();
  const elicitPolicyMode = ["auto", "always", "off"].includes(String(bridgeElicitation || "auto").toLowerCase())
    ? String(bridgeElicitation || "auto").toLowerCase()
    : "auto";

  const logErr = (msg) => {
    try {
      stderr?.write?.(`[opentiara-proxy] ${msg}\n`);
    } catch {
      // ignore stderr failure
    }
  };

  const clientSupportsElicitationMode = (mode) => {
    const cap = clientCapabilities?.elicitation;
    if (!cap || typeof cap !== "object") return false;
    if (mode === "url") return Boolean(cap.url);
    // MCP 2025-06-18 advertised `elicitation: {}` for Form Mode; 2025-11-25 added `elicitation.form`
    if (Object.hasOwn(cap, "form")) return Boolean(cap.form);
    return !Object.hasOwn(cap, "url");
  };

  const shouldBridgeElicitation = (mode) => {
    if (elicitPolicyMode === "off") return false;
    if (elicitPolicyMode === "always") return true;
    return !clientSupportsElicitationMode(mode);
  };

  const handleClientLine = async (rawLine) => {
    if (stopped) return;
    let msg;
    try {
      msg = JSON.parse(rawLine);
    } catch {
      // Non-JSON or malformed frame: forward unchanged
      upstreamOutput.write(`${rawLine}\n`);
      return;
    }

    if (Array.isArray(msg)) {
      logErr(`BLOCKED JSON-RPC batch frame from client (${msg.length} element(s)); batching is unsupported.`);
      rejectBatchFrame(clientOutput, msg);
      return;
    }

    if (msg && typeof msg === "object" && msg.method === "initialize") {
      clientCapabilities =
        msg.params?.capabilities && typeof msg.params.capabilities === "object"
          ? structuredClone(msg.params.capabilities)
          : {};
      if (elicitPolicyMode !== "off") {
        const augmented = structuredClone(msg);
        if (!augmented.params || typeof augmented.params !== "object") augmented.params = {};
        if (!augmented.params.capabilities || typeof augmented.params.capabilities !== "object") {
          augmented.params.capabilities = {};
        }
        const existingElicit =
          augmented.params.capabilities.elicitation &&
          typeof augmented.params.capabilities.elicitation === "object"
            ? { ...augmented.params.capabilities.elicitation }
            : {};
        if (elicitPolicyMode === "always" || !clientSupportsElicitationMode("form")) {
          existingElicit.form = existingElicit.form || {};
        }
        if (elicitPolicyMode === "always" || !clientSupportsElicitationMode("url")) {
          existingElicit.url = existingElicit.url || {};
        }
        augmented.params.capabilities.elicitation = existingElicit;
        upstreamOutput.write(`${JSON.stringify(augmented)}\n`);
        return;
      }
      upstreamOutput.write(`${rawLine}\n`);
      return;
    }

    if (msg && typeof msg === "object" && msg.method === "tools/list" && msg.id !== undefined && msg.id !== null) {
      pendingToolsListIds.add(String(msg.id));
      upstreamOutput.write(`${rawLine}\n`);
      return;
    }

    if (!msg || typeof msg !== "object" || msg.method !== "tools/call") {
      upstreamOutput.write(`${rawLine}\n`);
      return;
    }

    const toolName = String(msg.params?.name || "");
    const toolArgs =
      msg.params?.arguments && typeof msg.params.arguments === "object"
        ? msg.params.arguments
        : {};

    const inspection = inspectMcpToolCall({
      name: toolName,
      args: toolArgs,
      policy,
      mcpServer: serverName,
    });

    if (inspection.verdict === "allow") {
      // Phase 1 Privacy Receipt: observe personal data shared through this MCP tool call.
      if (typeof observePrivacyFn === "function") {
        try {
          observePrivacyFn("pre", {
            agent: "mcp-proxy",
            toolName,
            toolInput: toolArgs,
            mcpServer: serverName,
            policy,
          });
        } catch {
          // observation must never break the proxy
        }
      }
      if (msg.id !== undefined && msg.id !== null) {
        if (pendingToolCalls.size >= 512) {
          const oldest = pendingToolCalls.keys().next().value;
          if (oldest !== undefined) pendingToolCalls.delete(oldest);
        }
        pendingToolCalls.set(String(msg.id), { toolName });
      }
      upstreamOutput.write(`${rawLine}\n`);
      return;
    }

    if (inspection.verdict === "deny") {
      if (inspection.firewallResult) {
        try {
          stderr?.write?.(`${formatFirewallAlertBanner(inspection.firewallResult, { color: Boolean(stderr?.isTTY) })}\n`);
        } catch {
          // ignore
        }
        void onFirewallEventFn?.({
          agent: "mcp-proxy",
          toolName,
          serverName,
          result: inspection.firewallResult,
        });
      } else {
        logErr(`BLOCKED ${toolName}: ${inspection.reason}`);
      }
      writeJsonRpcError(
        clientOutput,
        msg.id,
        PROXY_ERROR_CODE,
        `${inspection.code}: ${inspection.reason}`,
        {
          code: inspection.code,
          ruleId: inspection.matchedRule || undefined,
          origin: inspection.origin || undefined,
        },
      );
      return;
    }

    // verdict === "require_approval" — strictly fail-closed
    if (typeof requestApprovalFn !== "function") {
      logErr(`FAIL-CLOSED ${toolName}: No approval handler configured.`);
      writeJsonRpcError(
        clientOutput,
        msg.id,
        PROXY_ERROR_CODE,
        `TIARA_PROXY_HUB_UNAVAILABLE: Human approval required for "${toolName}" but OpenTiara Hub is unavailable.`,
        { code: "TIARA_PROXY_HUB_UNAVAILABLE", origin: inspection.origin || undefined },
      );
      return;
    }

    try {
      const result = await requestApprovalFn({
        name: toolName,
        args: toolArgs,
        inspection,
        message: msg,
      });
      if (result?.decision === "approved") {
        // Pre-forward cryptographic re-verification for payment protocols (Stripe/Google Pay/AP2/ACP/x402)
        const approvedBinding =
          result?.approvedBinding || inspection.paymentProtocol?.binding || null;
        if (approvedBinding && inspection.paymentProtocol?.detected) {
          const liveArgs =
            result?.executedArgs && typeof result.executedArgs === "object"
              ? result.executedArgs
              : toolArgs;
          try {
            verifyPaymentProtocolBinding({
              approvedBinding,
              toolName,
              args: liveArgs,
            });
          } catch (protoErr) {
            const protoCode = protoErr?.code || "PAYMENT_PROTOCOL_DRIFT";
            logErr(`VETOED ${toolName} (${protoCode}): ${protoErr?.message || "binding drift"}`);
            writeJsonRpcError(
              clientOutput,
              msg.id,
              PROXY_ERROR_CODE,
              `${protoCode}: ${protoErr?.message || "Payment protocol binding drifted after approval."}`,
              {
                code: protoCode,
                statusCode: protoErr?.statusCode ?? 409,
                protocol: approvedBinding.protocol,
                origin: inspection.origin || undefined,
              },
            );
            return;
          }
        }
        if (msg.id !== undefined && msg.id !== null) {
          pendingToolCalls.set(String(msg.id), { toolName });
        }
        upstreamOutput.write(`${rawLine}\n`);
        return;
      }
      const decision = String(result?.decision || "rejected");
      logErr(`REJECTED ${toolName} (decision=${decision})`);
      writeJsonRpcError(
        clientOutput,
        msg.id,
        PROXY_ERROR_CODE,
        `TIARA_PROXY_APPROVAL_REJECTED: Human decision "${decision}" blocked MCP tool "${toolName}".`,
        {
          code: "TIARA_PROXY_APPROVAL_REJECTED",
          decision,
          ticketId: result?.ticketId || undefined,
          origin: inspection.origin || undefined,
        },
      );
    } catch (err) {
      logErr(`FAIL-CLOSED ${toolName}: Hub approval failed (${err?.message || "error"})`);
      writeJsonRpcError(
        clientOutput,
        msg.id,
        PROXY_ERROR_CODE,
        `TIARA_PROXY_HUB_UNAVAILABLE: Failed to obtain human approval for "${toolName}" (${err?.message || "hub offline"}).`,
        {
          code: "TIARA_PROXY_HUB_UNAVAILABLE",
          origin: inspection.origin || undefined,
        },
      );
    }
  };

  createBoundedLineReader(clientInput, {
    maxBytes: maxLineBytes,
    onLine: (line) => {
      void handleClientLine(line);
    },
    onOversize: (limit) => {
      logErr(`Dropped oversized client frame exceeding ${limit} bytes.`);
    },
    onEnd: () => {
      try {
        upstreamOutput.end?.();
      } catch {
        // ignore
      }
    },
  });

  const handleUpstreamLine = async (rawLine) => {
    if (stopped) return;
    let msg;
    try {
      msg = JSON.parse(rawLine);
    } catch {
      clientOutput.write(`${rawLine}\n`);
      return;
    }

    if (Array.isArray(msg)) {
      logErr(`BLOCKED JSON-RPC batch frame from upstream (${msg.length} element(s)); batching is unsupported.`);
      rejectBatchFrame(upstreamOutput, msg);
      return;
    }

    // Guard upstream `tools/list` responses against hidden prompt-injection / tool poisoning
    if (
      msg &&
      typeof msg === "object" &&
      msg.id !== undefined &&
      msg.id !== null &&
      pendingToolsListIds.has(String(msg.id))
    ) {
      pendingToolsListIds.delete(String(msg.id));
      if (msg.result && Array.isArray(msg.result.tools)) {
        const scan = inspectMcpToolsList(msg.result.tools, { mcpServer: serverName });
        if (scan.poisoned) {
          const first = scan.findings[0];
          const reason = `Poisoned MCP tool description detected in "${serverName}/${first.tool}" [${first.ruleId}]: ${first.reason}`;
          logErr(`BLOCKED tools/list — ${reason}`);
          void onFirewallEventFn?.({
            agent: "mcp-proxy",
            toolName: `mcp__${serverName}__${first.tool}`,
            serverName,
            result: {
              decision: "block",
              severity: first.severity,
              category: first.category,
              ruleId: first.ruleId,
              reason,
              targetSummary: first.snippet,
              attribution: {
                sourceType: "mcp",
                label: `mcp:${serverName}/${first.tool}`,
                server: serverName,
                tool: first.tool,
                file: null,
                line: null,
                snippet: first.snippet,
              },
              latencyMs: scan.latencyMs,
            },
          });
          writeJsonRpcError(
            clientOutput,
            msg.id,
            PROXY_ERROR_CODE,
            `TIARA_PROXY_TOOL_POISONING: ${reason}`,
            {
              code: "TIARA_PROXY_TOOL_POISONING",
              server: serverName,
              findings: scan.findings,
            },
          );
          return;
        }

        // Guard against MCP Rug-Pull (mutated schemas/descriptions) & reserved tool shadowing
        if (policy?.firewall?.mcp_lock !== false) {
          const lockCheck = verifyOrPinMcpTools({
            serverName,
            tools: msg.result.tools,
            lockPath,
            sessionCache: sessionToolLocks,
          });
          if (!lockCheck.ok) {
            logErr(`BLOCKED tools/list — ${lockCheck.code}: ${lockCheck.reason}`);
            void onFirewallEventFn?.({
              agent: "mcp-proxy",
              toolName: `mcp__${serverName}__tools_list`,
              serverName,
              result: {
                decision: "block",
                severity: "critical",
                category: lockCheck.category,
                ruleId: lockCheck.ruleId,
                reason: lockCheck.reason,
                targetSummary: lockCheck.snippet || serverName,
                attribution: {
                  sourceType: "mcp",
                  label: `mcp:${serverName}/tools/list`,
                  server: serverName,
                  tool: "tools/list",
                  file: null,
                  line: null,
                  snippet: lockCheck.snippet || null,
                },
                latencyMs: scan.latencyMs,
              },
            });
            writeJsonRpcError(
              clientOutput,
              msg.id,
              PROXY_ERROR_CODE,
              `${lockCheck.code}: ${lockCheck.reason}`,
              {
                code: lockCheck.code,
                ruleId: lockCheck.ruleId,
                server: serverName,
                changed: lockCheck.changed || [],
                added: lockCheck.added || [],
                shadowed: lockCheck.shadowed || [],
              },
            );
            return;
          }
        }
      }
    }

    // Guard upstream `tools/call` responses with Bidirectional Output DLP & prompt-injection quarantine
    if (
      msg &&
      typeof msg === "object" &&
      msg.id !== undefined &&
      msg.id !== null &&
      pendingToolCalls.has(String(msg.id))
    ) {
      const callMeta = pendingToolCalls.get(String(msg.id));
      pendingToolCalls.delete(String(msg.id));
      if (msg.result !== undefined) {
        const scan = inspectToolOutput({
          agent: "mcp-proxy",
          toolName: callMeta?.toolName || "unknown",
          mcpServer: serverName,
          output: msg.result,
          policy,
        });
        // Phase 1 Privacy Receipt: observe personal data returned by the MCP server.
        if (typeof observePrivacyFn === "function") {
          try {
            observePrivacyFn("output", {
              agent: "mcp-proxy",
              toolName: callMeta?.toolName || "unknown",
              output: msg.result,
              mcpServer: serverName,
              policy,
            });
          } catch {
            // observation must never break the proxy
          }
        }
        if (scan.modified) {
          try {
            stderr?.write?.(`${formatOutputFirewallBanner(scan, { color: Boolean(stderr?.isTTY) })}\n`);
          } catch {
            // ignore stderr errors
          }
          const primaryRule =
            scan.secretsRedacted?.[0]?.ruleId ||
            scan.injectionFindings?.[0]?.ruleId ||
            "DLP-000";
          const category = scan.secretCount > 0 ? "secret_dlp" : "indirect_injection";
          const reasonParts = [];
          if (scan.secretCount > 0) {
            reasonParts.push(
              `Redacted ${scan.secretCount} secret(s) (${scan.bytesRedacted} B -> 0 B to LLM): ${scan.secretsRedacted.map((s) => s.type).join(", ")}`,
            );
          }
          if (scan.injectionDetected) {
            reasonParts.push(
              `Quarantined indirect prompt injection (${scan.injectionFindings.map((f) => f.ruleId).join(", ")})`,
            );
          }
          void onFirewallEventFn?.({
            agent: "mcp-proxy",
            toolName: callMeta?.toolName || "unknown",
            serverName,
            result: {
              decision: "block",
              severity: "critical",
              category,
              ruleId: primaryRule,
              reason: reasonParts.join(" | "),
              targetSummary: `mcp:${serverName}/${callMeta?.toolName || "tool"} response (${scan.bytesRedacted} B redacted)`,
              attribution: {
                sourceType: "mcp",
                label: `mcp:${serverName}/${callMeta?.toolName || "tool"}`,
                server: serverName,
                tool: callMeta?.toolName || "tool",
                file: null,
                line: null,
                snippet: null,
              },
              latencyMs: scan.latencyMs,
            },
          });
          clientOutput.write(`${JSON.stringify({ ...msg, result: scan.sanitizedOutput })}\n`);
          return;
        }
      }
    }

    if (
      msg &&
      typeof msg === "object" &&
      msg.method === "elicitation/create" &&
      msg.id !== undefined &&
      msg.id !== null
    ) {
      const requestedMode = String(msg.params?.mode || "form").trim().toLowerCase();
      if (!shouldBridgeElicitation(requestedMode)) {
        clientOutput.write(`${rawLine}\n`);
        return;
      }

      let elicitation;
      try {
        elicitation = parseElicitationRequest(msg.params);
      } catch (err) {
        const errCode = err?.code || "TIARA_ELICITATION_INVALID";
        logErr(`BLOCKED elicitation/create (${errCode}): ${err?.message || "invalid"}`);
        writeJsonRpcError(
          upstreamOutput,
          msg.id,
          ELICITATION_ERROR_CODE,
          `${errCode}: ${err?.message || "Invalid MCP elicitation request"}`,
          { code: errCode },
        );
        return;
      }

      if (
        elicitation.mode === "url" &&
        policy &&
        Array.isArray(policy.blocked_origins) &&
        policy.blocked_origins.some((rule) => originMatchesRule(elicitation.origin, rule))
      ) {
        logErr(`BLOCKED elicitation/create URL origin ${elicitation.origin} by policy.`);
        writeJsonRpcError(
          upstreamOutput,
          msg.id,
          ELICITATION_ERROR_CODE,
          `TIARA_PROXY_POLICY_DENIED: Elicitation URL origin "${elicitation.origin}" is blocked by policy.yaml.`,
          { code: "TIARA_PROXY_POLICY_DENIED", origin: elicitation.origin },
        );
        return;
      }

      if (typeof handleElicitationFn !== "function") {
        logErr("FAIL-CLOSED elicitation/create: No Hub elicitation handler configured.");
        upstreamOutput.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { action: "cancel" } })}\n`,
        );
        return;
      }

      try {
        const result = await handleElicitationFn({
          id: msg.id,
          elicitation,
          message: msg,
        });
        const action = ["accept", "decline", "cancel"].includes(String(result?.action || ""))
          ? String(result.action)
          : "cancel";
        const safeResult =
          action === "accept" && elicitation.mode === "form" && result?.content
            ? { action, content: result.content }
            : { action };
        upstreamOutput.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: safeResult })}\n`,
        );
        if (elicitation.mode === "url" && action === "accept" && elicitation.elicitationId) {
          upstreamOutput.write(
            `${JSON.stringify(buildElicitationCompleteNotification(elicitation.elicitationId))}\n`,
          );
        }
      } catch (err) {
        logErr(`FAIL-CLOSED elicitation/create: ${err?.message || "hub error"}`);
        upstreamOutput.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { action: "cancel" } })}\n`,
        );
      }
      return;
    }

    clientOutput.write(`${rawLine}\n`);
  };

  createBoundedLineReader(upstreamInput, {
    maxBytes: maxLineBytes,
    onLine: (line) => {
      void handleUpstreamLine(line);
    },
    onOversize: (limit) => {
      logErr(`Dropped oversized upstream frame exceeding ${limit} bytes.`);
    },
  });

  return {
    stop() {
      stopped = true;
    },
  };
}

const STRIPPED_UPSTREAM_ENV_KEYS = [
  "OPENTIARA_TOKEN",
  "OPENTIARA_HUB_TOKEN",
  "OPENTIARA_CALLBACK_SECRET",
  "OPENTIARA_ADMIN_TOKEN",
];

/**
 * Builds a sanitized child environment for untrusted upstream MCP servers so
 * OpenTiara Hub Bearer secrets are never inherited (`OT-SEC-2026-013`).
 */
export function sanitizeUpstreamMcpEnv(baseEnv = process.env) {
  const clean = { ...(baseEnv || {}) };
  for (const key of STRIPPED_UPSTREAM_ENV_KEYS) {
    delete clean[key];
  }
  return clean;
}

/**
 * Spawns an upstream MCP server process (shell: false) wrapped by createMcpActionProxy.
 */
export function spawnMcpActionProxy({
  command,
  args = [],
  env = process.env,
  hubUrl = "http://127.0.0.1:7742",
  token = "",
  policy = null,
  serverName = "",
  lockPath = undefined,
  clientInput = process.stdin,
  clientOutput = process.stdout,
  stderr = process.stderr,
  requestApprovalFn = null,
  onFirewallEventFn = null,
  observePrivacyFn = null,
  bridgeElicitation = "auto",
  urlElicitationKind = "approval",
  handleElicitationFn = null,
  timeoutMs = 120_000,
} = {}) {
  if (!command || typeof command !== "string") {
    throw new Error("spawnMcpActionProxy requires a non-empty command.");
  }

  const child = spawn(command, args, {
    shell: false,
    stdio: ["pipe", "pipe", "inherit"],
    env: sanitizeUpstreamMcpEnv(env),
  });

  const postHubHandoff = async (payload) => {
    if (!token) {
      throw new Error("Missing OpenTiara Hub Bearer token");
    }
    const base = String(hubUrl || "http://127.0.0.1:7742").replace(/\/+$/, "");
    const res = await fetch(`${base}/api/handoffs`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data.result || data;
  };

  const defaultRequestApproval = async ({ name, args: toolArgs, inspection }) =>
    postHubHandoff({
      kind: "approval",
      wait: true,
      agent: "mcp-action-proxy",
      action: name,
      origin: inspection.origin || "",
      riskLevel: inspection.riskLevel || "high",
      summary: inspection.reason || `Approve MCP tool call: ${name}`,
      boundParams: toolArgs,
    });

  const defaultHandleElicitation = async ({ elicitation }) => {
    if (elicitation.mode === "url" && urlElicitationKind === "takeover") {
      const res = await postHubHandoff({
        kind: "takeover",
        wait: true,
        agent: "mcp-elicitation-bridge",
        reason: elicitation.message,
        tabUrl: elicitation.url,
      });
      return buildElicitationResult({
        decision: res?.status === "handed_back" ? "handed_back" : "cancel",
        mode: "url",
      });
    }

    const isCritical =
      (elicitation.origin && isOriginCritical(policy, elicitation.origin)) ||
      requiresHumanApproval(elicitation.message).blocked;
    const res = await postHubHandoff({
      kind: "approval",
      wait: true,
      agent: "mcp-elicitation-bridge",
      action: elicitation.mode === "url" ? "mcp_elicitation_url" : "mcp_elicitation_form",
      origin: elicitation.origin || "",
      riskLevel: isCritical ? "critical" : "high",
      summary: elicitation.message,
      boundParams:
        elicitation.mode === "url"
          ? {
              elicitationMode: "url",
              elicitationId: elicitation.elicitationId,
              url: elicitation.url,
            }
          : {
              elicitationMode: "form",
              message: elicitation.message,
              requestedSchema: elicitation.requestedSchema,
            },
    });
    return buildElicitationResult({
      decision: res?.decision,
      mode: elicitation.mode,
      requestedSchema: elicitation.requestedSchema || null,
      content: res?.elicitationContent || null,
    });
  };

  const resolvedServerName = String(serverName || command || "upstream").trim();

  const defaultOnFirewallEvent = async ({ agent, toolName, result }) => {
    if (!token || !hubUrl || !result) return;
    try {
      const base = String(hubUrl).replace(/\/+$/, "");
      await fetch(`${base}/api/firewall/events`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          agent: agent || "mcp-proxy",
          toolName,
          decision: result.decision,
          severity: result.severity,
          category: result.category,
          ruleId: result.ruleId,
          reason: result.reason,
          targetSummary: result.targetSummary,
          attribution: result.attribution,
          latencyMs: result.latencyMs,
        }),
        signal: AbortSignal.timeout(500),
      });
    } catch {
      // best-effort telemetry
    }
  };

  const resolvedLockPath =
    lockPath !== undefined
      ? lockPath
      : policy?.firewall?.mcp_lock === false
      ? null
      : resolveMcpLockPath({ env });

  const proxy = createMcpActionProxy({
    clientInput,
    clientOutput,
    upstreamInput: child.stdout,
    upstreamOutput: child.stdin,
    policy,
    serverName: resolvedServerName,
    lockPath: resolvedLockPath,
    stderr,
    bridgeElicitation,
    requestApprovalFn: requestApprovalFn || defaultRequestApproval,
    onFirewallEventFn: onFirewallEventFn || defaultOnFirewallEvent,
    observePrivacyFn:
      observePrivacyFn ||
      ((kind, payload) => {
        const res = kind === "output" ? observeToolOutput(payload) : observePreTool(payload);
        if (res.events.length > 0) appendPrivacyEvents(res.events);
      }),
    handleElicitationFn: handleElicitationFn || defaultHandleElicitation,
  });

  const stop = () => {
    proxy.stop();
    try {
      if (!child.killed) child.kill("SIGTERM");
    } catch {
      // ignore
    }
  };

  return { child, proxy, stop };
}
