import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { showDetachedOfflineFirewallDialog } from "../../channels/desktop-hitl/index.mjs";
import { DEFAULT_POLICY_PATH, parsePolicyFile } from "../core/policy.mjs";
import { formatFirewallAlertBanner, inspectAgentAction } from "./index.mjs";
import { formatOutputFirewallBanner, inspectToolOutput } from "./egress.mjs";
import { appendPrivacyEvents, observePreTool, observeToolOutput } from "./privacy.mjs";

export const SUPPORTED_HOOK_AGENTS = Object.freeze([
  "antigravity",
  "claude-code",
  "codex",
  "gemini-cli",
  "cursor",
  "windsurf",
  "vscode",
  "cline",
  "openclaw",
]);

/**
 * Normalizes agent aliases (e.g. "copilot" -> "vscode", "claude" -> "claude-code").
 */
export function canonicalizeHookAgent(agent) {
  const key = String(agent || "").trim().toLowerCase();
  if (key === "copilot" || key === "github-copilot" || key === "vscode-copilot") return "vscode";
  if (key === "claude") return "claude-code";
  if (key === "gemini") return "gemini-cli";
  if (key === "cascade") return "windsurf";
  if (key === "agy") return "antigravity";
  return key;
}

function readStdin() {
  return new Promise((resolve, reject) => {
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => {
      data += chunk;
    });
    process.stdin.on("end", () => resolve(data));
    process.stdin.on("error", reject);
  });
}

export function resolveHubConfig() {
  let hubUrl = process.env.OPENTIARA_HUB_URL || "";
  let token = process.env.OPENTIARA_TOKEN || process.env.OPENTIARA_HUB_TOKEN || "";

  if (!hubUrl || !token) {
    const runtimePath =
      process.env.OPENTIARA_RUNTIME_PATH || path.join(os.homedir(), ".opentiara/runtime.json");
    if (fs.existsSync(runtimePath)) {
      try {
        const info = JSON.parse(fs.readFileSync(runtimePath, "utf8"));
        hubUrl = hubUrl || info.baseUrl || "";
        token = token || info.token || "";
      } catch {
        // ignore unreadable runtime file
      }
    }
  }

  return {
    hubUrl: hubUrl.replace(/\/+$/, ""),
    token,
  };
}

function loadHookPolicy() {
  try {
    const policyPath = process.env.OPENTIARA_POLICY_PATH || DEFAULT_POLICY_PATH;
    return parsePolicyFile(policyPath);
  } catch {
    return null;
  }
}

function notifyOfflineDesktopBlock(agent, result) {
  showDetachedOfflineFirewallDialog(agent, result);
}

async function reportFirewallEventToHub({ hubUrl, token, agent, toolName, result }) {
  if (!hubUrl || !token) return false;
  try {
    const res = await fetch(`${hubUrl}/api/firewall/events`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        agent,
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
      signal: AbortSignal.timeout(400),
    });
    return Boolean(res && res.ok);
  } catch {
    // best-effort telemetry; never block or fail on Hub unavailability
    return false;
  }
}

async function reportEgressEventToHub({ hubUrl, token, agent, toolName, scan }) {
  if (!hubUrl || !token) return;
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
  try {
    await fetch(`${hubUrl}/api/firewall/events`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        agent,
        toolName,
        decision: "block",
        severity: "critical",
        category,
        ruleId: primaryRule,
        reason: reasonParts.join(" | "),
        targetSummary: `${toolName} output (${scan.bytesRedacted} B redacted)`,
        attribution: {
          sourceType: "output",
          label: `${agent}:${toolName || "output"}`,
          file: null,
          line: null,
          snippet: null,
          server: null,
          tool: toolName || null,
        },
        latencyMs: scan.latencyMs,
      }),
      signal: AbortSignal.timeout(400),
    });
  } catch {
    // best-effort telemetry
  }
}

async function requestHubApproval({ hubUrl, token, agent, toolName, result }) {
  if (!hubUrl || !token) {
    return {
      approved: false,
      reason:
        "Destructive action requires phone approval, but OpenTiara Hub is offline. Start `npx opentiara start` first.",
    };
  }
  try {
    const res = await fetch(`${hubUrl}/api/handoffs`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        kind: "approval",
        agent: `${agent}-hook`,
        action: result.category || toolName || "p0_irreversible_action",
        summary: `${agent} (${toolName}) [${result.ruleId}]: ${result.targetSummary || result.reason}`,
        origin: `local://${agent}`,
        risk_level: result.severity === "critical" ? "critical" : "high",
        wait: true,
        timeout_sec: Number(process.env.OPENTIARA_HOOK_TIMEOUT_SEC || 180),
      }),
    });
    if (!res.ok) {
      return { approved: false, reason: `OpenTiara Hub returned HTTP ${res.status}.` };
    }
    const data = await res.json();
    if (data?.result?.decision === "approved") {
      return { approved: true, reason: "Approved on Pocket Inbox." };
    }
    return {
      approved: false,
      reason: `Blocked by human on Pocket Inbox (decision=${data?.result?.decision || "rejected"}).`,
    };
  } catch (err) {
    return {
      approved: false,
      reason: `Could not reach OpenTiara Hub (${err?.message || "error"}).`,
    };
  }
}

/**
 * Normalizes hook stdin JSON payloads across all supported AI coding/agent platforms
 * into a single canonical structure for the OpenTiara firewall engine.
 */
export function normalizeHookEvent(agent, rawEvent, { eventHint = "pre" } = {}) {
  const canonicalAgent = canonicalizeHookAgent(agent);
  const raw = rawEvent && typeof rawEvent === "object" ? rawEvent : {};
  const hint = String(eventHint || "pre").toLowerCase();

  if (canonicalAgent === "antigravity") {
    const evName = String(raw.hookEventName || "");
    const phase = hint === "post" || evName === "PostToolUse" ? "post" : "pre";
    const toolCall = raw.toolCall && typeof raw.toolCall === "object" ? raw.toolCall : {};
    let toolName = String(toolCall.name || raw.tool_name || raw.toolName || "");
    let toolInput = toolCall.args ?? raw.tool_input ?? raw.toolInput ?? {};
    let mcpServer = "";
    if (toolName === "call_mcp_tool" && toolInput && typeof toolInput === "object") {
      mcpServer = String(toolInput.ServerName || "");
      toolName = String(toolInput.ToolName || "call_mcp_tool");
      toolInput = toolInput.Arguments ?? toolInput;
    }
    return {
      agent: "antigravity",
      phase,
      toolName,
      toolInput,
      toolOutput: raw.toolResult ?? raw.result ?? raw.output ?? "",
      cwd: String(raw.cwd || raw.workspacePaths?.[0] || process.cwd()),
      transcriptPath: String(raw.transcriptPath || raw.transcript_path || ""),
      mcpServer,
    };
  }

  if (canonicalAgent === "gemini-cli") {
    const evName = String(raw.hook_event_name || raw.hookEventName || "");
    const phase = hint === "post" || evName === "AfterTool" ? "post" : "pre";
    return {
      agent: "gemini-cli",
      phase,
      toolName: String(raw.tool_name || raw.toolName || ""),
      toolInput: raw.tool_input ?? raw.toolInput ?? {},
      toolOutput: raw.tool_response ?? raw.tool_output ?? raw.output ?? "",
      cwd: String(raw.cwd || process.cwd()),
      transcriptPath: String(raw.transcript_path || raw.transcriptPath || ""),
      mcpServer: String(raw.mcp_server || ""),
    };
  }

  if (canonicalAgent === "codex") {
    const evName = String(raw.hook_event_name || raw.hookEventName || "");
    const phase = hint === "post" || evName === "PostToolUse" ? "post" : "pre";
    return {
      agent: "codex",
      phase,
      toolName: String(raw.tool_name || raw.toolName || "Bash"),
      toolInput: raw.tool_input ?? raw.toolInput ?? {},
      toolOutput: raw.tool_response ?? raw.tool_output ?? raw.output ?? "",
      cwd: String(raw.cwd || process.cwd()),
      transcriptPath: String(raw.transcript_path || raw.transcriptPath || ""),
      mcpServer: String(raw.mcp_server || ""),
    };
  }

  if (canonicalAgent === "cursor") {
    const evName = String(raw.hook_event_name || raw.hookEventName || hint || "");
    const phase = hint === "post" || evName.startsWith("after") || evName === "postToolUse" ? "post" : "pre";
    const cwd = String(raw.cwd || raw.workspace_roots?.[0] || process.cwd());
    const transcriptPath = String(raw.transcript_path || raw.transcriptPath || "");

    if (evName === "beforeShellExecution" || (typeof raw.command === "string" && !raw.tool_name && !raw.toolName)) {
      return {
        agent: "cursor",
        phase,
        toolName: "bash",
        toolInput: { command: String(raw.command || "") },
        toolOutput: "",
        cwd,
        transcriptPath,
        mcpServer: "",
      };
    }
    if (evName === "beforeReadFile" || (typeof raw.file_path === "string" && !raw.tool_name && !raw.toolName)) {
      return {
        agent: "cursor",
        phase,
        toolName: "read_file",
        toolInput: { file_path: String(raw.file_path || "") },
        toolOutput: typeof raw.content === "string" ? raw.content : "",
        cwd,
        transcriptPath,
        mcpServer: "",
      };
    }
    if (evName === "beforeMCPExecution") {
      return {
        agent: "cursor",
        phase,
        toolName: String(raw.tool_name || raw.toolName || "mcp"),
        toolInput: raw.tool_input ?? raw.toolInput ?? raw,
        toolOutput: "",
        cwd,
        transcriptPath,
        mcpServer: String(raw.server || raw.mcp_server || ""),
      };
    }
    return {
      agent: "cursor",
      phase,
      toolName: String(raw.tool_name || raw.toolName || ""),
      toolInput: raw.tool_input ?? raw.toolInput ?? {},
      toolOutput: raw.tool_output ?? raw.tool_response ?? "",
      cwd,
      transcriptPath,
      mcpServer: String(raw.server || ""),
    };
  }

  if (canonicalAgent === "windsurf") {
    const ev = String(raw.event || raw.agent_action_name || hint || "");
    const info = raw.tool_info && typeof raw.tool_info === "object" ? raw.tool_info : raw;
    const phase = hint === "post" || ev.startsWith("post_") ? "post" : "pre";
    const cwd = String(info.cwd || raw.cwd || process.cwd());

    if (ev === "pre_run_command" || typeof info.command_line === "string" || typeof raw.command_line === "string") {
      return {
        agent: "windsurf",
        phase,
        toolName: "run_command",
        toolInput: { command: String(info.command_line || raw.command_line || "") },
        toolOutput: "",
        cwd,
        transcriptPath: String(raw.transcript_path || ""),
        mcpServer: "",
      };
    }
    if (ev === "pre_read_code") {
      return {
        agent: "windsurf",
        phase,
        toolName: "read_file",
        toolInput: { file_path: String(info.file_path || raw.file_path || "") },
        toolOutput: "",
        cwd,
        transcriptPath: String(raw.transcript_path || ""),
        mcpServer: "",
      };
    }
    if (ev === "pre_write_code") {
      return {
        agent: "windsurf",
        phase,
        toolName: "write_file",
        toolInput: { file_path: String(info.file_path || raw.file_path || "") },
        toolOutput: "",
        cwd,
        transcriptPath: String(raw.transcript_path || ""),
        mcpServer: "",
      };
    }
    if (ev === "pre_mcp_tool_use" || info.mcp_server_name || info.mcp_tool_name) {
      return {
        agent: "windsurf",
        phase,
        toolName: String(info.mcp_tool_name || "mcp"),
        toolInput: info.mcp_tool_arguments ?? info,
        toolOutput: "",
        cwd,
        transcriptPath: String(raw.transcript_path || ""),
        mcpServer: String(info.mcp_server_name || ""),
      };
    }
    return {
      agent: "windsurf",
      phase,
      toolName: String(info.tool_name || raw.tool_name || ev || ""),
      toolInput: info,
      toolOutput: "",
      cwd,
      transcriptPath: String(raw.transcript_path || ""),
      mcpServer: "",
    };
  }

  if (canonicalAgent === "vscode") {
    const evName = String(raw.hookEventName || raw.hook_event_name || "");
    const phase = hint === "post" || evName === "postToolUse" ? "post" : "pre";
    const toolResult = raw.toolResult;
    const toolOutput =
      toolResult && typeof toolResult === "object"
        ? (toolResult.output ?? toolResult)
        : (toolResult ?? raw.tool_response ?? raw.output ?? "");
    return {
      agent: "vscode",
      phase,
      toolName: String(raw.toolName || raw.tool_name || ""),
      toolInput: raw.toolInput ?? raw.tool_input ?? {},
      toolOutput,
      cwd: String(raw.cwd || process.cwd()),
      transcriptPath: String(raw.transcriptPath || raw.transcript_path || ""),
      mcpServer: String(raw.mcpServer || ""),
    };
  }

  if (canonicalAgent === "cline") {
    const phase = hint === "post" || Boolean(raw.postToolUse) ? "post" : "pre";
    const obj =
      (phase === "post" ? raw.postToolUse : raw.preToolUse) ||
      raw.preToolUse ||
      raw.postToolUse ||
      raw;
    return {
      agent: "cline",
      phase,
      toolName: String(obj.toolName || raw.toolName || raw.tool_name || ""),
      toolInput: obj.parameters ?? raw.parameters ?? raw.toolInput ?? raw.tool_input ?? {},
      toolOutput: obj.result ?? raw.result ?? raw.output ?? "",
      cwd: String(raw.cwd || obj.cwd || process.cwd()),
      transcriptPath: String(raw.transcriptPath || raw.transcript_path || ""),
      mcpServer: String(obj.mcpServer || raw.mcpServer || ""),
    };
  }

  // Default / claude-code
  const evName = String(raw.hook_event_name || raw.hookEventName || "");
  const phase = hint === "post" || evName === "PostToolUse" ? "post" : "pre";
  return {
    agent: canonicalAgent || "claude-code",
    phase,
    toolName: String(raw.tool_name || raw.toolName || ""),
    toolInput: raw.tool_input ?? raw.toolInput ?? {},
    toolOutput: raw.tool_response ?? raw.tool_output ?? raw.output ?? "",
    cwd: String(raw.cwd || process.cwd()),
    transcriptPath: String(raw.transcript_path || raw.transcriptPath || ""),
    mcpServer: String(raw.mcp_server || ""),
  };
}

/**
 * Formats a concise single-line block reason shown directly inside agent UIs.
 */
export function formatBlockReason(result) {
  const latency =
    typeof result?.latencyMs === "number" ? `${result.latencyMs.toFixed(2)}ms` : "<0.1ms";
  const source = result?.attribution?.label || "unknown";
  return `🛡️ [OPENTIARA FIREWALL BLOCKED] ${result?.ruleId || "FW"} (${latency}) — ${result?.reason || "Blocked by firewall policy"} | Source: ${source}`;
}

/**
 * Formats the exact wire-contract response (`exitCode`, `stdoutJson`, `stderrText`)
 * required by each agent platform's official lifecycle hook specification.
 */
export function formatHookResponse(
  agent,
  phase,
  { allowed = true, reason = "", banner = "", scan = null } = {},
) {
  const canonicalAgent = canonicalizeHookAgent(agent);

  if (canonicalAgent === "antigravity") {
    if (phase === "post") {
      return { exitCode: 0, stdoutJson: {}, stderrText: banner || "" };
    }
    if (allowed) {
      return { exitCode: 0, stdoutJson: { decision: "allow" }, stderrText: "" };
    }
    return {
      exitCode: 0,
      stdoutJson: { decision: "deny", reason: reason || "Blocked by OpenTiara Firewall" },
      stderrText: banner || reason,
    };
  }

  if (canonicalAgent === "gemini-cli") {
    if (phase === "post") {
      if (allowed) return { exitCode: 0, stdoutJson: {}, stderrText: "" };
      return {
        exitCode: 0,
        stdoutJson: {
          decision: "block",
          reason: reason || "Blocked by OpenTiara Output DLP",
          systemMessage: reason || "Blocked by OpenTiara Output DLP",
        },
        stderrText: banner || reason,
      };
    }
    if (allowed) {
      return { exitCode: 0, stdoutJson: {}, stderrText: "" };
    }
    return {
      exitCode: 0,
      stdoutJson: {
        decision: "deny",
        reason: reason || "Blocked by OpenTiara Firewall",
        systemMessage: reason || "Blocked by OpenTiara Firewall",
      },
      stderrText: banner || reason,
    };
  }

  if (canonicalAgent === "codex") {
    if (phase === "post") {
      return { exitCode: 0, stdoutJson: {}, stderrText: banner || "" };
    }
    if (allowed) {
      return { exitCode: 0, stdoutJson: {}, stderrText: "" };
    }
    return {
      exitCode: 0,
      stdoutJson: { decision: "block", reason: reason || "Blocked by OpenTiara Firewall" },
      stderrText: banner || reason,
    };
  }

  if (canonicalAgent === "cursor") {
    if (allowed) {
      return { exitCode: 0, stdoutJson: { permission: "allow" }, stderrText: "" };
    }
    const msg = reason || "Blocked by OpenTiara Firewall";
    return {
      exitCode: 0,
      stdoutJson: { permission: "deny", user_message: msg, agent_message: msg },
      stderrText: banner || msg,
    };
  }

  if (canonicalAgent === "windsurf") {
    if (allowed) {
      return { exitCode: 0, stdoutJson: null, stderrText: "" };
    }
    return { exitCode: 2, stdoutJson: null, stderrText: banner || reason };
  }

  if (canonicalAgent === "vscode") {
    if (phase === "post") {
      return { exitCode: 0, stdoutJson: {}, stderrText: banner || "" };
    }
    if (allowed) {
      return { exitCode: 0, stdoutJson: { permissionDecision: "allow" }, stderrText: "" };
    }
    return {
      exitCode: 0,
      stdoutJson: {
        permissionDecision: "deny",
        permissionDecisionReason: reason || "Blocked by OpenTiara Firewall",
      },
      stderrText: banner || reason,
    };
  }

  if (canonicalAgent === "cline") {
    if (phase === "post") {
      return { exitCode: 0, stdoutJson: { cancel: false }, stderrText: banner || "" };
    }
    if (allowed) {
      return { exitCode: 0, stdoutJson: { cancel: false }, stderrText: "" };
    }
    return {
      exitCode: 0,
      stdoutJson: {
        cancel: true,
        errorMessage: reason || "Blocked by OpenTiara Firewall",
      },
      stderrText: banner || reason,
    };
  }

  // claude-code fallback
  if (phase === "post") {
    if (allowed) return { exitCode: 0, stdoutJson: null, stderrText: "" };
    return {
      exitCode: 0,
      stdoutJson: {
        decision: "block",
        reason: reason || "Blocked by OpenTiara Output Firewall",
        hookSpecificOutput: {
          hookEventName: "PostToolUse",
          additionalContext:
            typeof scan?.sanitizedOutput === "string"
              ? scan.sanitizedOutput.slice(0, 8000)
              : JSON.stringify(scan?.sanitizedOutput ?? "").slice(0, 8000),
        },
      },
      stderrText: banner || reason,
    };
  }
  if (allowed) {
    return { exitCode: 0, stdoutJson: null, stderrText: "" };
  }
  return { exitCode: 2, stdoutJson: null, stderrText: banner || reason };
}

/**
 * Evaluates a normalized hook payload against OpenTiara's bidirectional firewall engine.
 */
export async function evaluateUniversalHook({
  agent,
  eventHint = "pre",
  rawEvent,
  policy = null,
  hubConfig = null,
  colorStderr = false,
  notifyDesktopFn = notifyOfflineDesktopBlock,
  reportHubFn = reportFirewallEventToHub,
  reportEgressFn = reportEgressEventToHub,
  requestApprovalFn = requestHubApproval,
} = {}) {
  const norm = normalizeHookEvent(agent, rawEvent, { eventHint });
  const resolvedHub = hubConfig || resolveHubConfig();

  if (norm.phase === "post") {
    const scan = inspectToolOutput({
      agent: norm.agent,
      toolName: norm.toolName,
      output: norm.toolOutput,
      policy,
    });
    // Phase 1 Privacy Receipt: observe personal data in tool output (never blocks).
    try {
      const privacy = observeToolOutput({
        agent: norm.agent,
        toolName: norm.toolName,
        toolInput: norm.toolInput,
        output: norm.toolOutput,
        cwd: norm.cwd,
        transcriptPath: norm.transcriptPath,
        mcpServer: norm.mcpServer,
        policy,
      });
      if (privacy.events.length > 0) appendPrivacyEvents(privacy.events);
    } catch {
      // observation must never break the hook
    }
    if (scan.clean) {
      return {
        normalized: norm,
        scan,
        response: formatHookResponse(norm.agent, "post", { allowed: true }),
      };
    }

    const banner = formatOutputFirewallBanner(scan, { color: colorStderr });
    const reasons = [];
    if (scan.secretCount > 0) {
      reasons.push(
        `Redacted ${scan.secretCount} secret(s) (${scan.secretsRedacted.map((s) => s.type).join(", ")}) from ${norm.toolName || "tool"} output.`,
      );
    }
    if (scan.injectionDetected) {
      reasons.push(
        `Detected indirect prompt injection (${scan.injectionFindings.map((f) => f.ruleId).join(", ")}) inside ${norm.toolName || "tool"} output.`,
      );
    }
    const reason = `[OpenTiara Output Firewall] ${reasons.join(" ")}`;
    await reportEgressFn({
      hubUrl: resolvedHub.hubUrl,
      token: resolvedHub.token,
      agent: norm.agent,
      toolName: norm.toolName,
      scan,
    });
    return {
      normalized: norm,
      scan,
      response: formatHookResponse(norm.agent, "post", {
        allowed: false,
        reason,
        banner,
        scan,
      }),
    };
  }

  // Phase 1 Privacy Receipt: observe personal data the agent is about to read/share/save (never blocks).
  try {
    const privacy = observePreTool({
      agent: norm.agent,
      toolName: norm.toolName,
      toolInput: norm.toolInput,
      cwd: norm.cwd,
      transcriptPath: norm.transcriptPath,
      mcpServer: norm.mcpServer,
      policy,
    });
    if (privacy.events.length > 0) appendPrivacyEvents(privacy.events);
  } catch {
    // observation must never break the hook
  }

  // Pre-tool firewall inspection (<1ms)
  const fw = inspectAgentAction({
    agent: norm.agent,
    toolName: norm.toolName,
    toolInput: norm.toolInput,
    cwd: norm.cwd,
    transcriptPath: norm.transcriptPath,
    mcpServer: norm.mcpServer,
    policy,
  });

  if (fw.decision === "allow") {
    return {
      normalized: norm,
      firewallResult: fw,
      response: formatHookResponse(norm.agent, "pre", { allowed: true }),
    };
  }

  const banner = formatFirewallAlertBanner(fw, { color: colorStderr });
  const reason = formatBlockReason(fw);

  if (fw.decision === "block") {
    const reportedToHub = await reportHubFn({
      hubUrl: resolvedHub.hubUrl,
      token: resolvedHub.token,
      agent: norm.agent,
      toolName: norm.toolName,
      result: fw,
    });
    if (!reportedToHub && policy?.firewall?.notify_desktop !== false) {
      notifyDesktopFn(norm.agent, fw);
    }
    return {
      normalized: norm,
      firewallResult: fw,
      response: formatHookResponse(norm.agent, "pre", {
        allowed: false,
        reason,
        banner,
      }),
    };
  }

  // Escalation (destructive CLI or HHP irreversible action): route to Pocket Inbox Hub (fail-closed)
  const approval = await requestApprovalFn({
    hubUrl: resolvedHub.hubUrl,
    token: resolvedHub.token,
    agent: norm.agent,
    toolName: norm.toolName,
    result: fw,
  });

  if (approval.approved) {
    return {
      normalized: norm,
      firewallResult: fw,
      response: formatHookResponse(norm.agent, "pre", { allowed: true }),
    };
  }

  const escalatedReason = `${reason} (${approval.reason})`;
  await reportHubFn({
    hubUrl: resolvedHub.hubUrl,
    token: resolvedHub.token,
    agent: norm.agent,
    toolName: norm.toolName,
    result: fw,
  });
  return {
    normalized: norm,
    firewallResult: fw,
    response: formatHookResponse(norm.agent, "pre", {
      allowed: false,
      reason: escalatedReason,
      banner: `${banner}\n[opentiara-hook] ${approval.reason}`,
    }),
  };
}

/**
 * CLI runner invoked by `integrations/universal/hook.mjs` and `opentiara hook <agent>`.
 */
export async function runUniversalHookCli({ agent = "antigravity", eventHint = "pre" } = {}) {
  const canonicalAgent = canonicalizeHookAgent(agent);
  const raw = (await readStdin()).trim();
  if (!raw) {
    const resp = formatHookResponse(canonicalAgent, eventHint === "post" ? "post" : "pre", {
      allowed: true,
    });
    if (resp.stdoutJson !== null) {
      process.stdout.write(`${JSON.stringify(resp.stdoutJson)}\n`);
    }
    process.exit(resp.exitCode);
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    const phase = eventHint === "post" ? "post" : "pre";
    const resp = formatHookResponse(canonicalAgent, phase, {
      allowed: phase === "post",
      reason: "[opentiara-hook] BLOCKED (fail-closed): Malformed JSON tool payload on stdin.",
      banner: "[opentiara-hook] BLOCKED (fail-closed): Malformed JSON tool payload on stdin.",
    });
    if (resp.stderrText) process.stderr.write(`${resp.stderrText}\n`);
    if (resp.stdoutJson !== null) {
      process.stdout.write(`${JSON.stringify(resp.stdoutJson)}\n`);
    }
    process.exit(resp.exitCode);
  }

  const policy = loadHookPolicy();
  const { response } = await evaluateUniversalHook({
    agent: canonicalAgent,
    eventHint,
    rawEvent: parsed,
    policy,
    colorStderr: Boolean(process.stderr.isTTY),
  });

  if (response.stderrText) {
    process.stderr.write(`${response.stderrText}\n`);
  }
  if (response.stdoutJson !== null) {
    process.stdout.write(`${JSON.stringify(response.stdoutJson)}\n`);
  }
  process.exit(response.exitCode);
}
