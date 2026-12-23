/**
 * OpenTiara Real-Time Exfiltration Firewall Plugin for OpenClaw.
 *
 * Hooks OpenClaw's `tool:pre` lifecycle event to catch indirect prompt injection,
 * rogue SKILL.md secret theft (.env, ~/.ssh, AWS keys, Chrome cookies, Keychain),
 * and outbound exfiltration in <0.1ms before any secret leaves your machine.
 *
 * Usage in OpenClaw plugin registration:
 *   import { register } from "opentiara/integrations/openclaw/opentiara-firewall-plugin.mjs";
 *   register(api);
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parsePolicyFile, DEFAULT_POLICY_PATH } from "../../src/core/policy.mjs";
import { inspectAgentAction, formatFirewallAlertBanner } from "../../src/firewall/index.mjs";
import { formatOutputFirewallBanner, inspectToolOutput } from "../../src/firewall/egress.mjs";

function resolveRuntime(explicitHubUrl = "", explicitToken = "") {
  let hubUrl = explicitHubUrl || process.env.OPENTIARA_HUB_URL || "";
  let token = explicitToken || process.env.OPENTIARA_TOKEN || process.env.OPENTIARA_HUB_TOKEN || "";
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
  return { hubUrl: hubUrl.replace(/\/+$/, ""), token };
}

async function reportEventBestEffort({ hubUrl, token, toolName, result }) {
  if (!hubUrl || !token) return;
  try {
    await fetch(`${hubUrl}/api/firewall/events`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        agent: "openclaw",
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
}

/**
 * Creates a reusable OpenClaw `tool:pre` firewall handler.
 */
export function createOpenClawFirewallPlugin({
  policy = null,
  policyPath = DEFAULT_POLICY_PATH,
  hubUrl = "",
  token = "",
  stderr = process.stderr,
  onEvent = null,
  requestApprovalFn = null,
} = {}) {
  const loadedPolicy =
    policy ||
    (() => {
      try {
        return parsePolicyFile(policyPath);
      } catch {
        return null;
      }
    })();

  async function onToolPre(event) {
    const toolName = String(event?.toolName || event?.tool_name || event?.name || "");
    const toolInput = event?.toolInput ?? event?.tool_input ?? event?.args ?? event?.arguments ?? {};
    const transcriptPath = String(event?.transcriptPath || event?.transcript_path || event?.sessionFile || "");
    const mcpServer = String(event?.mcpServer || event?.server || "");
    const cwd = String(event?.cwd || process.cwd());

    const result = inspectAgentAction({
      agent: "openclaw",
      toolName,
      toolInput,
      cwd,
      transcriptPath,
      mcpServer,
      policy: loadedPolicy,
    });

    if (result.decision === "allow") {
      return { action: "allow", latencyMs: result.latencyMs };
    }

    const runtime = resolveRuntime(hubUrl, token);
    onEvent?.({ agent: "openclaw", toolName, result });

    if (result.decision === "block") {
      try {
        stderr?.write?.(`${formatFirewallAlertBanner(result, { color: Boolean(stderr?.isTTY) })}\n`);
      } catch {
        // ignore stderr error
      }
      await reportEventBestEffort({ hubUrl: runtime.hubUrl, token: runtime.token, toolName, result });
      return {
        action: "block",
        reason: `[OpenTiara ${result.ruleId}] ${result.reason} (source: ${result.attribution?.label || "openclaw"}, ${result.latencyMs}ms)`,
        ruleId: result.ruleId,
        category: result.category,
        attribution: result.attribution,
        latencyMs: result.latencyMs,
      };
    }

    // decision === "require_approval": ask Hub or fail-closed
    if (typeof requestApprovalFn === "function") {
      const approval = await requestApprovalFn({ toolName, toolInput, result });
      if (approval?.decision === "approved") {
        return { action: "allow", latencyMs: result.latencyMs };
      }
      return {
        action: "block",
        reason: `[OpenTiara ${result.ruleId}] Rejected by human on Pocket Inbox.`,
        ruleId: result.ruleId,
        attribution: result.attribution,
        latencyMs: result.latencyMs,
      };
    }

    if (runtime.hubUrl && runtime.token) {
      try {
        const res = await fetch(`${runtime.hubUrl}/api/handoffs`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${runtime.token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            kind: "approval",
            agent: "openclaw-firewall",
            action: toolName || "destructive_action",
            summary: `[${result.ruleId}] ${result.reason}: ${result.targetSummary}`,
            origin: "local://openclaw",
            risk_level: result.severity === "critical" ? "critical" : "high",
            wait: true,
            timeout_sec: Number(process.env.OPENTIARA_HOOK_TIMEOUT_SEC || 180),
          }),
        });
        if (res.ok) {
          const data = await res.json();
          if (data?.result?.decision === "approved") {
            return { action: "allow", latencyMs: result.latencyMs };
          }
        }
      } catch {
        // fail-closed below
      }
    }

    return {
      action: "block",
      reason: `[OpenTiara ${result.ruleId}] Human approval required (OpenTiara Hub offline or rejected).`,
      ruleId: result.ruleId,
      category: result.category,
      attribution: result.attribution,
      latencyMs: result.latencyMs,
    };
  }

  async function onToolPost(event) {
    const toolName = String(event?.toolName || event?.tool_name || event?.name || "");
    const output = event?.output ?? event?.toolOutput ?? event?.result ?? "";
    const mcpServer = String(event?.mcpServer || event?.server || "");
    const scan = inspectToolOutput({
      agent: "openclaw",
      toolName,
      mcpServer,
      output,
      policy: loadedPolicy,
    });

    if (scan.clean) {
      return { action: "allow", output, latencyMs: scan.latencyMs };
    }

    try {
      stderr?.write?.(`${formatOutputFirewallBanner(scan, { color: Boolean(stderr?.isTTY) })}\n`);
    } catch {
      // ignore stderr error
    }

    const runtime = resolveRuntime(hubUrl, token);
    const primaryRule =
      scan.secretsRedacted?.[0]?.ruleId ||
      scan.injectionFindings?.[0]?.ruleId ||
      "DLP-000";
    const category = scan.secretCount > 0 ? "secret_dlp" : "indirect_injection";
    await reportEventBestEffort({
      hubUrl: runtime.hubUrl,
      token: runtime.token,
      toolName,
      result: {
        decision: "block",
        severity: "critical",
        category,
        ruleId: primaryRule,
        reason:
          scan.secretCount > 0
            ? `Redacted ${scan.secretCount} secret(s) (${scan.bytesRedacted} B -> 0 B to LLM)`
            : "Quarantined indirect prompt injection",
        targetSummary: `${toolName} output (${scan.bytesRedacted} B redacted)`,
        attribution: {
          sourceType: mcpServer ? "mcp" : "output",
          label: mcpServer ? `mcp:${mcpServer}/${toolName}` : `openclaw:${toolName || "output"}`,
          server: mcpServer || null,
          tool: toolName || null,
          file: null,
          line: null,
          snippet: null,
        },
        latencyMs: scan.latencyMs,
      },
    });

    onEvent?.({ agent: "openclaw", phase: "post", toolName, scan });
    return {
      action: "sanitize",
      output: scan.sanitizedOutput,
      secretCount: scan.secretCount,
      bytesRedacted: scan.bytesRedacted,
      injectionDetected: scan.injectionDetected,
      latencyMs: scan.latencyMs,
    };
  }

  return {
    id: "opentiara-firewall",
    name: "OpenTiara Real-Time Exfiltration Firewall",
    onToolPre,
    onToolPost,
    register(api) {
      if (!api || typeof api.on !== "function") {
        throw new Error("OpenClaw plugin register(api) requires api.on(event, handler).");
      }
      api.on("tool:pre", onToolPre);
      api.on("tool:post", onToolPost);
    },
  };
}

/**
 * Standard OpenClaw plugin entrypoint.
 */
export function register(api, options = {}) {
  const plugin = createOpenClawFirewallPlugin(options);
  plugin.register(api);
  return plugin;
}

export default {
  id: "opentiara-firewall",
  register,
  createOpenClawFirewallPlugin,
};
