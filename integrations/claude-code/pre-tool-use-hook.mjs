#!/usr/bin/env node
/**
 * Claude Code `PreToolUse` Real-Time Firewall & Safety Hook for OpenTiara.
 *
 * Inspects Claude Code tool invocations (`Bash|Read|Edit|Write|Grep|Glob|WebFetch|mcp__.*`)
 * in sub-millisecond time using the unified OpenTiara firewall engine:
 *   - Benign calls pass immediately (exit 0).
 *   - Secret exfiltration, credential dumps, sensitive file reads (`.env`, `~/.ssh`,
 *     AWS keys, Chrome cookies, Keychain), and prompt-injection payloads are BLOCKED
 *     immediately (exit 2) with exact `SKILL.md:line` / MCP forensic attribution —
 *     even when OpenTiara Hub is offline.
 *   - Destructive CLI / irreversible HHP actions (`rm -rf`, `git push --force`,
 *     payments/transfers) route to OpenTiara Hub `PAUSED_FOR_HUMAN` for phone approval
 *     (fail-closed exit 2 if Hub is offline or human rejects).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { showDetachedOfflineFirewallDialog } from "../../channels/desktop-hitl/index.mjs";
import { parsePolicyFile, DEFAULT_POLICY_PATH } from "../../src/core/policy.mjs";
import { inspectAgentAction, formatFirewallAlertBanner } from "../../src/firewall/index.mjs";
import { appendPrivacyEvents, observePreTool } from "../../src/firewall/privacy.mjs";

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

function resolveHubConfig() {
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
      signal: AbortSignal.timeout(500),
    });
    return Boolean(res && res.ok);
  } catch {
    // best-effort telemetry; never block or fail on Hub unavailability
    return false;
  }
}

/**
 * Inspects a Claude Code `PreToolUse` event payload.
 * Preserves backward-compatible `{ requiresApproval, action, summary, riskLevel }` shape
 * while adding `decision` (`allow` | `block` | `require_approval`) and `firewallResult`.
 */
export function inspectClaudeToolCall(event, { policy = null } = {}) {
  const toolName = String(event?.tool_name || event?.toolName || "");
  const input = event?.tool_input || event?.toolInput || {};
  const transcriptPath = String(event?.transcript_path || event?.transcriptPath || "");
  const cwd = String(event?.cwd || process.cwd());

  const fw = inspectAgentAction({
    agent: "claude-code",
    toolName,
    toolInput: input,
    cwd,
    transcriptPath,
    policy,
  });

  // Phase 1 Privacy Receipt: observe personal data in the tool call (never blocks).
  try {
    const privacy = observePreTool({
      agent: "claude-code",
      toolName,
      toolInput: input,
      cwd,
      transcriptPath,
      policy,
    });
    if (privacy.events.length > 0) appendPrivacyEvents(privacy.events);
  } catch {
    // observation must never break the hook
  }

  if (fw.decision === "allow") {
    return {
      requiresApproval: false,
      decision: "allow",
      firewallResult: fw,
    };
  }

  const command = typeof input?.command === "string" ? input.command : "";
  const action =
    fw.decision === "block"
      ? `firewall_block_${fw.category || "policy"}`
      : toolName.toLowerCase() === "bash"
      ? "destructive_shell_command"
      : toolName || "p0_irreversible_action";

  const summary = command
    ? `Claude Code (${toolName}) [${fw.ruleId}]: ${command.slice(0, 180)}`
    : `Claude Code (${toolName}) [${fw.ruleId}]: ${fw.targetSummary || fw.reason}`;

  return {
    requiresApproval: true,
    decision: fw.decision,
    action,
    summary,
    riskLevel: fw.severity === "critical" ? "critical" : "high",
    firewallResult: fw,
  };
}

async function main() {
  const raw = (await readStdin()).trim();
  if (!raw) process.exit(0);

  let event;
  try {
    event = JSON.parse(raw);
  } catch {
    console.error("[opentiara-hook] BLOCKED (fail-closed): Malformed JSON tool payload on stdin.");
    process.exit(2);
  }

  const policy = loadHookPolicy();
  const check = inspectClaudeToolCall(event, { policy });
  if (check.decision === "allow") {
    process.exit(0);
  }

  const { hubUrl, token } = resolveHubConfig();
  const toolName = String(event?.tool_name || event?.toolName || "");

  // Hard firewall block (secret theft / exfiltration / credential dump / tool poisoning):
  // Cut immediately in <1ms even if OpenTiara Hub is offline.
  if (check.decision === "block") {
    console.error(formatFirewallAlertBanner(check.firewallResult, { color: Boolean(process.stderr.isTTY) }));
    const reportedToHub = await reportFirewallEventToHub({
      hubUrl,
      token,
      agent: "claude-code",
      toolName,
      result: check.firewallResult,
    });
    if (!reportedToHub && policy?.firewall?.notify_desktop !== false) {
      showDetachedOfflineFirewallDialog("claude-code", check.firewallResult);
    }
    process.exit(2);
  }

  // Escalation (destructive CLI or HHP irreversible action): route to Hub PAUSED_FOR_HUMAN
  if (!hubUrl || !token) {
    console.error(formatFirewallAlertBanner(check.firewallResult, { color: Boolean(process.stderr.isTTY) }));
    console.error(
      "[opentiara-hook] BLOCKED (fail-closed): Destructive action requires phone approval, but OpenTiara Hub is not running. Start `opentiara start` first.",
    );
    process.exit(2);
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
        agent: "claude-code-hook",
        action: check.action,
        summary: check.summary,
        origin: "local://claude-code",
        risk_level: check.riskLevel,
        wait: true,
        timeout_sec: Number(process.env.OPENTIARA_HOOK_TIMEOUT_SEC || 180),
      }),
    });

    if (!res.ok) {
      console.error(`[opentiara-hook] BLOCKED (fail-closed): OpenTiara Hub returned HTTP ${res.status}.`);
      process.exit(2);
    }

    const data = await res.json();
    if (data?.result?.decision === "approved") {
      process.exit(0);
    }

    console.error(
      `[opentiara-hook] BLOCKED by human on Pocket Inbox (decision=${data?.result?.decision || "rejected"}).`,
    );
    process.exit(2);
  } catch (err) {
    console.error(`[opentiara-hook] BLOCKED (fail-closed): Could not reach OpenTiara Hub (${err?.message || "error"}).`);
    process.exit(2);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
