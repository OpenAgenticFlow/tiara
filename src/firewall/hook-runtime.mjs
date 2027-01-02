/**
 * Shared runtime plumbing for OpenTiara lifecycle hooks (universal hook + Claude Code
 * pre/post hooks): stdin reading, Hub connection discovery, policy loading and
 * best-effort Hub telemetry.
 *
 * Kept dependency-light and fail-open: hooks must never block on Hub unavailability.
 */

import fs from "node:fs";
import { resolveRuntimePath } from "../core/paths.mjs";
import { DEFAULT_POLICY_PATH, parsePolicyFile } from "../core/policy.mjs";

/** Reads all of stdin as UTF-8 (hook payloads arrive as JSON on stdin). */
export function readStdin() {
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

/**
 * Resolves the hub URL + token from environment variables, falling back to the
 * local runtime file (`~/.opentiara/runtime.json`).
 */
export function resolveHubConfig() {
  let hubUrl = process.env.OPENTIARA_HUB_URL || "";
  let token = process.env.OPENTIARA_TOKEN || process.env.OPENTIARA_HUB_TOKEN || "";

  if (!hubUrl || !token) {
    const runtimePath = resolveRuntimePath();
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

/** Loads and parses the firewall policy; returns null when the file is missing/invalid. */
export function loadHookPolicy() {
  try {
    const policyPath = process.env.OPENTIARA_POLICY_PATH || DEFAULT_POLICY_PATH;
    return parsePolicyFile(policyPath);
  } catch {
    return null;
  }
}

/** Reports a pre-tool firewall event to the Hub (best-effort, short timeout). */
export async function reportFirewallEventToHub({ hubUrl, token, agent, toolName, result, timeoutMs = 400 }) {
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
      signal: AbortSignal.timeout(timeoutMs),
    });
    return Boolean(res && res.ok);
  } catch {
    // best-effort telemetry; never block or fail on Hub unavailability
    return false;
  }
}

/** Reports a post-tool output DLP / prompt-injection event to the Hub (best-effort). */
export async function reportEgressEventToHub({ hubUrl, token, agent, toolName, scan, timeoutMs = 400 }) {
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
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    // best-effort telemetry
  }
}

/** Requests human approval from the Hub for an escalated (destructive) action. */
export async function requestHubApproval({ hubUrl, token, agent, toolName, result }) {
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
        action: result.outcome?.operation || result.category || toolName || "p0_irreversible_action",
        summary: result.outcome?.summary
          ? `${result.outcome.summary} [${result.ruleId}]`
          : `${agent} (${toolName}) [${result.ruleId}]: ${result.targetSummary || result.reason}`,
        origin: `local://${agent}`,
        risk_level: result.severity === "critical" ? "critical" : "high",
        ...(result.outcome
          ? {
              bound_params: {
                actionKind: result.outcome.kind,
                operation: result.outcome.operation,
                target: result.outcome.target,
                reversibility: result.outcome.reversibility,
                stateHash: result.outcome.stateHash,
                riskTerms: result.outcome.riskTerms || [],
              },
            }
          : {}),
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
