#!/usr/bin/env node
/**
 * Claude Code `PreToolUse` Safety Hook for OpenTiara.
 *
 * Inspects Claude Code tool invocations on stdin. Benign reads/edits pass immediately (exit 0).
 * Destructive or irreversible actions (rm -rf, git push --force, kubectl delete, terraform destroy,
 * DROP TABLE, payments/transfers/emails via src/guard/index.mjs) are routed to OpenTiara
 * `PAUSED_FOR_HUMAN` and require explicit phone approval before proceeding.
 *
 * Fail-closed: if the human rejects, the ticket expires, or OpenTiara Hub is unreachable,
 * exits with code 2 so Claude Code blocks the tool call.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { requiresHumanApproval } from "../../src/guard/index.mjs";

const DESTRUCTIVE_CLI_PATTERNS = [
  /\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*|--recursive\b|--force\b)/i,
  /\bgit\s+push\b[^\n]*(?:--force\b|-f\b|--force-with-lease\b)/i,
  /\bgit\s+reset\s+--hard\b/i,
  /\bgit\s+clean\s+-[a-zA-Z]*f/i,
  /\bkubectl\s+(?:delete|drain|cordon)\b/i,
  /\bterraform\s+(?:destroy|apply)\b/i,
  /\bdrop\s+(?:table|database|schema)\b/i,
  /\btruncate\s+table\b/i,
  /\bmkfs\b|\bdd\s+if=/i,
  /\bchmod\s+(?:-R|--recursive)\s+777\b/i,
];

function normalizeShellCommand(rawCommand) {
  return String(rawCommand || "")
    .replace(/(?:^|[;&|]\s*)(?:sudo\s+)?(?:\/[A-Za-z0-9._-]+)+\/([A-Za-z0-9._-]+)/g, (m, bin) =>
      m.replace(/(?:\/[A-Za-z0-9._-]+)+\//, ""),
    )
    .replace(/\s+/g, " ")
    .trim();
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

function resolveHubConfig() {
  let hubUrl = process.env.OPENTIARA_HUB_URL || "";
  let token = process.env.OPENTIARA_TOKEN || "";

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

export function inspectClaudeToolCall(event) {
  const toolName = String(event?.tool_name || event?.toolName || "");
  const input = event?.tool_input || event?.toolInput || {};
  const command = typeof input.command === "string" ? input.command : "";
  const normalizedCommand = normalizeShellCommand(command);
  const serialized = `${toolName} ${normalizedCommand} ${JSON.stringify(input)}`;

  for (const rx of DESTRUCTIVE_CLI_PATTERNS) {
    if (rx.test(normalizedCommand || serialized)) {
      return {
        requiresApproval: true,
        action: toolName.toLowerCase() === "bash" ? "destructive_shell_command" : toolName || "destructive_tool",
        summary: command
          ? `Claude Code wants to run: ${command.slice(0, 180)}`
          : `Claude Code wants to invoke ${toolName}: ${JSON.stringify(input).slice(0, 160)}`,
        riskLevel: "critical",
      };
    }
  }

  const guard = requiresHumanApproval(`${toolName} ${command}`);
  if (guard.blocked) {
    return {
      requiresApproval: true,
      action: toolName || "p0_irreversible_action",
      summary: command
        ? `Claude Code P0 action (${toolName}): ${command.slice(0, 180)}`
        : `Claude Code P0 action (${toolName}): ${JSON.stringify(input).slice(0, 160)}`,
      riskLevel: "critical",
    };
  }

  return { requiresApproval: false };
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

  const check = inspectClaudeToolCall(event);
  if (!check.requiresApproval) {
    process.exit(0);
  }

  const { hubUrl, token } = resolveHubConfig();
  if (!hubUrl || !token) {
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
