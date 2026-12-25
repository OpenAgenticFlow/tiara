/**
 * Shared dialog text sanitization, severity badges, and AppleScript/kdialog
 * formatters for OpenTiara Desktop HITL dialogs.
 */

/**
 * Normalizes line endings and strips non-printable ASCII control characters
 * so untrusted agent inputs can never spoof formatting or break dialog parsers.
 */
export function sanitizeDialogText(raw, maxLen = 900) {
  return String(raw ?? "")
    .replace(/\r\n?/g, "\n")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, " ")
    .trim()
    .slice(0, maxLen);
}

/**
 * Neutralizes Qt rich-text / HTML tags (e.g. `<html>`, `<b>`, `<a href=...>`)
 * for KDE `kdialog`, which renders HTML when a string begins with `<html>` or `<qt>`.
 */
export function sanitizeKdialogText(raw, maxLen = 900) {
  return sanitizeDialogText(raw, maxLen).replace(/<(?=\/?[a-zA-Z!])/g, "‹");
}

function riskBadgeLabel(rawRisk) {
  const upper = String(rawRisk || "high").toUpperCase();
  if (upper === "CRITICAL") return "🔴 CRITICAL";
  if (upper === "HIGH") return "🟠 HIGH";
  if (upper === "MEDIUM") return "🟡 MEDIUM";
  return `⚪ ${upper}`;
}

/**
 * Shared human-readable content formatter for `PAUSED_FOR_HUMAN` approval prompts.
 * Uses a single severity badge at the top and clean typography (no duplicate emojis).
 */
export function formatApprovalDialogContent(ticket) {
  const agent = String(ticket?.agent || "AI Agent").slice(0, 60);
  const action = String(ticket?.action || ticket?.kind || "sensitive_action").slice(0, 80);
  const riskBadge = riskBadgeLabel(ticket?.riskLevel || "high");
  const summary = String(ticket?.summary || "An AI agent requested human approval.").slice(0, 320);
  const originLine = ticket?.origin
    ? `\nTarget:  ${String(ticket.origin).slice(0, 120)}`
    : "";
  const riskWarningsLine =
    Array.isArray(ticket?.riskWarnings) && ticket.riskWarnings.length > 0
      ? `\nRisk Terms:  ${ticket.riskWarnings.slice(0, 4).join(", ")}`
      : "";

  const body = sanitizeDialogText(
    [
      `${riskBadge} RISK  ·  Paused Before Execution`,
      "──────────────────────────────",
      `Agent:   ${agent}`,
      `Action:  ${action}${originLine}${riskWarningsLine}`,
      "",
      "What the AI Wants to Do:",
      summary,
      "",
      "──────────────────────────────",
      "• Approve Once — Run this single action",
      "• Block — Cancel immediately (Safe Default)",
      "• Open Console — Inspect full details",
    ].join("\n"),
    900,
  );
  return {
    title: "OpenTiara — Action Approval Required",
    body,
  };
}

/**
 * Shared human-readable content formatter for `FIREWALL_BLOCKED` alerts.
 * Uses a single severity badge at the top and clean typography (no duplicate emojis).
 */
export function formatFirewallDialogContent(alert, { includeAllowButton = true } = {}) {
  const ruleId = String(alert?.ruleId || alert?.action || "FW").slice(0, 24);
  const sevBadge = riskBadgeLabel(alert?.severity || alert?.riskLevel || "critical");
  const latency =
    typeof alert?.latencyMs === "number" ? ` in ${alert.latencyMs.toFixed(2)}ms` : "";
  const agent = String(alert?.agent || "AI Agent").slice(0, 48);
  const source = String(alert?.attribution?.label || alert?.toolName || agent).slice(0, 100);
  const target = String(alert?.targetSummary || "").slice(0, 200);
  const reason = String(alert?.reason || alert?.summary || "Blocked by OpenTiara firewall policy.").slice(0, 220);

  const lines = [
    `${sevBadge} [${ruleId}]  ·  Blocked${latency}`,
    "──────────────────────────────",
    `Agent:   ${agent}`,
    `Source:  ${source}`,
  ];
  if (target) lines.push(`Target:  ${target}`);
  lines.push("", "Why Blocked:", reason, "", "──────────────────────────────");
  if (includeAllowButton) {
    lines.push(
      "• Keep Blocked — Stay protected (Default)",
      "• Always Allow — Trust in policy.yaml",
      "• Open Console — View full forensic trace",
    );
  } else {
    lines.push(
      "• Keep Blocked — Stay protected",
      "• Console: npx -y opentiara open",
    );
  }

  return {
    title: "OpenTiara — Threat Blocked",
    body: sanitizeDialogText(lines.join("\n"), 900),
  };
}

/**
 * Safely escapes untrusted text for embedding inside an AppleScript double-quoted string.
 * Strips ASCII control characters (except newline) so adversarial tool inputs can never
 * break out of the string literal or inject AppleScript commands.
 */
export function escapeAppleScriptString(raw, maxLen = 400) {
  return sanitizeDialogText(raw, maxLen)
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\n/g, "\\n");
}

/**
 * Parses `osascript` `display dialog` stdout into `{ button, gaveUp }`.
 */
export function parseDialogButton(stdout) {
  const text = String(stdout || "").trim();
  const gaveUp = /gave up:true/i.test(text);
  const m = text.match(/button returned:([^,\n]+)/i);
  return {
    button: m ? m[1].trim() : null,
    gaveUp,
  };
}
