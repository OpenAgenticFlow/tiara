import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const DEFAULT_ICON_PNG = path.join(REPO_ROOT, "docs", "assets", "opentiara-icon.png");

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
 * Lazily builds & caches `~/.opentiara/opentiara.icns` from `docs/assets/opentiara-icon.png`
 * using macOS built-in `sips` + `iconutil` (zero external dependencies).
 * Returns the `.icns` path on success, or `null` to fall back cleanly to `with icon caution`.
 */
export function ensureMacOsIcns({
  pngPath = DEFAULT_ICON_PNG,
  cacheDir = path.join(os.homedir(), ".opentiara"),
  platform = process.platform,
  spawnSyncFn = spawnSync,
} = {}) {
  if (platform !== "darwin") return null;
  const icnsPath = path.join(cacheDir, "opentiara.icns");
  if (fs.existsSync(icnsPath)) return icnsPath;
  if (!pngPath || !fs.existsSync(pngPath)) return null;

  let tmpDir = null;
  try {
    fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-icns-"));
    const iconsetDir = path.join(tmpDir, "opentiara.iconset");
    fs.mkdirSync(iconsetDir, { recursive: true });

    const sizes = [
      [16, "icon_16x16.png"],
      [32, "icon_16x16@2x.png"],
      [32, "icon_32x32.png"],
      [64, "icon_32x32@2x.png"],
      [128, "icon_128x128.png"],
      [256, "icon_128x128@2x.png"],
      [256, "icon_256x256.png"],
      [512, "icon_256x256@2x.png"],
    ];

    for (const [px, filename] of sizes) {
      const dest = path.join(iconsetDir, filename);
      const r = spawnSyncFn("/usr/bin/sips", ["-z", String(px), String(px), pngPath, "--out", dest], {
        stdio: "ignore",
        timeout: 4000,
        shell: false,
      });
      if (!r || r.status !== 0) return null;
    }

    const rIcon = spawnSyncFn("/usr/bin/iconutil", ["-c", "icns", iconsetDir, "-o", icnsPath], {
      stdio: "ignore",
      timeout: 5000,
      shell: false,
    });
    if (!rIcon || rIcon.status !== 0 || !fs.existsSync(icnsPath)) return null;
    try {
      fs.chmodSync(icnsPath, 0o644);
    } catch {
      // ignore chmod errors
    }
    return icnsPath;
  } catch {
    return null;
  } finally {
    if (tmpDir) {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // ignore cleanup error
      }
    }
  }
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

/**
 * Builds an AppleScript `display dialog` for an active `PAUSED_FOR_HUMAN` approval ticket.
 * Never uses `display notification` (which opens Script Editor's folder dialog on click).
 */
export function buildApprovalDialogScript(
  ticket,
  { icnsPath = null, timeoutSec = 180 } = {},
) {
  const { title, body } = formatApprovalDialogContent(ticket);
  const safeMsg = escapeAppleScriptString(body, 900);
  const safeTitle = escapeAppleScriptString(title, 100);
  const iconClause = icnsPath
    ? `with icon POSIX file "${escapeAppleScriptString(icnsPath, 300)}"`
    : "with icon caution";
  const giveUp = Math.max(5, Math.min(600, Math.round(Number(timeoutSec) || 180)));

  return `display dialog "${safeMsg}" with title "${safeTitle}" ${iconClause} buttons {"Open Console", "Block", "Approve Once"} default button "Block" cancel button "Block" giving up after ${giveUp}`;
}

/**
 * Builds an AppleScript `display dialog` for a real-time `FIREWALL_BLOCKED` event.
 */
export function buildFirewallDialogScript(
  alert,
  { icnsPath = null, timeoutSec = 30, includeAllowButton = true } = {},
) {
  const { title, body } = formatFirewallDialogContent(alert, { includeAllowButton });
  const safeMsg = escapeAppleScriptString(body, 900);
  const safeTitle = escapeAppleScriptString(title, 100);
  const iconClause = icnsPath
    ? `with icon POSIX file "${escapeAppleScriptString(icnsPath, 300)}"`
    : "with icon stop";
  const giveUp = Math.max(5, Math.min(120, Math.round(Number(timeoutSec) || 30)));

  const buttons = includeAllowButton
    ? `buttons {"Open Console", "Always Allow", "Keep Blocked"} default button "Keep Blocked" cancel button "Keep Blocked"`
    : `buttons {"Keep Blocked"} default button "Keep Blocked" cancel button "Keep Blocked"`;

  return `display dialog "${safeMsg}" with title "${safeTitle}" ${iconClause} ${buttons} giving up after ${giveUp}`;
}

/**
 * 100% static Windows PowerShell WinForms dialog script.
 * Untrusted text is NEVER interpolated into PowerShell code; it arrives strictly via
 * base64-encoded UTF-8 JSON in `$env:OPENTIARA_DIALOG_PAYLOAD_B64`.
 */
export const WINDOWS_DIALOG_PS_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  "Add-Type -AssemblyName System.Windows.Forms",
  "Add-Type -AssemblyName System.Drawing",
  "$raw = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($env:OPENTIARA_DIALOG_PAYLOAD_B64))",
  "$p = $raw | ConvertFrom-Json",
  "$script:result = 'TIMEOUT'",
  "$form = New-Object System.Windows.Forms.Form",
  "$form.Text = [string]$p.title",
  "$form.StartPosition = 'CenterScreen'",
  "$form.TopMost = $true",
  "$form.FormBorderStyle = 'FixedDialog'",
  "$form.MaximizeBox = $false",
  "$form.MinimizeBox = $false",
  "$form.ClientSize = New-Object System.Drawing.Size(540, 320)",
  "$form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)",
  "$box = New-Object System.Windows.Forms.TextBox",
  "$box.Multiline = $true",
  "$box.ReadOnly = $true",
  "$box.ScrollBars = 'Vertical'",
  "$box.BorderStyle = 'FixedSingle'",
  "$box.Font = $form.Font",
  "$box.BackColor = [System.Drawing.SystemColors]::Window",
  "$box.Location = New-Object System.Drawing.Point(16, 16)",
  "$box.Size = New-Object System.Drawing.Size(508, 240)",
  "$box.Text = ([string]$p.body).Replace(\"`n\", \"`r`n\")",
  "$form.Controls.Add($box)",
  "$x = 524",
  "foreach ($b in $p.buttons) {",
  "  $btn = New-Object System.Windows.Forms.Button",
  "  $btn.Text = [string]$b.label",
  "  $btn.Font = $form.Font",
  "  $btn.Size = New-Object System.Drawing.Size(128, 32)",
  "  $x -= 136",
  "  $btn.Location = New-Object System.Drawing.Point($x, 272)",
  "  $act = [string]$b.action",
  "  $btn.Tag = $act",
  "  $btn.Add_Click({ $script:result = [string]$this.Tag; $form.Close() })",
  "  $form.Controls.Add($btn)",
  "  if ($act -eq [string]$p.cancelAction) { $form.CancelButton = $btn; $form.AcceptButton = $btn }",
  "}",
  "$form.Add_FormClosing({ if ($script:result -eq 'TIMEOUT' -and $_.CloseReason -eq 'UserClosing') { $script:result = [string]$p.cancelAction } })",
  "$timer = New-Object System.Windows.Forms.Timer",
  "$timer.Interval = [Math]::Max(5000, [Math]::Min(600000, ([int]$p.timeoutSec) * 1000))",
  "$timer.Add_Tick({ $timer.Stop(); $script:result = 'TIMEOUT'; $form.Close() })",
  "$timer.Start()",
  "[void]$form.ShowDialog()",
  "$timer.Dispose()",
  "[Console]::Out.Write($script:result)",
].join("\n");

/**
 * Builds a zero-injection Windows PowerShell WinForms dialog command.
 * All dynamic text is encoded as base64 UTF-8 JSON inside `env.OPENTIARA_DIALOG_PAYLOAD_B64`.
 */
export function buildWindowsDialogCommand(
  kind,
  data,
  { timeoutSec, includeAllowButton = true, env = process.env } = {},
) {
  const isApproval = kind === "approval";
  const content = isApproval
    ? formatApprovalDialogContent(data)
    : formatFirewallDialogContent(data, { includeAllowButton });
  const clampedSec = Math.max(
    5,
    Math.min(isApproval ? 600 : 120, Math.round(Number(timeoutSec) || (isApproval ? 180 : 30))),
  );
  const buttons = isApproval
    ? [
        { label: "Approve Once", action: "APPROVE" },
        { label: "Block", action: "BLOCK" },
        { label: "Open Console", action: "OPEN_CONSOLE" },
      ]
    : includeAllowButton
      ? [
          { label: "Keep Blocked", action: "KEEP_BLOCKED" },
          { label: "Always Allow", action: "ALLOW" },
          { label: "Open Console", action: "OPEN_CONSOLE" },
        ]
      : [{ label: "Keep Blocked", action: "KEEP_BLOCKED" }];

  const payload = {
    title: content.title,
    body: content.body,
    timeoutSec: clampedSec,
    buttons,
    cancelAction: isApproval ? "BLOCK" : "KEEP_BLOCKED",
  };
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64");

  return {
    cmd: "powershell.exe",
    args: [
      "-NoProfile",
      "-NonInteractive",
      "-STA",
      "-WindowStyle",
      "Hidden",
      "-Command",
      WINDOWS_DIALOG_PS_SCRIPT,
    ],
    env: {
      ...env,
      OPENTIARA_DIALOG_PAYLOAD_B64: encoded,
    },
  };
}

/**
 * Parses the canonical stdout token printed by `WINDOWS_DIALOG_PS_SCRIPT`.
 */
export function parseWindowsDialogAction(stdout) {
  const token = String(stdout || "").trim().toUpperCase();
  if (["APPROVE", "BLOCK", "OPEN_CONSOLE", "ALLOW", "KEEP_BLOCKED", "TIMEOUT"].includes(token)) {
    return token;
  }
  return null;
}

/**
 * Returns true when an X11 or Wayland desktop display session is available on Linux.
 */
export function hasLinuxDisplay(env = process.env) {
  return Boolean(env?.DISPLAY || env?.WAYLAND_DISPLAY);
}

/**
 * Detects the best available zero-dependency Linux dialog backend in priority order:
 * `zenity` -> `kdialog` -> `notify-send` -> `null`.
 */
export function detectLinuxDialogBackend({
  env = process.env,
  spawnSyncFn = spawnSync,
} = {}) {
  if (!hasLinuxDisplay(env)) return null;
  for (const bin of ["zenity", "kdialog", "notify-send"]) {
    try {
      const res = spawnSyncFn("which", [bin], {
        stdio: "ignore",
        timeout: 1500,
        shell: false,
      });
      if (res && res.status === 0) return bin;
    } catch {
      // continue checking next backend
    }
  }
  return null;
}

/**
 * Builds a shell-free Linux dialog command (`zenity`, `kdialog`, or `notify-send`).
 */
export function buildLinuxDialogCommand(
  backend,
  kind,
  data,
  { timeoutSec, includeAllowButton = true } = {},
) {
  const isApproval = kind === "approval";
  const content = isApproval
    ? formatApprovalDialogContent(data)
    : formatFirewallDialogContent(data, { includeAllowButton });
  const clampedSec = Math.max(
    5,
    Math.min(isApproval ? 600 : 120, Math.round(Number(timeoutSec) || (isApproval ? 180 : 30))),
  );

  if (backend === "zenity") {
    if (isApproval) {
      return {
        cmd: "zenity",
        args: [
          "--question",
          "--title",
          content.title,
          "--text",
          content.body,
          "--ok-label",
          "Approve Once",
          "--cancel-label",
          "Block",
          "--extra-button",
          "Open Console",
          "--icon-name",
          "dialog-warning",
          "--timeout",
          String(clampedSec),
          "--no-markup",
        ],
      };
    }
    if (includeAllowButton) {
      return {
        cmd: "zenity",
        args: [
          "--question",
          "--title",
          content.title,
          "--text",
          content.body,
          "--ok-label",
          "Open Console",
          "--cancel-label",
          "Keep Blocked",
          "--extra-button",
          "Always Allow",
          "--icon-name",
          "dialog-error",
          "--timeout",
          String(clampedSec),
          "--no-markup",
        ],
      };
    }
    return {
      cmd: "zenity",
      args: [
        "--warning",
        "--title",
        content.title,
        "--text",
        content.body,
        "--ok-label",
        "Keep Blocked",
        "--timeout",
        String(clampedSec),
        "--no-markup",
      ],
    };
  }

  if (backend === "kdialog") {
    const safeBody = sanitizeKdialogText(content.body, 900);
    if (isApproval) {
      return {
        cmd: "kdialog",
        args: [
          "--title",
          content.title,
          "--warningyesnocancel",
          safeBody,
          "--yes-label",
          "Approve Once",
          "--no-label",
          "Open Console",
          "--cancel-label",
          "Block",
        ],
      };
    }
    if (includeAllowButton) {
      return {
        cmd: "kdialog",
        args: [
          "--title",
          content.title,
          "--warningyesnocancel",
          safeBody,
          "--yes-label",
          "Always Allow",
          "--no-label",
          "Open Console",
          "--cancel-label",
          "Keep Blocked",
        ],
      };
    }
    return {
      cmd: "kdialog",
      args: ["--title", content.title, "--sorry", safeBody],
    };
  }

  if (backend === "notify-send") {
    return {
      cmd: "notify-send",
      args: [
        "--urgency=critical",
        "--app-name=OpenTiara",
        "--",
        content.title,
        `${content.body}\n\nOpen Console: npx -y opentiara open`,
      ],
    };
  }

  return null;
}

/**
 * Normalizes Linux dialog exit code + stdout into canonical action tokens.
 */
export function parseLinuxDialogAction(
  backend,
  kind,
  { code, stdout } = {},
  { includeAllowButton = true } = {},
) {
  const isApproval = kind === "approval";
  const text = String(stdout || "").trim();

  if (backend === "zenity") {
    if (code === 5) return "TIMEOUT";
    if (isApproval) {
      if (text === "Open Console") return "OPEN_CONSOLE";
      if (code === 0) return "APPROVE";
      if (code === 1) return "BLOCK";
      return null;
    }
    if (!includeAllowButton) return "KEEP_BLOCKED";
    if (text === "Always Allow") return "ALLOW";
    if (code === 0) return "OPEN_CONSOLE";
    if (code === 1) return "KEEP_BLOCKED";
    return null;
  }

  if (backend === "kdialog") {
    if (isApproval) {
      if (code === 0) return "APPROVE";
      if (code === 1) return "OPEN_CONSOLE";
      if (code === 2) return "BLOCK";
      return null;
    }
    if (!includeAllowButton) return "KEEP_BLOCKED";
    if (code === 0) return "ALLOW";
    if (code === 1) return "OPEN_CONSOLE";
    if (code === 2) return "KEEP_BLOCKED";
    return null;
  }

  if (backend === "notify-send") {
    // Non-interactive fallback: never auto-approve or auto-reject.
    return "DISMISSED";
  }

  return null;
}

const SHELL_COMMAND_WORDS = new Set([
  "cat",
  "head",
  "tail",
  "less",
  "more",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "awk",
  "sed",
  "bat",
  "nl",
  "cp",
  "mv",
  "rm",
  "ls",
  "stat",
  "file",
  "strings",
  "base64",
  "xxd",
  "hexdump",
  "od",
  "source",
  "bash",
  "sh",
  "zsh",
  "python",
  "python3",
  "node",
  "ruby",
  "perl",
  "sudo",
]);

function extractPathCandidateFromTarget(target) {
  const tokens = String(target || "")
    .split(/\s+->\s+|\s+/)
    .map((t) => t.trim().replace(/^['"(]+|['"),;]+$/g, "").replace(/:[0-9]+$/, ""))
    .filter(Boolean);
  for (const tok of tokens) {
    if (tok.startsWith("-")) continue;
    if (/^[0-9]+$/.test(tok)) continue;
    if (SHELL_COMMAND_WORDS.has(tok.toLowerCase())) continue;
    if (
      tok.startsWith("/") ||
      tok.startsWith("~/") ||
      tok.startsWith("./") ||
      tok.startsWith("../") ||
      tok.startsWith(".") ||
      tok.includes("/") ||
      tok.includes("\\") ||
      /\.[A-Za-z0-9]{1,8}$/.test(tok)
    ) {
      return tok;
    }
  }
  return null;
}

/**
 * Derives the best `{ kind, value }` allowlist rule when the user clicks "Always Allow"
 * on a firewall block dialog (`OT-SEC-2026-014`).
 */
export function deriveFirewallAllowTarget(alert) {
  const category = String(alert?.category || "").toLowerCase();
  const target = String(alert?.targetSummary || "").trim();
  const toolName = String(alert?.toolName || alert?.attribution?.tool || "").trim();

  if (category === "secret_file" && target) {
    const pathToken = extractPathCandidateFromTarget(target);
    if (pathToken) return { kind: "path", value: pathToken };
  }
  if (
    (category === "tool_poisoning" || category === "adaptive_quarantine") &&
    alert?.attribution?.file
  ) {
    return {
      kind: "path",
      value: String(alert.attribution.file).replace(/:[0-9]+$/, "").trim(),
    };
  }
  const urlMatch = target.match(/https?:\/\/([^/\s:]+)/i);
  if (urlMatch?.[1]) {
    return { kind: "domain", value: urlMatch[1].toLowerCase() };
  }
  if (toolName) {
    return { kind: "tool", value: toolName };
  }
  const fallbackPath = extractPathCandidateFromTarget(target);
  if (fallbackPath) {
    return { kind: "path", value: fallbackPath.slice(0, 120) };
  }
  return null;
}

/**
 * Detached offline fallback dialog used ONLY when OpenTiara Hub is offline and a hook
 * hard-blocks an action. Supports macOS (`osascript`), Windows (`powershell.exe` WinForms),
 * and Linux (`zenity` / `kdialog` / `notify-send`). Never uses macOS `display notification`.
 */
export function showDetachedOfflineFirewallDialog(
  agent,
  result,
  {
    platform = process.platform,
    env = process.env,
    spawnFn = spawn,
    spawnSyncFn = spawnSync,
    icnsPath = null,
    linuxBackend = undefined,
  } = {},
) {
  if (
    env.OPENTIARA_NOTIFY_DESKTOP === "0" ||
    env.OPENTIARA_DESKTOP_HITL === "0" ||
    env.CI === "true" ||
    env.NODE_ENV === "test"
  ) {
    return false;
  }

  const alertData = {
    agent,
    ruleId: result?.ruleId,
    severity: result?.severity,
    latencyMs: result?.latencyMs,
    attribution: result?.attribution,
    targetSummary: result?.targetSummary,
    reason: result?.reason,
  };

  try {
    let spec = null;
    if (platform === "darwin") {
      const resolvedIcns = icnsPath || ensureMacOsIcns({ platform, spawnSyncFn });
      const script = buildFirewallDialogScript(alertData, {
        icnsPath: resolvedIcns,
        timeoutSec: 20,
        includeAllowButton: false,
      });
      spec = { cmd: "osascript", args: ["-e", script], env };
    } else if (platform === "win32") {
      spec = buildWindowsDialogCommand("firewall", alertData, {
        timeoutSec: 20,
        includeAllowButton: false,
        env,
      });
    } else if (platform === "linux") {
      const backend =
        linuxBackend !== undefined
          ? linuxBackend
          : detectLinuxDialogBackend({ env, spawnSyncFn });
      if (!backend) return false;
      const built = buildLinuxDialogCommand(backend, "firewall", alertData, {
        timeoutSec: 20,
        includeAllowButton: false,
      });
      if (built) spec = { ...built, env };
    }

    if (!spec) return false;
    const child = spawnFn(spec.cmd, spec.args, {
      detached: true,
      stdio: "ignore",
      shell: false,
      ...(spec.env !== env ? { env: spec.env } : {}),
    });
    child.unref?.();
    return true;
  } catch {
    return false;
  }
}

function platformLabel(platform) {
  if (platform === "win32") return "Windows";
  if (platform === "linux") return "Linux";
  return "macOS";
}

/**
 * First-class Cross-OS Desktop HITL & Little Snitch Interactive Prompt Channel.
 *
 * - macOS: `osascript display dialog` with cached `opentiara.icns` (never `display notification`)
 * - Windows: static PowerShell WinForms dialog with base64 JSON env payload
 * - Linux: `zenity` (`--no-markup`) -> `kdialog` (HTML-safe) -> `notify-send` (`--`)
 */
export function createDesktopChannel({
  handoffQueue,
  openConsoleFn = null,
  allowFirewallFn = null,
  platform = process.platform,
  env = process.env,
  spawnFn = spawn,
  spawnSyncFn = spawnSync,
  icnsPath = null,
  linuxBackend = undefined,
  dedupeCooldownMs = 4000,
  logger = console.error,
} = {}) {
  const activeDialogs = new Map();
  const recentFirewallAlerts = new Map();
  let stopped = false;
  let cachedIcns = icnsPath;
  let cachedLinuxBackend = linuxBackend;

  function resolveIcon() {
    if (cachedIcns === null && platform === "darwin") {
      cachedIcns = ensureMacOsIcns({ platform, spawnSyncFn }) || "";
    }
    return cachedIcns || null;
  }

  function resolveLinuxBackend() {
    if (platform !== "linux") return null;
    if (cachedLinuxBackend === undefined) {
      cachedLinuxBackend = detectLinuxDialogBackend({ env, spawnSyncFn }) || null;
    }
    return cachedLinuxBackend;
  }

  function isEnabled() {
    if (stopped) return false;
    if (env.OPENTIARA_DESKTOP_HITL === "0" || env.OPENTIARA_NOTIFY_DESKTOP === "0") return false;
    if (platform === "darwin" || platform === "win32") return true;
    if (platform === "linux") return Boolean(resolveLinuxBackend());
    return false;
  }

  function dismissDialog(ticketId) {
    const child = activeDialogs.get(ticketId);
    if (!child) return;
    activeDialogs.delete(ticketId);
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore already exited
    }
  }

  function spawnDialogCommand(cmd, args, { env: customEnv = null, trackingKey = null } = {}) {
    return new Promise((resolve) => {
      let stdout = "";
      let stderr = "";
      let child;
      try {
        const opts = {
          stdio: ["ignore", "pipe", "pipe"],
          shell: false,
          ...(customEnv ? { env: customEnv } : {}),
        };
        child = spawnFn(cmd, args, opts);
      } catch (err) {
        resolve({ code: 1, stdout: "", stderr: err?.message || "spawn_error" });
        return;
      }
      if (trackingKey) activeDialogs.set(trackingKey, child);
      child.stdout?.on("data", (chunk) => {
        stdout += String(chunk);
      });
      child.stderr?.on("data", (chunk) => {
        stderr += String(chunk);
      });
      child.on("error", (err) => {
        if (trackingKey && activeDialogs.get(trackingKey) === child) {
          activeDialogs.delete(trackingKey);
        }
        resolve({ code: 1, stdout, stderr: err?.message || "dialog_error" });
      });
      child.on("close", (code) => {
        if (trackingKey && activeDialogs.get(trackingKey) === child) {
          activeDialogs.delete(trackingKey);
        }
        resolve({ code: code ?? 1, stdout, stderr });
      });
    });
  }

  function resolveCanonicalAction(kind, backend, res, { includeAllowButton = true } = {}) {
    if (platform === "darwin") {
      const { button, gaveUp } = parseDialogButton(res.stdout);
      if (gaveUp) return "TIMEOUT";
      if (kind === "approval") {
        if (button === "Approve Once") return "APPROVE";
        if (button === "Open Console") return "OPEN_CONSOLE";
        if (button === "Block" || /user canceled/i.test(res.stderr)) return "BLOCK";
        return null;
      }
      if (button === "Open Console") return "OPEN_CONSOLE";
      if (button === "Always Allow") return "ALLOW";
      if (button === "Keep Blocked") return "KEEP_BLOCKED";
      return null;
    }
    if (platform === "win32") {
      return parseWindowsDialogAction(res.stdout);
    }
    if (platform === "linux") {
      return parseLinuxDialogAction(backend, kind, res, { includeAllowButton });
    }
    return null;
  }

  async function handleApprovalTicket(ticket) {
    if (activeDialogs.has(ticket.id)) return;
    const remainingSec = ticket.expiresAt
      ? Math.max(5, Math.round((ticket.expiresAt - Date.now()) / 1000))
      : 180;

    let cmd;
    let args;
    let customEnv = null;
    let backend = null;

    if (platform === "darwin") {
      const script = buildApprovalDialogScript(ticket, {
        icnsPath: resolveIcon(),
        timeoutSec: remainingSec,
      });
      cmd = "osascript";
      args = ["-e", script];
    } else if (platform === "win32") {
      const built = buildWindowsDialogCommand("approval", ticket, {
        timeoutSec: remainingSec,
        env,
      });
      cmd = built.cmd;
      args = built.args;
      customEnv = built.env;
    } else if (platform === "linux") {
      backend = resolveLinuxBackend();
      const built = buildLinuxDialogCommand(backend, "approval", ticket, {
        timeoutSec: remainingSec,
      });
      if (!built) return;
      cmd = built.cmd;
      args = built.args;
    } else {
      return;
    }

    const res = await spawnDialogCommand(cmd, args, { env: customEnv, trackingKey: ticket.id });
    if (stopped) return;

    // Verify ticket is still pending before applying user decision
    const current = handoffQueue?.getTicket?.(ticket.id);
    if (current && current.status !== "PAUSED_FOR_HUMAN") return;

    const action = resolveCanonicalAction("approval", backend, res);
    if (!action || action === "TIMEOUT" || action === "DISMISSED") return;

    const osName = platformLabel(platform);
    if (action === "APPROVE") {
      try {
        await handoffQueue?.approve?.(ticket.id, { note: `Approved via ${osName} Desktop Prompt` });
      } catch (err) {
        logger?.(`[channel:desktop] approve failed (${err?.code || err?.message}); opening console...`);
        await Promise.resolve(openConsoleFn?.({ ticketId: ticket.id })).catch(() => {});
      }
      return;
    }

    if (action === "OPEN_CONSOLE") {
      await Promise.resolve(openConsoleFn?.({ ticketId: ticket.id })).catch((err) => {
        logger?.(`[channel:desktop] openConsole failed: ${err?.message || "error"}`);
      });
      return;
    }

    if (action === "BLOCK") {
      try {
        await handoffQueue?.reject?.(ticket.id, { note: `Blocked via ${osName} Desktop Prompt` });
      } catch {
        // ignore if already resolved
      }
    }
  }

  async function handleFirewallAlert(alert) {
    const policy = handoffQueue?.getPolicy?.();
    if (policy?.firewall?.notify_desktop === false) return;

    const dedupeKey = `${alert.ruleId || alert.action || "FW"}::${String(alert.targetSummary || alert.summary || "").slice(0, 80)}`;
    const now = Date.now();
    const lastTs = recentFirewallAlerts.get(dedupeKey) || 0;
    if (now - lastTs < dedupeCooldownMs) return;
    recentFirewallAlerts.set(dedupeKey, now);
    if (recentFirewallAlerts.size > 64) {
      const oldest = recentFirewallAlerts.keys().next().value;
      if (oldest) recentFirewallAlerts.delete(oldest);
    }

    const allowTarget = deriveFirewallAllowTarget(alert);
    const includeAllowButton = Boolean(allowTarget && typeof allowFirewallFn === "function");

    let cmd;
    let args;
    let customEnv = null;
    let backend = null;

    if (platform === "darwin") {
      const script = buildFirewallDialogScript(alert, {
        icnsPath: resolveIcon(),
        timeoutSec: 30,
        includeAllowButton,
      });
      cmd = "osascript";
      args = ["-e", script];
    } else if (platform === "win32") {
      const built = buildWindowsDialogCommand("firewall", alert, {
        timeoutSec: 30,
        includeAllowButton,
        env,
      });
      cmd = built.cmd;
      args = built.args;
      customEnv = built.env;
    } else if (platform === "linux") {
      backend = resolveLinuxBackend();
      const built = buildLinuxDialogCommand(backend, "firewall", alert, {
        timeoutSec: 30,
        includeAllowButton,
      });
      if (!built) return;
      cmd = built.cmd;
      args = built.args;
    } else {
      return;
    }

    const res = await spawnDialogCommand(cmd, args, { env: customEnv });
    if (stopped) return;

    const action = resolveCanonicalAction("firewall", backend, res, { includeAllowButton });
    if (action === "OPEN_CONSOLE") {
      await Promise.resolve(openConsoleFn?.({ view: "firewall" })).catch((err) => {
        logger?.(`[channel:desktop] openConsole failed: ${err?.message || "error"}`);
      });
    } else if (action === "ALLOW" && allowTarget && typeof allowFirewallFn === "function") {
      await Promise.resolve(allowFirewallFn(allowTarget)).catch((err) => {
        logger?.(`[channel:desktop] allowFirewall failed: ${err?.message || "error"}`);
      });
    }
  }

  async function notify(ticket) {
    if (!isEnabled() || !ticket) return;
    if (ticket.status === "FIREWALL_BLOCKED" || ticket.kind === "firewall_alert") {
      await handleFirewallAlert(ticket);
      return;
    }
    if (ticket.status === "PAUSED_FOR_HUMAN") {
      await handleApprovalTicket(ticket);
      return;
    }
    // Dismiss any active popup once the ticket is resolved elsewhere
    if (ticket.id && activeDialogs.has(ticket.id)) {
      dismissDialog(ticket.id);
    }
  }

  return {
    name: "desktop",
    start() {
      stopped = false;
    },
    async stop() {
      stopped = true;
      for (const id of Array.from(activeDialogs.keys())) {
        dismissDialog(id);
      }
    },
    notify,
    activeCount() {
      return activeDialogs.size;
    },
  };
}
