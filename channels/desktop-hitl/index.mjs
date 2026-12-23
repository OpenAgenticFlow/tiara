import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const DEFAULT_ICON_PNG = path.join(REPO_ROOT, "docs", "assets", "opentiara-icon.png");

/**
 * Safely escapes untrusted text for embedding inside an AppleScript double-quoted string.
 * Strips ASCII control characters (except newline) so adversarial tool inputs can never
 * break out of the string literal or inject AppleScript commands.
 */
export function escapeAppleScriptString(raw, maxLen = 400) {
  const cleaned = String(raw ?? "")
    .replace(/\r\n?/g, "\n")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, " ")
    .trim()
    .slice(0, maxLen);
  return cleaned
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
  const agent = String(ticket?.agent || "AI Agent").slice(0, 60);
  const action = String(ticket?.action || ticket?.kind || "sensitive_action").slice(0, 80);
  const risk = String(ticket?.riskLevel || "high").toUpperCase();
  const summary = String(ticket?.summary || "An AI agent requested human approval.").slice(0, 320);
  const origin = ticket?.origin ? `\nTarget: ${String(ticket.origin).slice(0, 120)}` : "";

  const message = [
    `Agent: ${agent}`,
    `Action: ${action}  [Risk: ${risk}]${origin}`,
    "",
    "What the AI wants to do:",
    summary,
    "",
    "OpenTiara paused this action before execution.",
    "Click Approve Once to allow it, Block to cancel it, or Open Console to inspect details.",
  ].join("\n");

  const safeMsg = escapeAppleScriptString(message, 900);
  const safeTitle = escapeAppleScriptString("OpenTiara — Action Approval Required", 100);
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
  const ruleId = String(alert?.ruleId || alert?.action || "FW").slice(0, 24);
  const severity = String(alert?.severity || alert?.riskLevel || "critical").toUpperCase();
  const latency =
    typeof alert?.latencyMs === "number" ? ` (${alert.latencyMs.toFixed(2)}ms)` : "";
  const agent = String(alert?.agent || "AI Agent").slice(0, 48);
  const source = String(alert?.attribution?.label || alert?.toolName || agent).slice(0, 100);
  const target = String(alert?.targetSummary || "").slice(0, 200);
  const reason = String(alert?.reason || alert?.summary || "Blocked by OpenTiara firewall policy.").slice(0, 220);

  const lines = [
    `Rule: [${ruleId}]${latency} · ${severity}`,
    `Source: ${agent} (${source})`,
  ];
  if (target) lines.push(`Blocked Target: ${target}`);
  lines.push(`Why blocked: ${reason}`, "");
  lines.push(
    includeAllowButton
      ? "Blocked before execution. Keep Blocked to stay safe, Always Allow if trusted, or Open Console to review."
      : "Blocked before execution. Open OpenTiara Console (`npx -y opentiara open`) to inspect or allowlist.",
  );

  const safeMsg = escapeAppleScriptString(lines.join("\n"), 900);
  const safeTitle = escapeAppleScriptString("OpenTiara Firewall Blocked", 100);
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
 * Derives the best `{ kind, value }` allowlist rule when the user clicks "Always Allow"
 * on a firewall block dialog.
 */
export function deriveFirewallAllowTarget(alert) {
  const category = String(alert?.category || "").toLowerCase();
  const target = String(alert?.targetSummary || "").trim();
  const toolName = String(alert?.toolName || alert?.attribution?.tool || "").trim();

  if (category === "secret_file" && target) {
    const firstToken = target.split(/\s+->\s+|\s+/)[0]?.trim();
    if (firstToken) return { kind: "path", value: firstToken };
  }
  const urlMatch = target.match(/https?:\/\/([^/\s:]+)/i);
  if (urlMatch?.[1]) {
    return { kind: "domain", value: urlMatch[1].toLowerCase() };
  }
  if (toolName) {
    return { kind: "tool", value: toolName };
  }
  if (target) {
    return { kind: "path", value: target.slice(0, 120) };
  }
  return null;
}

/**
 * Detached offline fallback dialog used ONLY when OpenTiara Hub is offline and a hook
 * hard-blocks an action on macOS. Never uses `display notification`.
 */
export function showDetachedOfflineFirewallDialog(
  agent,
  result,
  {
    platform = process.platform,
    env = process.env,
    spawnFn = spawn,
    icnsPath = null,
  } = {},
) {
  if (
    platform !== "darwin" ||
    env.OPENTIARA_NOTIFY_DESKTOP === "0" ||
    env.OPENTIARA_DESKTOP_HITL === "0" ||
    env.CI === "true" ||
    env.NODE_ENV === "test"
  ) {
    return false;
  }
  try {
    const resolvedIcns = icnsPath || ensureMacOsIcns({ platform });
    const script = buildFirewallDialogScript(
      {
        agent,
        ruleId: result?.ruleId,
        severity: result?.severity,
        latencyMs: result?.latencyMs,
        attribution: result?.attribution,
        targetSummary: result?.targetSummary,
        reason: result?.reason,
      },
      { icnsPath: resolvedIcns, timeoutSec: 20, includeAllowButton: false },
    );
    const child = spawnFn("osascript", ["-e", script], {
      detached: true,
      stdio: "ignore",
      shell: false,
    });
    child.unref?.();
    return true;
  } catch {
    return false;
  }
}

/**
 * First-class Desktop HITL & Little Snitch Interactive Prompt Channel.
 *
 * Replaces broken iconless `osascript display notification` banners with real interactive
 * macOS dialogs carrying OpenTiara's icon and unmistakable Approve / Block / Allow /
 * Open Console buttons.
 */
export function createDesktopChannel({
  handoffQueue,
  openConsoleFn = null,
  allowFirewallFn = null,
  platform = process.platform,
  env = process.env,
  spawnFn = spawn,
  icnsPath = null,
  dedupeCooldownMs = 4000,
  logger = console.error,
} = {}) {
  const activeDialogs = new Map();
  const recentFirewallAlerts = new Map();
  let stopped = false;
  let cachedIcns = icnsPath;

  function resolveIcon() {
    if (cachedIcns === null && platform === "darwin") {
      cachedIcns = ensureMacOsIcns({ platform }) || "";
    }
    return cachedIcns || null;
  }

  function isEnabled() {
    if (stopped) return false;
    if (platform !== "darwin") return false;
    if (env.OPENTIARA_DESKTOP_HITL === "0" || env.OPENTIARA_NOTIFY_DESKTOP === "0") return false;
    return true;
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

  function spawnOsascriptDialog(script, { trackingKey = null } = {}) {
    return new Promise((resolve) => {
      let stdout = "";
      let stderr = "";
      let child;
      try {
        child = spawnFn("osascript", ["-e", script], {
          stdio: ["ignore", "pipe", "pipe"],
          shell: false,
        });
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
        resolve({ code: 1, stdout, stderr: err?.message || "osascript_error" });
      });
      child.on("close", (code) => {
        if (trackingKey && activeDialogs.get(trackingKey) === child) {
          activeDialogs.delete(trackingKey);
        }
        resolve({ code: code ?? 1, stdout, stderr });
      });
    });
  }

  async function handleApprovalTicket(ticket) {
    if (activeDialogs.has(ticket.id)) return;
    const remainingSec = ticket.expiresAt
      ? Math.max(5, Math.round((ticket.expiresAt - Date.now()) / 1000))
      : 180;
    const script = buildApprovalDialogScript(ticket, {
      icnsPath: resolveIcon(),
      timeoutSec: remainingSec,
    });
    const res = await spawnOsascriptDialog(script, { trackingKey: ticket.id });
    if (stopped) return;

    // Verify ticket is still pending before applying user decision
    const current = handoffQueue?.getTicket?.(ticket.id);
    if (current && current.status !== "PAUSED_FOR_HUMAN") return;

    const { button, gaveUp } = parseDialogButton(res.stdout);
    if (gaveUp) return;

    if (button === "Approve Once") {
      try {
        await handoffQueue?.approve?.(ticket.id, { note: "Approved via macOS Desktop Prompt" });
      } catch (err) {
        logger?.(`[channel:desktop] approve failed (${err?.code || err?.message}); opening console...`);
        await Promise.resolve(openConsoleFn?.({ ticketId: ticket.id })).catch(() => {});
      }
      return;
    }

    if (button === "Open Console") {
      await Promise.resolve(openConsoleFn?.({ ticketId: ticket.id })).catch((err) => {
        logger?.(`[channel:desktop] openConsole failed: ${err?.message || "error"}`);
      });
      return;
    }

    if (button === "Block" || /user canceled/i.test(res.stderr)) {
      try {
        await handoffQueue?.reject?.(ticket.id, { note: "Blocked via macOS Desktop Prompt" });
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
    const script = buildFirewallDialogScript(alert, {
      icnsPath: resolveIcon(),
      timeoutSec: 30,
      includeAllowButton: Boolean(allowTarget && typeof allowFirewallFn === "function"),
    });
    const res = await spawnOsascriptDialog(script);
    if (stopped) return;

    const { button } = parseDialogButton(res.stdout);
    if (button === "Open Console") {
      await Promise.resolve(openConsoleFn?.({ view: "firewall" })).catch((err) => {
        logger?.(`[channel:desktop] openConsole failed: ${err?.message || "error"}`);
      });
    } else if (button === "Always Allow" && allowTarget && typeof allowFirewallFn === "function") {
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
