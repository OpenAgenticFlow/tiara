/** Desktop UX commands: `opentiara open` and the macOS menu bar helper. */
import fs from "node:fs";
import http from "node:http";
import { fileURLToPath } from "node:url";
import { openInDefaultBrowser } from "../../core/onboarding.mjs";
import {
  buildMacOsMenuBarApp,
  getMacOsMenuBarStatus,
  installMacOsMenuBarLoginItem,
  startMacOsMenuBar,
  stopMacOsMenuBar,
  uninstallMacOsMenuBarLoginItem,
} from "../../../desktop/macos-menubar/index.mjs";
import { DEFAULT_RUNTIME_PATH } from "../shared.mjs";

export async function cmdOpen(opts) {
  let runtime = null;
  try {
    if (fs.existsSync(DEFAULT_RUNTIME_PATH)) {
      runtime = JSON.parse(fs.readFileSync(DEFAULT_RUNTIME_PATH, "utf8"));
    }
  } catch {
    runtime = null;
  }
  const hubUrl = String(
    opts["hub-url"] || process.env.OPENTIARA_HUB_URL || runtime?.baseUrl || "http://127.0.0.1:7742",
  ).replace(/\/+$/, "");
  const token = String(
    opts.token || process.env.OPENTIARA_HUB_TOKEN || process.env.OPENTIARA_TOKEN || runtime?.token || "",
  ).trim();
  if (!token) {
    throw new Error(
      "OpenTiara Hub is not running (or no token found in ~/.opentiara/runtime.json). Start it with: npx -y opentiara start",
    );
  }
  const ticketId = typeof opts.ticket === "string" && opts.ticket.trim() ? opts.ticket.trim() : null;
  const view = typeof opts.view === "string" && opts.view.trim() ? opts.view.trim().toLowerCase() : null;

  let res;
  try {
    res = await fetch(`${hubUrl}/api/auth/local-link`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ticketId, view }),
      signal: AbortSignal.timeout(5000),
    });
  } catch (err) {
    throw new Error(
      `Could not reach OpenTiara Hub at ${hubUrl} (${err?.message || "offline"}). Start it with: npx -y opentiara start`,
    );
  }
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new Error(`OpenTiara Hub rejected local-link request (HTTP ${res.status}): ${body.slice(0, 160)}`);
  }
  const data = await res.json();
  const noOpen = Boolean(opts["no-open"] || opts["dry-run"]);
  if (!noOpen) {
    openInDefaultBrowser(data.url);
  }
  if (opts.json) {
    console.log(JSON.stringify({ ok: true, opened: !noOpen, url: data.url, expiresInSec: data.expiresInSec }, null, 2));
    return;
  }
  console.log(
    noOpen
      ? `OpenTiara Desktop Console 1-click auto-login URL (valid ${data.expiresInSec}s):\n  ${data.url}`
      : `🛡  Opened OpenTiara Desktop Console in your browser (auto-signed-in, no token paste needed).`,
  );
}


export async function cmdMenubar(opts) {
  const action = String(opts._[1] || "start").toLowerCase();
  const forceRebuild = Boolean(opts.rebuild);
  const dryRun = Boolean(opts["dry-run"]);
  const cliPath = fileURLToPath(import.meta.url);

  let result;
  if (action === "status") {
    result = getMacOsMenuBarStatus();
  } else if (action === "build") {
    result = buildMacOsMenuBarApp({ force: forceRebuild, dryRun });
  } else if (action === "start") {
    result = startMacOsMenuBar({ cliPath, forceRebuild, dryRun });
  } else if (action === "stop") {
    result = stopMacOsMenuBar();
  } else if (action === "install") {
    result = installMacOsMenuBarLoginItem({ cliPath, forceRebuild, dryRun });
  } else if (action === "uninstall") {
    result = uninstallMacOsMenuBarLoginItem();
  } else {
    throw new Error(
      `Unknown menubar subcommand "${action}". Use: start | stop | status | build | install | uninstall`,
    );
  }

  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (action === "status") {
    if (!result.supported) {
      console.log(`macOS Menu Bar agent is not supported on ${result.platform}.`);
      return;
    }
    console.log(
      `OpenTiara Menu Bar: ${result.running ? `RUNNING (pid ${result.pid})` : "STOPPED"} · App: ${
        result.built ? (result.upToDate ? "built (up-to-date)" : "built (stale)") : "not built"
      } · Login item: ${result.loginItemInstalled ? "installed" : "off"}`,
    );
    return;
  }
  if (action === "build") {
    console.log(
      result.dryRun
        ? `[dry-run] Would ${result.rebuilt ? "compile" : "reuse"} ${result.appPath}`
        : `🛡  ${result.rebuilt ? "Compiled" : "Up-to-date"}: ${result.appPath}`,
    );
    return;
  }
  if (action === "start") {
    if (result.dryRun) {
      console.log(`[dry-run] Would launch ${result.appPath}`);
    } else if (result.alreadyRunning) {
      console.log(`🛡  OpenTiara Menu Bar is already running (pid ${result.pid}).`);
    } else {
      console.log(
        `🛡  OpenTiara Menu Bar launched in the top-right status bar${result.pid ? ` (pid ${result.pid})` : ""}.`,
      );
    }
    return;
  }
  if (action === "stop") {
    console.log(
      result.stopped
        ? `Stopped OpenTiara Menu Bar (pid ${result.pid}).`
        : "OpenTiara Menu Bar was not running.",
    );
    return;
  }
  if (action === "install") {
    console.log(
      result.dryRun
        ? `[dry-run] Would install LaunchAgent at ${result.launchAgentPath}`
        : `🛡  Installed Menu Bar Login Item: ${result.launchAgentPath}${result.loaded ? " (loaded)" : ""}`,
    );
    return;
  }
  console.log(
    result.removed
      ? `Removed Menu Bar Login Item: ${result.launchAgentPath}`
      : "Menu Bar Login Item was not installed.",
  );
}

