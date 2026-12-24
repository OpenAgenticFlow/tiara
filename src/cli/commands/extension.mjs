/** Chrome extension manifest & native messaging host commands. */
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";
import {
  createNativeHostBridge,
  generateNativeMessagingManifest,
  getExtensionInstallStatus,
  installNativeMessagingHost,
  resolveBundledExtensionDir,
} from "../../nodes/index.mjs";
import { DEFAULT_RUNTIME_PATH, probeRunningHub } from "../shared.mjs";

export async function cmdExtension(opts) {
  const sub = String(opts._[1] || "install").toLowerCase();
  const cliPath = fileURLToPath(import.meta.url);

  if (sub === "path") {
    const extensionDir = resolveBundledExtensionDir();
    const ready =
      fs.existsSync(path.join(extensionDir, "manifest.json")) &&
      fs.existsSync(path.join(extensionDir, "background.js"));
    if (opts.json) {
      console.log(JSON.stringify({ extensionDir, ready }, null, 2));
    } else {
      console.log(extensionDir);
    }
    return;
  }

  if (sub === "status") {
    const status = getExtensionInstallStatus();
    let hubConnected = false;
    try {
      const running = await probeRunningHub(DEFAULT_RUNTIME_PATH);
      if (running) {
        const res = await fetch(`${running.baseUrl}/api/status`, {
          headers: { Authorization: `Bearer ${running.token}` },
          signal: AbortSignal.timeout(1500),
        });
        if (res.ok) {
          const data = await res.json();
          hubConnected = Boolean(data?.extensionBridge?.connected);
        }
      }
    } catch {
      hubConnected = false;
    }
    const out = { ...status, hubConnected };
    if (opts.json) {
      console.log(JSON.stringify(out, null, 2));
      return;
    }
    console.log("OpenTiara Zero-CDP Chrome MV3 Extension Status\n");
    console.log(`  Bundled Extension : ${out.bundledDir} (${out.bundledReady ? "ready" : "missing"})`);
    console.log(`  Native Host Bin   : ${out.wrapperPath} (${out.wrapperInstalled ? "installed" : "not installed"})`);
    console.log(
      `  Browser Manifests : ${
        out.installedManifests.length > 0
          ? out.installedManifests.map((m) => `${m.browser} (${m.manifestPath})`).join(", ")
          : "none installed"
      }`,
    );
    console.log(`  Live Hub Bridge   : ${out.hubConnected ? "Connected" : "Not connected"}`);
    return;
  }

  if (sub === "install") {
    const extensionDir = resolveBundledExtensionDir();
    let extensionId = String(opts["extension-id"] || opts.id || "").trim();
    const browser = String(opts.browser || "chrome").trim();

    if (!extensionId && !opts.json && process.stdin.isTTY && process.stdout.isTTY) {
      console.log("\nOpenTiara Zero-CDP Chrome MV3 Extension — 1-Click Installer\n");
      console.log("  1. Open chrome://extensions -> enable Developer mode -> click Load unpacked");
      console.log(`  2. Select folder: ${extensionDir}`);
      console.log("  3. Copy the 32-character Extension ID shown on the OpenTiara Companion card.\n");
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      try {
        extensionId = (await rl.question("Paste 32-char Chrome Extension ID: ")).trim();
      } finally {
        rl.close();
      }
    }

    const installed = installNativeMessagingHost({
      extensionId,
      cliPath,
      browser,
      dryRun: Boolean(opts["dry-run"]),
    });

    if (opts.json) {
      console.log(JSON.stringify(installed, null, 2));
      return;
    }

    console.log(
      `${installed.dryRun ? "[dry-run] Would install" : "Installed"} OpenTiara Native Messaging host wrapper: ${installed.wrapperPath}`,
    );
    for (const m of installed.manifests) {
      console.log(`  ✓ ${m.label}: ${m.manifestPath}`);
    }
    if (installed.windowsRegistryHints.length > 0) {
      console.log("\nWindows Registry registration (run once in PowerShell/CMD):");
      for (const hint of installed.windowsRegistryHints) {
        console.log(`  ${hint}`);
      }
    }
    console.log("\nDone! Reload the extension in chrome://extensions while `opentiara start` is running.");
    return;
  }

  if (sub !== "manifest") {
    throw new Error(
      `Unknown extension subcommand "${sub}". Use: opentiara extension <install|manifest|path|status>`,
    );
  }
  const extensionId = String(opts["extension-id"] || opts.id || "").trim();
  const hostPath = String(opts["host-path"] || cliPath);
  const generated = generateNativeMessagingManifest({
    hostPath,
    extensionId,
  });

  if (!opts["dry-run"]) {
    fs.mkdirSync(path.dirname(generated.manifestPath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      generated.manifestPath,
      `${JSON.stringify(generated.manifest, null, 2)}\n`,
      { mode: 0o600 },
    );
  }

  if (opts.json) {
    console.log(JSON.stringify({ dryRun: Boolean(opts["dry-run"]), ...generated }, null, 2));
  } else {
    console.log(`${opts["dry-run"] ? "[dry-run] Would write" : "Wrote"} Native Messaging manifest: ${generated.manifestPath}`);
    console.log(JSON.stringify(generated.manifest, null, 2));
  }
}


export async function cmdNativeHost(opts) {
  // CRITICAL: stdout is strictly reserved for 4-byte LE framed Chrome Native Messaging JSON.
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
  );
  const token = String(
    opts.token || process.env.OPENTIARA_HUB_TOKEN || runtime?.token || "",
  );
  if (!token) {
    process.stderr.write(
      "[opentiara-native-host] Missing Hub Bearer token. Run `opentiara start` first or pass --token.\n",
    );
    process.exit(1);
  }
  const hostBridge = createNativeHostBridge({
    hubUrl,
    token,
  });
  hostBridge.start();

  const shutdown = () => {
    hostBridge.stop();
    process.exit(0);
  };
  process.stdin.on("end", shutdown);
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

