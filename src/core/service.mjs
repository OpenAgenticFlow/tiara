import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isEphemeralNpxPath, resolvePermanentCliBinary } from "./onboarding.mjs";
import { escapeXml } from "./text.mjs";

export function resolveServiceProgramArgs({
  nodeBin = process.execPath,
  cliPath,
  args = ["start", "--persistent-pair", "--no-qr"],
  platform = process.platform,
  permanentBin = undefined,
} = {}) {
  if (!cliPath) throw new Error("cliPath is required.");
  if (!isEphemeralNpxPath(cliPath)) {
    return [nodeBin, cliPath, ...args];
  }
  const bin = permanentBin !== undefined ? permanentBin : resolvePermanentCliBinary({ platform });
  if (bin) {
    return [bin, ...args];
  }
  if (platform === "win32") {
    return ["npx", "-y", "opentiara", ...args];
  }
  return ["/usr/bin/env", "npx", "-y", "opentiara", ...args];
}


/**
 * Generates a macOS LaunchAgent plist running OpenTiara Hub persistently in the background.
 */
export function generateLaunchAgentPlist({
  nodeBin = process.execPath,
  cliPath,
  homeDir = os.homedir(),
  args = ["start", "--persistent-pair", "--no-qr"],
  label = "dev.opentiara.hub",
  permanentBin = undefined,
} = {}) {
  if (!cliPath) throw new Error("cliPath is required.");
  const logDir = path.join(homeDir, ".opentiara", "logs");
  const logFile = path.join(logDir, "hub.log");
  const progArgs = resolveServiceProgramArgs({
    nodeBin,
    cliPath,
    args,
    platform: "darwin",
    permanentBin,
  });
  const argsXml = progArgs.map((a) => `    <string>${escapeXml(a)}</string>`).join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${escapeXml(label)}</string>
  <key>ProgramArguments</key>
  <array>
${argsXml}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${escapeXml(logFile)}</string>
  <key>StandardErrorPath</key>
  <string>${escapeXml(logFile)}</string>
</dict>
</plist>
`;
}

/**
 * Generates a hardened Linux systemd user service unit for OpenTiara Hub.
 */
export function generateSystemdUserUnit({
  nodeBin = process.execPath,
  cliPath,
  args = ["start", "--persistent-pair", "--no-qr"],
  permanentBin = undefined,
} = {}) {
  if (!cliPath) throw new Error("cliPath is required.");
  const progArgs = resolveServiceProgramArgs({
    nodeBin,
    cliPath,
    args,
    platform: "linux",
    permanentBin,
  });
  const execLine = progArgs
    .map((part) => (/\s/.test(part) ? `"${part.replace(/"/g, '\\"')}"` : part))
    .join(" ");

  return `[Unit]
Description=OpenTiara Human Sidecar Hub (Local-First MCP & Pocket Inbox)
After=network-online.target

[Service]
Type=simple
ExecStart=${execLine}
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=default.target
`;
}

/**
 * Generates a Windows Task Scheduler (`schtasks`) command spec for user-logon execution.
 */
export function generateWindowsTaskSpec({
  nodeBin = process.execPath,
  cliPath,
  args = ["start", "--persistent-pair", "--no-qr"],
  taskName = "OpenTiaraHub",
  permanentBin = undefined,
} = {}) {
  if (!cliPath) throw new Error("cliPath is required.");
  const progArgs = resolveServiceProgramArgs({
    nodeBin,
    cliPath,
    args,
    platform: "win32",
    permanentBin,
  });
  const tr = progArgs
    .map((part) => (/\s/.test(part) ? `"${part}"` : part))
    .join(" ");

  return {
    taskName,
    createArgs: ["/Create", "/TN", taskName, "/SC", "ONLOGON", "/RL", "LIMITED", "/F", "/TR", tr],
    deleteArgs: ["/Delete", "/TN", taskName, "/F"],
    queryArgs: ["/Query", "/TN", taskName],
  };
}

export function getServiceDefinition({
  platform = process.platform,
  homeDir = os.homedir(),
  nodeBin = process.execPath,
  cliPath,
  args = ["start", "--persistent-pair", "--no-qr"],
} = {}) {
  if (platform === "darwin") {
    const label = "dev.opentiara.hub";
    const servicePath = path.join(homeDir, "Library", "LaunchAgents", `${label}.plist`);
    return {
      supported: true,
      platform,
      label,
      servicePath,
      content: generateLaunchAgentPlist({ nodeBin, cliPath, homeDir, args, label }),
      loadCmd: ["launchctl", ["load", "-w", servicePath]],
      unloadCmd: ["launchctl", ["unload", "-w", servicePath]],
    };
  }
  if (platform === "linux") {
    const servicePath = path.join(homeDir, ".config", "systemd", "user", "opentiara.service");
    return {
      supported: true,
      platform,
      label: "opentiara.service",
      servicePath,
      content: generateSystemdUserUnit({ nodeBin, cliPath, args }),
      loadCmd: ["systemctl", ["--user", "enable", "--now", "opentiara.service"]],
      unloadCmd: ["systemctl", ["--user", "disable", "--now", "opentiara.service"]],
    };
  }
  if (platform === "win32") {
    const spec = generateWindowsTaskSpec({ nodeBin, cliPath, args });
    return {
      supported: true,
      platform,
      label: spec.taskName,
      servicePath: `Task Scheduler\\${spec.taskName}`,
      content: `schtasks ${spec.createArgs.join(" ")}\n`,
      loadCmd: ["schtasks", spec.createArgs],
      unloadCmd: ["schtasks", spec.deleteArgs],
    };
  }
  return {
    supported: false,
    platform,
    label: null,
    servicePath: null,
    content: "",
    loadCmd: null,
    unloadCmd: null,
  };
}

export function getServiceStatus({
  platform = process.platform,
  homeDir = os.homedir(),
  cliPath = "src/cli.mjs",
  existsSync = fs.existsSync,
  spawnSyncFn = spawnSync,
} = {}) {
  const def = getServiceDefinition({ platform, homeDir, cliPath });
  if (!def.supported) {
    return { supported: false, platform, installed: false, servicePath: null };
  }
  let installed = false;
  if (platform === "win32") {
    try {
      const res = spawnSyncFn("schtasks", ["/Query", "/TN", def.label], {
        stdio: "ignore",
        timeout: 2500,
        shell: false,
      });
      installed = Boolean(res && res.status === 0);
    } catch {
      installed = false;
    }
  } else {
    installed = Boolean(def.servicePath && existsSync(def.servicePath));
  }
  return {
    supported: true,
    platform,
    label: def.label,
    installed,
    servicePath: def.servicePath,
  };
}

export function installService({
  platform = process.platform,
  homeDir = os.homedir(),
  nodeBin = process.execPath,
  cliPath,
  args = ["start", "--persistent-pair", "--no-qr"],
  dryRun = false,
  spawnSyncFn = spawnSync,
} = {}) {
  const def = getServiceDefinition({ platform, homeDir, nodeBin, cliPath, args });
  if (!def.supported) {
    throw new Error(`Background service installation is not supported on platform "${platform}".`);
  }
  if (dryRun) {
    return {
      installed: false,
      dryRun: true,
      platform: def.platform,
      label: def.label,
      servicePath: def.servicePath,
      content: def.content,
    };
  }

  if (platform === "darwin" || platform === "linux") {
    fs.mkdirSync(path.join(homeDir, ".opentiara", "logs"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.dirname(def.servicePath), { recursive: true });
    fs.writeFileSync(def.servicePath, def.content, { mode: 0o600 });
    if (platform === "linux") {
      spawnSyncFn("systemctl", ["--user", "daemon-reload"], { stdio: "ignore", shell: false });
    }
  }

  const [cmd, cmdArgs] = def.loadCmd;
  const res = spawnSyncFn(cmd, cmdArgs, { encoding: "utf8", shell: false });
  return {
    installed: true,
    dryRun: false,
    loaded: res && res.status === 0,
    loadError: res && res.status !== 0 ? String(res.stderr || res.stdout || "").trim() : null,
    platform: def.platform,
    label: def.label,
    servicePath: def.servicePath,
  };
}

export function uninstallService({
  platform = process.platform,
  homeDir = os.homedir(),
  cliPath = "src/cli.mjs",
  spawnSyncFn = spawnSync,
} = {}) {
  const def = getServiceDefinition({ platform, homeDir, cliPath });
  if (!def.supported) {
    throw new Error(`Background service management is not supported on platform "${platform}".`);
  }
  const [cmd, cmdArgs] = def.unloadCmd;
  spawnSyncFn(cmd, cmdArgs, { stdio: "ignore", shell: false });
  let removed = false;
  if ((platform === "darwin" || platform === "linux") && def.servicePath && fs.existsSync(def.servicePath)) {
    fs.unlinkSync(def.servicePath);
    removed = true;
  }
  return {
    uninstalled: true,
    removed,
    platform: def.platform,
    servicePath: def.servicePath,
  };
}
