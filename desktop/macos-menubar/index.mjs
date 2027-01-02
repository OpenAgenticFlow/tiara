import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ensureMacOsIcns } from "../../channels/desktop-hitl/index.mjs";
import { openvetoHome } from "../../src/core/paths.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");

export const MACOS_MENUBAR_BUNDLE_ID = "dev.opentiara.menubar";
export const MACOS_MENUBAR_SWIFT_PATH = path.join(__dirname, "OpenVetoMenuBar.swift");
export const MACOS_MENUBAR_ICON_PNG_PATH = path.join(REPO_ROOT, "docs", "assets", "openveto-icon.png");
export const MACOS_MENUBAR_APP_NAME = "OpenVetoMenuBar.app";
export const MACOS_MENUBAR_EXECUTABLE = "OpenVetoMenuBar";

function escapeXml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function readPackageVersion() {
  try {
    const pkgPath = path.join(REPO_ROOT, "package.json");
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    return String(pkg.version || "0.9.0");
  } catch {
    return "0.9.0";
  }
}

export function getMacOsMenuBarPaths({ homeDir = os.homedir(), label = MACOS_MENUBAR_BUNDLE_ID } = {}) {
  const stateDir = openvetoHome({ homeDir });
  const appPath = path.join(stateDir, MACOS_MENUBAR_APP_NAME);
  const contentsDir = path.join(appPath, "Contents");
  const macOsDir = path.join(contentsDir, "MacOS");
  const resourcesDir = path.join(contentsDir, "Resources");
  const binaryPath = path.join(macOsDir, MACOS_MENUBAR_EXECUTABLE);
  const plistPath = path.join(contentsDir, "Info.plist");
  const hashPath = path.join(stateDir, "menubar.source-sha256");
  const pidPath = path.join(stateDir, "menubar.pid");
  const logDir = path.join(stateDir, "logs");
  const launchAgentPath = path.join(homeDir, "Library", "LaunchAgents", `${label}.plist`);
  return {
    stateDir,
    appPath,
    contentsDir,
    macOsDir,
    resourcesDir,
    binaryPath,
    plistPath,
    hashPath,
    pidPath,
    logDir,
    launchAgentPath,
  };
}

export function generateMenuBarInfoPlist({
  version = readPackageVersion(),
  bundleId = MACOS_MENUBAR_BUNDLE_ID,
  iconFile = "opentiara",
} = {}) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>${escapeXml(MACOS_MENUBAR_EXECUTABLE)}</string>
  <key>CFBundleIconFile</key>
  <string>${escapeXml(iconFile)}</string>
  <key>CFBundleIdentifier</key>
  <string>${escapeXml(bundleId)}</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>OpenVeto</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${escapeXml(version)}</string>
  <key>CFBundleVersion</key>
  <string>${escapeXml(version)}</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
`;
}

export function generateMenuBarLaunchAgentPlist({
  binaryPath,
  cliPath,
  nodeBin = process.execPath,
  homeDir = os.homedir(),
  label = MACOS_MENUBAR_BUNDLE_ID,
} = {}) {
  if (!binaryPath) throw new Error("binaryPath is required.");
  const logFile = path.join(homeDir, ".opentiara", "logs", "menubar.log");
  const args = [binaryPath];
  if (cliPath) args.push("--cli", cliPath);
  if (nodeBin) args.push("--node", nodeBin);
  const argsXml = args.map((a) => `    <string>${escapeXml(a)}</string>`).join("\n");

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
  <false/>
  <key>StandardOutPath</key>
  <string>${escapeXml(logFile)}</string>
  <key>StandardErrorPath</key>
  <string>${escapeXml(logFile)}</string>
</dict>
</plist>
`;
}

export function computeSwiftSourceHash(swiftPath = MACOS_MENUBAR_SWIFT_PATH) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(swiftPath));
  if (swiftPath === MACOS_MENUBAR_SWIFT_PATH && fs.existsSync(MACOS_MENUBAR_ICON_PNG_PATH)) {
    hash.update(fs.readFileSync(MACOS_MENUBAR_ICON_PNG_PATH));
  }
  return hash.digest("hex");
}

export function isProcessAlive(pid) {
  const num = Number(pid);
  if (!Number.isInteger(num) || num <= 0) return false;
  try {
    process.kill(num, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

function readLivePid(pidPath) {
  try {
    if (!fs.existsSync(pidPath)) return null;
    const raw = fs.readFileSync(pidPath, "utf8").trim();
    const pid = Number(raw);
    if (!Number.isInteger(pid) || pid <= 0) return null;
    return isProcessAlive(pid) ? pid : null;
  } catch {
    return null;
  }
}

export function buildMacOsMenuBarApp({
  homeDir = os.homedir(),
  swiftPath = MACOS_MENUBAR_SWIFT_PATH,
  version = readPackageVersion(),
  force = false,
  dryRun = false,
  platform = process.platform,
  spawnSyncFn = spawnSync,
} = {}) {
  if (platform !== "darwin") {
    throw new Error(
      `Native macOS Menu Bar app is only supported on macOS (current platform: ${platform}).`,
    );
  }
  const paths = getMacOsMenuBarPaths({ homeDir });
  const sourceHash = computeSwiftSourceHash(swiftPath);
  const existingHash = fs.existsSync(paths.hashPath)
    ? fs.readFileSync(paths.hashPath, "utf8").trim()
    : "";
  const alreadyBuilt = fs.existsSync(paths.binaryPath) && existingHash === sourceHash;

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      rebuilt: !alreadyBuilt || Boolean(force),
      appPath: paths.appPath,
      binaryPath: paths.binaryPath,
      plistPath: paths.plistPath,
      sourceHash,
    };
  }

  if (alreadyBuilt && !force) {
    return {
      ok: true,
      rebuilt: false,
      appPath: paths.appPath,
      binaryPath: paths.binaryPath,
      sourceHash,
    };
  }

  if (!fs.existsSync("/usr/bin/swiftc")) {
    throw new Error(
      "macOS Swift compiler (/usr/bin/swiftc) not found. Install Command Line Tools with: xcode-select --install",
    );
  }

  fs.mkdirSync(paths.macOsDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(paths.resourcesDir, { recursive: true, mode: 0o700 });

  const infoPlist = generateMenuBarInfoPlist({ version });
  fs.writeFileSync(paths.plistPath, infoPlist, { mode: 0o644 });

  if (fs.existsSync(MACOS_MENUBAR_ICON_PNG_PATH)) {
    fs.copyFileSync(
      MACOS_MENUBAR_ICON_PNG_PATH,
      path.join(paths.resourcesDir, "openveto-icon.png"),
    );
  }

  const icnsPath = ensureMacOsIcns({
    cacheDir: paths.stateDir,
    platform,
    spawnSyncFn,
  });
  if (icnsPath && fs.existsSync(icnsPath)) {
    fs.copyFileSync(icnsPath, path.join(paths.resourcesDir, "opentiara.icns"));
  }

  const res = spawnSyncFn(
    "/usr/bin/swiftc",
    ["-O", "-framework", "Cocoa", swiftPath, "-o", paths.binaryPath],
    {
      encoding: "utf8",
      timeout: 60_000,
      shell: false,
    },
  );
  if (!res || res.status !== 0) {
    const detail = String(res?.stderr || res?.stdout || res?.error?.message || "swiftc failed").trim();
    throw new Error(`Failed to compile OpenVetoMenuBar: ${detail.slice(0, 600)}`);
  }

  fs.writeFileSync(paths.hashPath, `${sourceHash}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(paths.binaryPath, 0o755);
  } catch {
    // ignore chmod errors
  }

  return {
    ok: true,
    rebuilt: true,
    appPath: paths.appPath,
    binaryPath: paths.binaryPath,
    sourceHash,
  };
}

export function getMacOsMenuBarStatus({
  homeDir = os.homedir(),
  platform = process.platform,
  swiftPath = MACOS_MENUBAR_SWIFT_PATH,
} = {}) {
  const paths = getMacOsMenuBarPaths({ homeDir });
  if (platform !== "darwin") {
    return {
      supported: false,
      platform,
      built: false,
      upToDate: false,
      running: false,
      pid: null,
      loginItemInstalled: false,
      appPath: paths.appPath,
      binaryPath: paths.binaryPath,
      pidPath: paths.pidPath,
      launchAgentPath: paths.launchAgentPath,
    };
  }
  const built = fs.existsSync(paths.binaryPath);
  let upToDate = false;
  if (built && fs.existsSync(paths.hashPath) && fs.existsSync(swiftPath)) {
    const expected = computeSwiftSourceHash(swiftPath);
    const actual = fs.readFileSync(paths.hashPath, "utf8").trim();
    upToDate = expected === actual;
  }
  const pid = readLivePid(paths.pidPath);
  const loginItemInstalled = fs.existsSync(paths.launchAgentPath);
  return {
    supported: true,
    platform,
    built,
    upToDate,
    running: pid !== null,
    pid,
    loginItemInstalled,
    appPath: paths.appPath,
    binaryPath: paths.binaryPath,
    pidPath: paths.pidPath,
    launchAgentPath: paths.launchAgentPath,
  };
}

export function startMacOsMenuBar({
  homeDir = os.homedir(),
  cliPath = path.join(REPO_ROOT, "src", "cli.mjs"),
  nodeBin = process.execPath,
  forceRebuild = false,
  dryRun = false,
  platform = process.platform,
  spawnFn = spawn,
  spawnSyncFn = spawnSync,
} = {}) {
  if (platform !== "darwin") {
    throw new Error(
      `Native macOS Menu Bar app is only supported on macOS (current platform: ${platform}).`,
    );
  }
  const paths = getMacOsMenuBarPaths({ homeDir });
  const existingPid = readLivePid(paths.pidPath);
  if (existingPid !== null && !forceRebuild) {
    return {
      ok: true,
      started: false,
      alreadyRunning: true,
      pid: existingPid,
      appPath: paths.appPath,
      binaryPath: paths.binaryPath,
    };
  }

  const buildResult = buildMacOsMenuBarApp({
    homeDir,
    force: forceRebuild,
    dryRun,
    platform,
    spawnSyncFn,
  });

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      started: false,
      alreadyRunning: existingPid !== null,
      rebuilt: buildResult.rebuilt,
      appPath: paths.appPath,
      binaryPath: paths.binaryPath,
    };
  }

  if (existingPid !== null && forceRebuild) {
    stopMacOsMenuBar({ homeDir, platform });
  }

  const args = ["--pid-file", paths.pidPath];
  if (cliPath) args.push("--cli", cliPath);
  if (nodeBin) args.push("--node", nodeBin);

  const child = spawnFn(paths.binaryPath, args, {
    detached: true,
    stdio: "ignore",
    shell: false,
  });
  child.unref?.();

  const pid = child.pid ?? null;
  if (pid) {
    fs.mkdirSync(paths.stateDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(paths.pidPath, `${pid}\n`, { mode: 0o600 });
  }

  return {
    ok: true,
    started: true,
    alreadyRunning: false,
    rebuilt: buildResult.rebuilt,
    pid,
    appPath: paths.appPath,
    binaryPath: paths.binaryPath,
  };
}

export function stopMacOsMenuBar({
  homeDir = os.homedir(),
  platform = process.platform,
} = {}) {
  const paths = getMacOsMenuBarPaths({ homeDir });
  if (platform !== "darwin") {
    return { ok: false, stopped: false, pid: null, supported: false };
  }
  const pid = readLivePid(paths.pidPath);
  let stopped = false;
  if (pid !== null) {
    try {
      process.kill(pid, "SIGTERM");
      stopped = true;
    } catch {
      stopped = false;
    }
  }
  try {
    if (fs.existsSync(paths.pidPath)) fs.unlinkSync(paths.pidPath);
  } catch {
    // ignore cleanup error
  }
  return { ok: true, stopped, pid, supported: true };
}

export function installMacOsMenuBarLoginItem({
  homeDir = os.homedir(),
  cliPath = path.join(REPO_ROOT, "src", "cli.mjs"),
  nodeBin = process.execPath,
  forceRebuild = false,
  dryRun = false,
  platform = process.platform,
  spawnSyncFn = spawnSync,
} = {}) {
  if (platform !== "darwin") {
    throw new Error(
      `Native macOS Menu Bar login item is only supported on macOS (current platform: ${platform}).`,
    );
  }
  const paths = getMacOsMenuBarPaths({ homeDir });
  const buildResult = buildMacOsMenuBarApp({
    homeDir,
    force: forceRebuild,
    dryRun,
    platform,
    spawnSyncFn,
  });
  const content = generateMenuBarLaunchAgentPlist({
    binaryPath: paths.binaryPath,
    cliPath,
    nodeBin,
    homeDir,
  });
  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      installed: false,
      rebuilt: buildResult.rebuilt,
      launchAgentPath: paths.launchAgentPath,
      content,
    };
  }
  fs.mkdirSync(paths.logDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.dirname(paths.launchAgentPath), { recursive: true });
  fs.writeFileSync(paths.launchAgentPath, content, { mode: 0o600 });

  const loadRes = spawnSyncFn("launchctl", ["load", "-w", paths.launchAgentPath], {
    encoding: "utf8",
    shell: false,
  });
  return {
    ok: true,
    installed: true,
    loaded: Boolean(loadRes && loadRes.status === 0),
    loadError:
      loadRes && loadRes.status !== 0
        ? String(loadRes.stderr || loadRes.stdout || "").trim()
        : null,
    rebuilt: buildResult.rebuilt,
    appPath: paths.appPath,
    launchAgentPath: paths.launchAgentPath,
  };
}

export function uninstallMacOsMenuBarLoginItem({
  homeDir = os.homedir(),
  platform = process.platform,
  spawnSyncFn = spawnSync,
} = {}) {
  const paths = getMacOsMenuBarPaths({ homeDir });
  if (platform !== "darwin") {
    return { ok: false, uninstalled: false, removed: false, supported: false };
  }
  spawnSyncFn("launchctl", ["unload", "-w", paths.launchAgentPath], {
    stdio: "ignore",
    shell: false,
  });
  let removed = false;
  if (fs.existsSync(paths.launchAgentPath)) {
    fs.unlinkSync(paths.launchAgentPath);
    removed = true;
  }
  return {
    ok: true,
    uninstalled: true,
    removed,
    launchAgentPath: paths.launchAgentPath,
    supported: true,
  };
}
