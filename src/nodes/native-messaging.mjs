import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_STATE_DIR } from "../core/config.mjs";
import { SecurityInvariantError } from "../guard/index.mjs";

export const NATIVE_HOST_NAME = "dev.opentiara.host";
export const CHROME_EXTENSION_ID_RE = /^[a-p]{32}$/;
export const CHROMIUM_BROWSERS = Object.freeze([
  "chrome",
  "brave",
  "edge",
  "arc",
  "chromium",
  "canary",
  "vivaldi",
]);
const MAX_NATIVE_MESSAGE_BYTES = 1024 * 1024; // Chrome native messaging 1 MB cap
const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * Encodes a JSON-serializable object into Chrome's Native Messaging wire format:
 * 4-byte unsigned little-endian length prefix followed by UTF-8 JSON bytes.
 */
export function encodeNativeMessage(obj) {
  const payload = Buffer.from(JSON.stringify(obj), "utf8");
  if (payload.length > MAX_NATIVE_MESSAGE_BYTES) {
    throw new SecurityInvariantError(
      `Native messaging payload exceeds 1 MB limit (${payload.length} bytes).`,
      { code: "NATIVE_MESSAGE_TOO_LARGE", statusCode: 413 },
    );
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32LE(payload.length, 0);
  return Buffer.concat([header, payload]);
}

/**
 * Decodes zero or more Chrome Native Messaging framed messages from a byte buffer.
 * Returns { messages, remainder } so callers can stream across arbitrary chunk boundaries.
 */
export function decodeNativeMessages(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input || []);
  const messages = [];
  let offset = 0;

  while (offset + 4 <= buf.length) {
    const msgLen = buf.readUInt32LE(offset);
    if (msgLen > MAX_NATIVE_MESSAGE_BYTES) {
      throw new SecurityInvariantError(
        `Incoming native message length ${msgLen} exceeds 1 MB cap.`,
        { code: "NATIVE_MESSAGE_TOO_LARGE", statusCode: 413 },
      );
    }
    if (offset + 4 + msgLen > buf.length) {
      break;
    }
    const jsonBytes = buf.subarray(offset + 4, offset + 4 + msgLen);
    messages.push(JSON.parse(jsonBytes.toString("utf8")));
    offset += 4 + msgLen;
  }

  return {
    messages,
    remainder: buf.subarray(offset),
  };
}

/**
 * Resolves the OS-specific Chrome NativeMessagingHosts directory.
 */
export function resolveNativeMessagingDir({
  platform = process.platform,
  homeDir = os.homedir(),
} = {}) {
  if (platform === "darwin") {
    return path.join(homeDir, "Library", "Application Support", "Google", "Chrome", "NativeMessagingHosts");
  }
  if (platform === "win32") {
    return path.join(homeDir, "AppData", "Local", "OpenTiara", "NativeMessagingHosts");
  }
  return path.join(homeDir, ".config", "google-chrome", "NativeMessagingHosts");
}

/**
 * Generates a Chrome Native Messaging host manifest for the OpenTiara MV3 companion extension.
 * Strictly validates the 32-character lowercase [a-p] Chrome extension ID.
 */
export function generateNativeMessagingManifest({
  hostPath,
  extensionId,
  platform = process.platform,
  homeDir = os.homedir(),
} = {}) {
  const id = String(extensionId || "").trim();
  if (!CHROME_EXTENSION_ID_RE.test(id)) {
    throw new SecurityInvariantError(
      'Invalid Chrome extension ID. Expected 32 lowercase characters in range [a-p] (e.g. from chrome://extensions).',
      { code: "INVALID_EXTENSION_ID", statusCode: 400 },
    );
  }
  const resolvedHostPath = String(hostPath || "").trim();
  if (!resolvedHostPath) {
    throw new SecurityInvariantError("hostPath is required for Native Messaging manifest.", {
      code: "INVALID_HOST_PATH",
      statusCode: 400,
    });
  }

  const hostDir = resolveNativeMessagingDir({ platform, homeDir });
  const manifestPath = path.join(hostDir, `${NATIVE_HOST_NAME}.json`);
  const manifest = {
    name: NATIVE_HOST_NAME,
    description: "OpenTiara local Native Messaging host for zero-CDP-flag Blind OTP & Blind Fill injection",
    path: resolvedHostPath,
    type: "stdio",
    allowed_origins: [`chrome-extension://${id}/`],
  };

  return {
    hostName: NATIVE_HOST_NAME,
    manifestPath,
    manifest,
  };
}

function shellSingleQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

export function resolveBundledExtensionDir() {
  return path.resolve(__dirname, "../../extensions/chrome");
}

function getBrowserNativeHostSpec(browserId, { platform = process.platform, homeDir = os.homedir() } = {}) {
  const appSupport = path.join(homeDir, "Library", "Application Support");
  const configDir = path.join(homeDir, ".config");
  const winManifestRoot = path.join(homeDir, "AppData", "Local", "OpenTiara", "NativeMessagingHosts");

  const specs = {
    chrome: {
      browser: "chrome",
      label: "Google Chrome",
      darwin: path.join(appSupport, "Google", "Chrome", "NativeMessagingHosts"),
      linux: path.join(configDir, "google-chrome", "NativeMessagingHosts"),
      win32: winManifestRoot,
      winRegKey: `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
    },
    brave: {
      browser: "brave",
      label: "Brave",
      darwin: path.join(appSupport, "BraveSoftware", "Brave-Browser", "NativeMessagingHosts"),
      linux: path.join(configDir, "BraveSoftware", "Brave-Browser", "NativeMessagingHosts"),
      win32: winManifestRoot,
      winRegKey: `HKCU\\Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
    },
    edge: {
      browser: "edge",
      label: "Microsoft Edge",
      darwin: path.join(appSupport, "Microsoft Edge", "NativeMessagingHosts"),
      linux: path.join(configDir, "microsoft-edge", "NativeMessagingHosts"),
      win32: winManifestRoot,
      winRegKey: `HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
    },
    arc: {
      browser: "arc",
      label: "Arc",
      darwin: path.join(appSupport, "Arc", "User Data", "NativeMessagingHosts"),
      linux: path.join(configDir, "arc", "NativeMessagingHosts"),
      win32: winManifestRoot,
      winRegKey: `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
    },
    chromium: {
      browser: "chromium",
      label: "Chromium",
      darwin: path.join(appSupport, "Chromium", "NativeMessagingHosts"),
      linux: path.join(configDir, "chromium", "NativeMessagingHosts"),
      win32: winManifestRoot,
      winRegKey: `HKCU\\Software\\Chromium\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
    },
    canary: {
      browser: "canary",
      label: "Chrome Canary",
      darwin: path.join(appSupport, "Google", "Chrome Canary", "NativeMessagingHosts"),
      linux: path.join(configDir, "google-chrome-unstable", "NativeMessagingHosts"),
      win32: winManifestRoot,
      winRegKey: `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
    },
    vivaldi: {
      browser: "vivaldi",
      label: "Vivaldi",
      darwin: path.join(appSupport, "Vivaldi", "NativeMessagingHosts"),
      linux: path.join(configDir, "vivaldi", "NativeMessagingHosts"),
      win32: winManifestRoot,
      winRegKey: `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
    },
  };

  const entry = specs[browserId];
  if (!entry) return null;
  const dir = platform === "darwin" ? entry.darwin : platform === "win32" ? entry.win32 : entry.linux;
  return {
    browser: entry.browser,
    label: entry.label,
    dir,
    parentDir: path.dirname(dir),
    manifestPath: path.join(dir, `${NATIVE_HOST_NAME}.json`),
    winRegKey: platform === "win32" ? entry.winRegKey : null,
  };
}

/**
 * Resolves NativeMessagingHosts target directories for one or all detected Chromium browsers.
 */
export function resolveNativeMessagingDirs({
  platform = process.platform,
  homeDir = os.homedir(),
  browser = "chrome",
  existsSync = fs.existsSync,
} = {}) {
  const target = String(browser || "chrome").trim().toLowerCase();
  if (target === "all") {
    const out = [];
    for (const id of CHROMIUM_BROWSERS) {
      const spec = getBrowserNativeHostSpec(id, { platform, homeDir });
      if (!spec) continue;
      if (id === "chrome" || existsSync(spec.parentDir)) {
        out.push(spec);
      }
    }
    return out;
  }
  const spec = getBrowserNativeHostSpec(target, { platform, homeDir });
  if (!spec) {
    throw new SecurityInvariantError(
      `Unknown browser "${browser}". Supported: ${CHROMIUM_BROWSERS.join(", ")}, all.`,
      { code: "INVALID_BROWSER", statusCode: 400 },
    );
  }
  return [spec];
}

/**
 * Generates an executable Native Messaging host wrapper script so Chrome can launch
 * `opentiara native-host` reliably even when Chrome runs with a stripped PATH.
 */
export function createNativeHostWrapper({
  stateDir = DEFAULT_STATE_DIR,
  nodePath = process.execPath,
  cliPath,
  platform = process.platform,
  dryRun = false,
} = {}) {
  const safeNode = String(nodePath || "").trim();
  const safeCli = String(cliPath || "").trim();
  if (!safeNode || /[\r\n\0]/.test(safeNode)) {
    throw new SecurityInvariantError("Valid nodePath is required for Native Messaging host wrapper.", {
      code: "INVALID_HOST_PATH",
      statusCode: 400,
    });
  }
  if (!safeCli || /[\r\n\0]/.test(safeCli)) {
    throw new SecurityInvariantError("Valid cliPath is required for Native Messaging host wrapper.", {
      code: "INVALID_HOST_PATH",
      statusCode: 400,
    });
  }

  const binDir = path.join(stateDir, "bin");
  const isWin = platform === "win32";
  const wrapperPath = path.join(binDir, isWin ? "opentiara-native-host.cmd" : "opentiara-native-host.sh");
  const content = isWin
    ? `@echo off\r\n"${safeNode.replace(/"/g, "")}" "${safeCli.replace(/"/g, "")}" native-host %*\r\n`
    : `#!/bin/sh\nexec ${shellSingleQuote(safeNode)} ${shellSingleQuote(safeCli)} native-host "$@"\n`;

  if (!dryRun) {
    fs.mkdirSync(binDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(wrapperPath, content, { mode: isWin ? 0o600 : 0o700 });
    if (!isWin) {
      try {
        fs.chmodSync(wrapperPath, 0o700);
      } catch {
        // ignore chmod errors on filesystems without POSIX permissions
      }
    }
  }

  return {
    wrapperPath,
    content,
    dryRun: Boolean(dryRun),
  };
}

/**
 * 1-click installer for OpenTiara's Zero-CDP Chrome MV3 Native Messaging host:
 * writes the executable wrapper script + `dev.opentiara.host.json` manifests across
 * one or all detected Chromium browsers.
 */
export function installNativeMessagingHost({
  extensionId,
  stateDir = DEFAULT_STATE_DIR,
  nodePath = process.execPath,
  cliPath,
  browser = "chrome",
  platform = process.platform,
  homeDir = os.homedir(),
  dryRun = false,
  existsSync = fs.existsSync,
} = {}) {
  const id = String(extensionId || "").trim();
  if (!CHROME_EXTENSION_ID_RE.test(id)) {
    throw new SecurityInvariantError(
      'Invalid Chrome extension ID. Expected 32 lowercase characters in range [a-p] (e.g. from chrome://extensions).',
      { code: "INVALID_EXTENSION_ID", statusCode: 400 },
    );
  }

  const targets = resolveNativeMessagingDirs({ platform, homeDir, browser, existsSync });
  const wrapper = createNativeHostWrapper({
    stateDir,
    nodePath,
    cliPath,
    platform,
    dryRun,
  });

  const manifests = [];
  const windowsRegistryHints = [];
  const seenManifestPaths = new Set();

  for (const target of targets) {
    const manifest = {
      name: NATIVE_HOST_NAME,
      description: "OpenTiara local Native Messaging host for zero-CDP-flag Blind OTP & Blind Fill injection",
      path: wrapper.wrapperPath,
      type: "stdio",
      allowed_origins: [`chrome-extension://${id}/`],
    };

    if (!dryRun && !seenManifestPaths.has(target.manifestPath)) {
      fs.mkdirSync(target.dir, { recursive: true, mode: 0o700 });
      fs.writeFileSync(target.manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 });
      try {
        fs.chmodSync(target.manifestPath, 0o600);
      } catch {
        // ignore chmod errors on Windows
      }
    }
    seenManifestPaths.add(target.manifestPath);

    manifests.push({
      browser: target.browser,
      label: target.label,
      manifestPath: target.manifestPath,
      manifest,
    });

    if (target.winRegKey) {
      windowsRegistryHints.push(
        `reg add "${target.winRegKey}" /ve /t REG_SZ /d "${target.manifestPath}" /f`,
      );
    }
  }

  return {
    dryRun: Boolean(dryRun),
    extensionId: id,
    extensionDir: resolveBundledExtensionDir(),
    wrapperPath: wrapper.wrapperPath,
    manifests,
    windowsRegistryHints,
  };
}

/**
 * Inspects local Zero-CDP MV3 extension readiness, native-host wrapper, and browser manifests.
 */
export function getExtensionInstallStatus({
  stateDir = DEFAULT_STATE_DIR,
  platform = process.platform,
  homeDir = os.homedir(),
  existsSync = fs.existsSync,
} = {}) {
  const bundledDir = resolveBundledExtensionDir();
  const bundledReady =
    existsSync(path.join(bundledDir, "manifest.json")) &&
    existsSync(path.join(bundledDir, "background.js"));

  const isWin = platform === "win32";
  const wrapperPath = path.join(
    stateDir,
    "bin",
    isWin ? "opentiara-native-host.cmd" : "opentiara-native-host.sh",
  );
  const wrapperInstalled = existsSync(wrapperPath);

  const detectedBrowsers = resolveNativeMessagingDirs({
    platform,
    homeDir,
    browser: "all",
    existsSync,
  });

  const installedManifests = [];
  const missingBrowsers = [];
  for (const b of detectedBrowsers) {
    if (existsSync(b.manifestPath)) {
      installedManifests.push({
        browser: b.browser,
        label: b.label,
        manifestPath: b.manifestPath,
      });
    } else {
      missingBrowsers.push(b.browser);
    }
  }

  return {
    bundledDir,
    bundledReady,
    wrapperPath,
    wrapperInstalled,
    installedManifests,
    missingBrowsers,
  };
}
