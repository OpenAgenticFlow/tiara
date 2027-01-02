/**
 * Local Chromium discovery, loopback CDP validation, `DevToolsActivePort` parsing,
 * and isolated Chrome profile launcher.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { SecurityInvariantError } from "../../guard/index.mjs";

export const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

/**
 * Ensures Chrome DevTools Protocol endpoints are strictly loopback-bound
 * so unauthenticated browser control is never exposed to a network interface.
 */
export function assertLoopbackCdpUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new SecurityInvariantError("CDP URL is required.", {
      code: "INVALID_CDP_URL",
      statusCode: 400,
    });
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SecurityInvariantError(`Invalid CDP URL: ${rawUrl}`, {
      code: "INVALID_CDP_URL",
      statusCode: 400,
    });
  }

  if (!["http:", "https:", "ws:", "wss:"].includes(parsed.protocol)) {
    throw new SecurityInvariantError(`Unsupported CDP protocol: ${parsed.protocol}`, {
      code: "INVALID_CDP_PROTOCOL",
      statusCode: 400,
    });
  }

  if (!LOOPBACK_HOSTS.has(parsed.hostname)) {
    throw new SecurityInvariantError(
      `Non-loopback CDP host rejected (${parsed.hostname}); bind Chrome CDP strictly to loopback.`,
      { code: "NON_LOOPBACK_CDP", statusCode: 403 },
    );
  }

  return parsed.toString().replace(/\/+$/, "");
}

/**
 * Parses Chrome's `DevToolsActivePort` 2-line file (`<port>\n<wsPath>`) and
 * validates that both the HTTP and browser WebSocket endpoints are strictly loopback.
 */
export function parseDevToolsActivePortFile(content, { host = "127.0.0.1" } = {}) {
  if (typeof content !== "string") {
    throw new SecurityInvariantError("DevToolsActivePort content must be a string.", {
      code: "INVALID_DEVTOOLS_ACTIVE_PORT",
      statusCode: 400,
    });
  }

  const lines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length < 2) {
    throw new SecurityInvariantError("DevToolsActivePort must contain port and WebSocket path.", {
      code: "INVALID_DEVTOOLS_ACTIVE_PORT",
      statusCode: 400,
    });
  }

  const port = Number(lines[0]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new SecurityInvariantError(`Invalid DevToolsActivePort port: ${lines[0]}`, {
      code: "INVALID_DEVTOOLS_ACTIVE_PORT",
      statusCode: 400,
    });
  }

  const wsPath = lines[1];
  if (!wsPath.startsWith("/") || /[\s\r\n\0]/.test(wsPath)) {
    throw new SecurityInvariantError("Invalid DevToolsActivePort WebSocket path.", {
      code: "INVALID_DEVTOOLS_ACTIVE_PORT",
      statusCode: 400,
    });
  }

  const normalizedHost = String(host || "127.0.0.1").trim();
  const displayHost = normalizedHost.includes(":") && !normalizedHost.startsWith("[")
    ? `[${normalizedHost}]`
    : normalizedHost;

  const httpBaseUrl = assertLoopbackCdpUrl(`http://${displayHost}:${port}`);
  const browserWsUrl = assertLoopbackCdpUrl(`ws://${displayHost}:${port}${wsPath}`);

  return { port, wsPath, httpBaseUrl, browserWsUrl };
}

function getDefaultChromeProfileDirs({
  platform = process.platform,
  homeDir = os.homedir(),
  env = process.env,
} = {}) {
  const dirs = [];
  if (homeDir) {
    dirs.push(path.join(homeDir, ".opentiara-chrome-profile"));
  }

  if (platform === "darwin" && homeDir) {
    const appSupport = path.join(homeDir, "Library", "Application Support");
    dirs.push(
      path.join(appSupport, "Google", "Chrome"),
      path.join(appSupport, "Google", "Chrome Canary"),
      path.join(appSupport, "Chromium"),
      path.join(appSupport, "BraveSoftware", "Brave-Browser"),
      path.join(appSupport, "Microsoft Edge"),
    );
  } else if (platform === "win32") {
    const localAppData = env?.LOCALAPPDATA || (homeDir ? path.join(homeDir, "AppData", "Local") : "");
    if (localAppData) {
      dirs.push(
        path.join(localAppData, "Google", "Chrome", "User Data"),
        path.join(localAppData, "Google", "Chrome SxS", "User Data"),
        path.join(localAppData, "Chromium", "User Data"),
        path.join(localAppData, "BraveSoftware", "Brave-Browser", "User Data"),
        path.join(localAppData, "Microsoft", "Edge", "User Data"),
      );
    }
  } else if (homeDir) {
    const configHome = env?.XDG_CONFIG_HOME || path.join(homeDir, ".config");
    dirs.push(
      path.join(configHome, "google-chrome"),
      path.join(configHome, "google-chrome-unstable"),
      path.join(configHome, "chromium"),
      path.join(configHome, "BraveSoftware", "Brave-Browser"),
      path.join(configHome, "microsoft-edge"),
    );
  }

  return dirs;
}

/**
 * Discovers a running local Chromium browser's `DevToolsActivePort` file across
 * standard OS profile directories (for Chrome 136+ zero-flag `--autoConnect` or
 * `chrome://inspect/#remote-debugging` sessions). Strictly loopback-validated.
 */
export function discoverLocalChromeCdp({
  platform = process.platform,
  homeDir = os.homedir(),
  env = process.env,
  candidateDirs = null,
} = {}) {
  // Never probe the host machine's personal Chrome profile during automated tests
  // or when explicitly disabled, preventing Chrome 136+ "Allow remote debugging?" dialogs.
  if (
    !Array.isArray(candidateDirs) &&
    (env?.OPENVETO_NO_HOST_CHROME_DISCOVERY === "1" ||
      env?.OPENTIARA_NO_HOST_CHROME_DISCOVERY === "1" ||
      Boolean(env?.NODE_TEST_CONTEXT))
  ) {
    return null;
  }

  const dirs = Array.isArray(candidateDirs)
    ? candidateDirs
    : getDefaultChromeProfileDirs({ platform, homeDir, env });

  for (const profileDir of dirs) {
    if (typeof profileDir !== "string" || !profileDir) continue;
    const activePortPath = path.join(profileDir, "DevToolsActivePort");
    try {
      if (!fs.existsSync(activePortPath)) continue;
      const content = fs.readFileSync(activePortPath, "utf8");
      const parsed = parseDevToolsActivePortFile(content);
      return {
        ...parsed,
        profileDir,
        sourcePath: activePortPath,
      };
    } catch {
      // Skip unreadable or malformed DevToolsActivePort entries
    }
  }

  return null;
}

/**
 * Finds a local Chromium-based browser binary across macOS, Linux, and Windows
 * without hardcoded user-specific paths.
 */
export function findLocalChromeBinary({
  platform = process.platform,
  env = process.env,
  existsSync = fs.existsSync,
} = {}) {
  const candidates = [];

  if (env?.OPENTIARA_CHROME_BIN) {
    candidates.push(env.OPENTIARA_CHROME_BIN);
  }

  if (platform === "darwin") {
    candidates.push(
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
      "/Applications/Chromium.app/Contents/MacOS/Chromium",
      "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
      "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    );
  } else if (platform === "win32") {
    const rawRoots = [
      env?.PROGRAMFILES || env?.ProgramFiles,
      env?.["PROGRAMFILES(X86)"] || env?.["ProgramFiles(x86)"],
      env?.LOCALAPPDATA || env?.LocalAppData,
    ].filter(Boolean);
    const roots = Array.from(new Set(rawRoots));
    for (const root of roots) {
      candidates.push(
        path.win32.join(root, "Google", "Chrome", "Application", "chrome.exe"),
        path.win32.join(root, "Chromium", "Application", "chrome.exe"),
        path.win32.join(root, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
        path.win32.join(root, "Microsoft", "Edge", "Application", "msedge.exe"),
      );
    }
  } else {
    candidates.push(
      "/usr/bin/google-chrome",
      "/usr/bin/google-chrome-stable",
      "/usr/bin/chromium",
      "/usr/bin/chromium-browser",
      "/usr/bin/brave-browser",
      "/usr/bin/microsoft-edge",
      "/snap/bin/chromium",
    );
  }

  for (const bin of candidates) {
    try {
      if (typeof bin === "string" && bin.trim() && existsSync(bin)) {
        return bin;
      }
    } catch {
      // ignore stat errors
    }
  }

  return null;
}

/**
 * Builds strictly loopback-bound Chrome launch arguments for an isolated
 * OpenTiara profile so users never need to restart their main browser manually.
 */
export function buildIsolatedChromeArgs({
  port = 9222,
  userDataDir = path.join(os.homedir(), ".opentiara-chrome-profile"),
  url = null,
} = {}) {
  const parsedPort = Number(port);
  if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
    throw new SecurityInvariantError(`Invalid Chrome CDP port: ${port}`, {
      code: "INVALID_CDP_PORT",
      statusCode: 400,
    });
  }
  if (typeof userDataDir !== "string" || userDataDir.trim().length === 0) {
    throw new SecurityInvariantError("Isolated Chrome userDataDir is required.", {
      code: "INVALID_CDP_PROFILE",
      statusCode: 400,
    });
  }

  const args = [
    "--remote-debugging-address=127.0.0.1",
    `--remote-debugging-port=${parsedPort}`,
    `--user-data-dir=${userDataDir}`,
    "--no-first-run",
    "--no-default-browser-check",
  ];
  if (typeof url === "string" && url.trim()) {
    args.push(url.trim());
  }
  return args;
}

/**
 * Checks whether a loopback TCP port is currently free to bind (IPv4 127.0.0.1 by default).
 */
export function isLoopbackPortAvailable(port, host = "127.0.0.1") {
  const parsedPort = Number(port);
  if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
    throw new SecurityInvariantError(`Invalid loopback port: ${port}`, {
      code: "INVALID_CDP_PORT",
      statusCode: 400,
    });
  }
  const normalizedHost = String(host || "127.0.0.1").trim();
  if (!LOOPBACK_HOSTS.has(normalizedHost)) {
    throw new SecurityInvariantError(
      `Non-loopback host rejected (${normalizedHost}); bind strictly to loopback.`,
      { code: "NON_LOOPBACK_CDP", statusCode: 403 },
    );
  }
  return new Promise((resolve) => {
    const probe = net.createServer();
    probe.unref?.();
    probe.once("error", () => resolve(false));
    probe.once("listening", () => {
      probe.close(() => resolve(true));
    });
    probe.listen(parsedPort, normalizedHost);
  });
}

/**
 * Finds an available loopback port, preferring `preferredPort` and automatically
 * falling back to an open port starting at `fallbackStart` (skipping 9223 used by
 * BlindCdpProxy) when `preferredPort` is already occupied.
 */
export async function findAvailableLoopbackPort(
  preferredPort = 9222,
  { host = "127.0.0.1", fallbackStart = 9333, maxAttempts = 64 } = {},
) {
  const preferred = Number(preferredPort);
  if (await isLoopbackPortAvailable(preferred, host)) {
    return preferred;
  }

  const start = Number(fallbackStart) || 9333;
  const attempts = Math.max(1, Number(maxAttempts) || 64);
  for (let offset = 0; offset < attempts; offset += 1) {
    const candidate = start + offset;
    if (candidate === preferred || candidate === 9223 || candidate > 65535) continue;
    if (await isLoopbackPortAvailable(candidate, host)) {
      return candidate;
    }
  }

  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref?.();
    srv.once("error", reject);
    srv.listen(0, host, () => {
      const addr = srv.address();
      const chosen = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(chosen));
    });
  });
}

/**
 * Launches a detached isolated Chromium instance bound strictly to 127.0.0.1
 * and polls `/json/version` until CDP is ready.
 */
export async function launchIsolatedChrome({
  port = 9222,
  userDataDir = path.join(os.homedir(), ".opentiara-chrome-profile"),
  url = null,
  waitMs = 6000,
  autoFallbackPort = true,
  binaryPath = null,
  platform = process.platform,
  env = process.env,
  spawnFn = spawn,
} = {}) {
  const parsedPort = Number(port);
  if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
    throw new SecurityInvariantError(`Invalid Chrome CDP port: ${port}`, {
      code: "INVALID_CDP_PORT",
      statusCode: 400,
    });
  }

  const bin = binaryPath || findLocalChromeBinary({ platform, env });
  if (!bin) {
    throw new Error(
      "No local Chrome/Chromium binary found. Install Chrome or set OPENTIARA_CHROME_BIN.",
    );
  }

  const preferredCdpUrl = assertLoopbackCdpUrl(`http://127.0.0.1:${parsedPort}`);
  try {
    const existingRes = await fetch(`${preferredCdpUrl}/json/version`, {
      signal: AbortSignal.timeout(400),
    });
    if (existingRes.ok) {
      return {
        launched: false,
        reused: true,
        ready: true,
        pid: null,
        binaryPath: bin,
        port: parsedPort,
        fallbackFromPort: null,
        cdpUrl: preferredCdpUrl,
        userDataDir,
      };
    }
  } catch {
    // Not serving HTTP CDP on preferredPort; check whether the port is occupied below
  }

  let actualPort = parsedPort;
  let fallbackFromPort = null;
  if (autoFallbackPort && !(await isLoopbackPortAvailable(parsedPort, "127.0.0.1"))) {
    actualPort = await findAvailableLoopbackPort(parsedPort);
    if (actualPort !== parsedPort) {
      fallbackFromPort = parsedPort;
    }
  }

  const args = buildIsolatedChromeArgs({ port: actualPort, userDataDir, url });
  fs.mkdirSync(userDataDir, { recursive: true, mode: 0o700 });

  const child = spawnFn(bin, args, { detached: true, stdio: "ignore" });
  child.unref?.();

  const cdpUrl = assertLoopbackCdpUrl(`http://127.0.0.1:${actualPort}`);
  const deadline = Date.now() + Math.max(0, Number(waitMs) || 0);
  let ready = false;

  while (Date.now() <= deadline) {
    try {
      const res = await fetch(`${cdpUrl}/json/version`, { signal: AbortSignal.timeout(600) });
      if (res.ok) {
        ready = true;
        break;
      }
    } catch {
      // retry until deadline
    }
    if (Date.now() + 200 > deadline) break;
    await new Promise((r) => setTimeout(r, 200));
  }

  return {
    launched: true,
    reused: false,
    ready,
    pid: child.pid ?? null,
    binaryPath: bin,
    port: actualPort,
    fallbackFromPort,
    cdpUrl,
    userDataDir,
  };
}
