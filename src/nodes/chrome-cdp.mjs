import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { SecurityInvariantError, sanitizeScreenOutput } from "../guard/index.mjs";
import { normalizePageStateSnapshot } from "../core/binding.mjs";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

const KEY_DEFINITIONS = {
  Enter: { key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" },
  Backspace: { key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 },
  Tab: { key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 },
  Escape: { key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 },
  ArrowUp: { key: "ArrowUp", code: "ArrowUp", windowsVirtualKeyCode: 38 },
  ArrowDown: { key: "ArrowDown", code: "ArrowDown", windowsVirtualKeyCode: 40 },
  ArrowLeft: { key: "ArrowLeft", code: "ArrowLeft", windowsVirtualKeyCode: 37 },
  ArrowRight: { key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 },
};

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
 * BlindCdpProxy) when `preferredPort` is already occupied (e.g. by Chrome's native
 * `chrome://inspect/#remote-debugging` on 127.0.0.1:9222).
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

  // Final fallback: let the OS assign an ephemeral loopback port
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
 * and polls `/json/version` until CDP is ready. When `autoFallbackPort` is true
 * and `127.0.0.1:<port>` is already occupied by a non-HTTP listener (such as
 * Chrome 136+ `chrome://inspect/#remote-debugging`), automatically selects an
 * open loopback port so isolated Chrome never collides or falls back to IPv6.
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
  // Reuse if an HTTP-accessible isolated Chrome CDP is already healthy on this port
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

/**
 * Layer 4 Live Browser Node driving a local Chromium browser via loopback
 * Chrome DevTools Protocol (using Node's native fetch and WebSocket).
 */
export class ChromeCdpNode {
  #browserConn = null;
  #connectingUrl = null;
  #connectingPromise = null;

  constructor({ cdpUrl = "http://127.0.0.1:9222", autoConnect = false, discoverOptions = null } = {}) {
    if (cdpUrl === "auto") {
      this.cdpUrl = "http://127.0.0.1:9222";
      this.autoConnect = true;
    } else {
      this.cdpUrl = assertLoopbackCdpUrl(cdpUrl);
      this.autoConnect = Boolean(autoConnect);
    }
    this.browserWsUrl = null;
    this.discoveredFrom = null;
    this.discoverOptions = discoverOptions;
  }

  close() {
    this.#connectingUrl = null;
    this.#connectingPromise = null;
    const conn = this.#browserConn;
    this.#browserConn = null;
    if (!conn) return;
    for (const entry of conn.pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error("ChromeCdpNode closed"));
    }
    conn.pending.clear();
    conn.targetSessions.clear();
    if (conn.ws.readyState === WebSocket.OPEN || conn.ws.readyState === WebSocket.CONNECTING) {
      try {
        conn.ws.close();
      } catch {
        // ignore close error
      }
    }
  }

  async #ensureBrowserConnection(browserWsUrl) {
    const safeWsUrl = assertLoopbackCdpUrl(browserWsUrl);
    if (
      this.#browserConn &&
      this.#browserConn.wsUrl === safeWsUrl &&
      this.#browserConn.ws.readyState === WebSocket.OPEN
    ) {
      return this.#browserConn;
    }
    if (this.#connectingPromise && this.#connectingUrl === safeWsUrl) {
      return this.#connectingPromise;
    }

    // Close any stale connection to a different URL or non-open socket
    this.close();

    this.#connectingUrl = safeWsUrl;
    const connectPromise = new Promise((resolve, reject) => {
      const ws = new WebSocket(safeWsUrl);
      const conn = {
        wsUrl: safeWsUrl,
        ws,
        nextId: 0,
        pending: new Map(),
        targetSessions: new Map(),
      };
      let settled = false;

      const failAll = (err) => {
        if (this.#browserConn === conn) {
          this.#browserConn = null;
        }
        for (const entry of conn.pending.values()) {
          clearTimeout(entry.timer);
          entry.reject(err);
        }
        conn.pending.clear();
        conn.targetSessions.clear();
      };

      const connectTimer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try {
          ws.close();
        } catch {
          // ignore
        }
        reject(new Error(`CDP browser WebSocket connect timed out: ${safeWsUrl}`));
      }, 5000);

      ws.addEventListener("open", () => {
        if (settled) return;
        settled = true;
        clearTimeout(connectTimer);
        this.#browserConn = conn;
        resolve(conn);
      });

      ws.addEventListener("message", (event) => {
        try {
          const payload = JSON.parse(String(event.data));
          if (payload.method === "Target.detachedFromTarget" && payload.params?.sessionId) {
            for (const [tid, sid] of conn.targetSessions.entries()) {
              if (sid === payload.params.sessionId) {
                conn.targetSessions.delete(tid);
              }
            }
            return;
          }
          if (payload.id === undefined || !conn.pending.has(payload.id)) return;
          const entry = conn.pending.get(payload.id);
          conn.pending.delete(payload.id);
          clearTimeout(entry.timer);
          if (payload.error) {
            entry.reject(
              new Error(`CDP error (${entry.method}): ${payload.error.message || "unknown"}`),
            );
          } else {
            entry.resolve(payload.result ?? {});
          }
        } catch {
          // Ignore malformed non-matching frames on multiplexed browser socket
        }
      });

      ws.addEventListener("error", () => {
        const err = new Error(`CDP browser WebSocket error (${safeWsUrl})`);
        if (!settled) {
          settled = true;
          clearTimeout(connectTimer);
          reject(err);
        }
        failAll(err);
      });

      ws.addEventListener("close", () => {
        const err = new Error(`CDP browser WebSocket closed (${safeWsUrl})`);
        if (!settled) {
          settled = true;
          clearTimeout(connectTimer);
          reject(err);
        }
        failAll(err);
      });
    }).finally(() => {
      if (this.#connectingPromise === connectPromise) {
        this.#connectingPromise = null;
        this.#connectingUrl = null;
      }
    });

    this.#connectingPromise = connectPromise;
    return connectPromise;
  }

  async #sendOnBrowserConn(browserWsUrl, method, params = {}, sessionId = null) {
    const conn = await this.#ensureBrowserConnection(browserWsUrl);
    if (conn.ws.readyState !== WebSocket.OPEN) {
      throw new Error(`CDP browser WebSocket not open for ${method}`);
    }
    const id = ++conn.nextId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        conn.pending.delete(id);
        reject(new Error(`CDP command timed out: ${method}`));
      }, 5000);
      conn.pending.set(id, { resolve, reject, timer, method });
      try {
        const frame = { id, method, params };
        if (sessionId) frame.sessionId = sessionId;
        conn.ws.send(JSON.stringify(frame));
      } catch (err) {
        conn.pending.delete(id);
        clearTimeout(timer);
        reject(err);
      }
    });
  }

  async #probeHttpJsonList(baseUrl) {
    try {
      const res = await fetch(`${baseUrl}/json/list`, {
        signal: AbortSignal.timeout(1500),
      });
      if (!res.ok) return null;
      const list = await res.json();
      const tabs = (Array.isArray(list) ? list : [])
        .filter((item) => item?.type === "page" && typeof item.webSocketDebuggerUrl === "string")
        .map((item) => ({
          id: item.id,
          title: String(item.title || "Untitled Tab"),
          url: String(item.url || "about:blank"),
          wsUrl: assertLoopbackCdpUrl(item.webSocketDebuggerUrl),
        }));
      return { connected: true, cdpUrl: baseUrl, tabs, discoveryMode: "http" };
    } catch {
      return null;
    }
  }

  async #probeBrowserWsTargets(browserWsUrl, httpBaseUrl) {
    try {
      const parsed = new URL(assertLoopbackCdpUrl(browserWsUrl));
      const result = await this.#sendOnBrowserConn(browserWsUrl, "Target.getTargets", {});
      const targetInfos = Array.isArray(result?.targetInfos) ? result.targetInfos : [];
      const tabs = targetInfos
        .filter((item) => item?.type === "page" && typeof item.targetId === "string" && item.targetId.length > 0)
        .map((item) => ({
          id: item.targetId,
          title: String(item.title || "Untitled Tab"),
          url: String(item.url || "about:blank"),
          wsUrl: assertLoopbackCdpUrl(
            `${parsed.protocol}//${parsed.host}/devtools/page/${encodeURIComponent(item.targetId)}`,
          ),
        }));
      return {
        connected: true,
        cdpUrl: httpBaseUrl,
        browserWsUrl,
        tabs,
        discoveryMode: "autoconnect",
      };
    } catch {
      return null;
    }
  }

  async probe() {
    const direct = await this.#probeHttpJsonList(this.cdpUrl);
    if (direct) return direct;

    if (this.autoConnect) {
      const discovered = discoverLocalChromeCdp(this.discoverOptions || undefined);
      if (discovered) {
        this.cdpUrl = discovered.httpBaseUrl;
        this.browserWsUrl = discovered.browserWsUrl;
        this.discoveredFrom = discovered.sourcePath;

        const httpDiscovered = await this.#probeHttpJsonList(discovered.httpBaseUrl);
        if (httpDiscovered) {
          return {
            ...httpDiscovered,
            browserWsUrl: discovered.browserWsUrl,
            discoveryMode: "autoconnect",
          };
        }

        const wsDiscovered = await this.#probeBrowserWsTargets(
          discovered.browserWsUrl,
          discovered.httpBaseUrl,
        );
        if (wsDiscovered) return wsDiscovered;
      }
    }

    return { connected: false, cdpUrl: this.cdpUrl, tabs: [], autoConnect: this.autoConnect };
  }

  async findTabByUrl(targetUrlOrOrigin = null) {
    const result = await this.probe();
    if (!result.connected || result.tabs.length === 0) return null;

    const candidates = result.tabs.filter(
      (tab) => !tab.url.startsWith("devtools://") && !tab.url.startsWith("chrome-extension://"),
    );
    const pool = candidates.length > 0 ? candidates : result.tabs;

    if (!targetUrlOrOrigin) {
      return pool.find((t) => t.url.startsWith("http://") || t.url.startsWith("https://")) || pool[0];
    }

    let wantedOrigin = null;
    try {
      wantedOrigin = new URL(targetUrlOrOrigin).origin;
    } catch {
      // treat as substring hint
    }

    if (wantedOrigin) {
      const exactOrigin = pool.find((tab) => {
        try {
          return new URL(tab.url).origin === wantedOrigin;
        } catch {
          return false;
        }
      });
      if (exactOrigin) return exactOrigin;
    }

    const substr = pool.find((tab) => tab.url.includes(targetUrlOrOrigin));
    return substr || null;
  }

  async #sendOneShotCommand(wsUrl, method, params = {}) {
    assertLoopbackCdpUrl(wsUrl);
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      const commandId = 1;
      let settled = false;

      const cleanup = () => {
        clearTimeout(timer);
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
          try {
            ws.close();
          } catch {
            // ignore close error
          }
        }
      };

      const finish = (err, value) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (err) reject(err);
        else resolve(value);
      };

      const timer = setTimeout(() => {
        finish(new Error(`CDP command timed out: ${method}`));
      }, 5000);

      ws.addEventListener("open", () => {
        ws.send(JSON.stringify({ id: commandId, method, params }));
      });

      ws.addEventListener("message", (event) => {
        try {
          const payload = JSON.parse(String(event.data));
          if (payload.id !== commandId) return;
          if (payload.error) {
            finish(new Error(`CDP error (${method}): ${payload.error.message || "unknown"}`));
          } else {
            finish(null, payload.result ?? {});
          }
        } catch (err) {
          finish(err);
        }
      });

      ws.addEventListener("error", () => {
        finish(new Error(`CDP WebSocket error executing ${method}`));
      });

      ws.addEventListener("close", () => {
        if (!settled) {
          finish(new Error(`CDP WebSocket closed before ${method} completed`));
        }
      });
    });
  }

  async sendCommand(wsUrl, method, params = {}) {
    const safeWsUrl = assertLoopbackCdpUrl(wsUrl);

    // Reuse persistent browser WebSocket session for autoConnect (Chrome 136+ native remote debugging)
    // so Chrome never re-prompts "Allow remote debugging?" on every CDP command.
    if (this.browserWsUrl) {
      if (safeWsUrl === this.browserWsUrl) {
        return this.#sendOnBrowserConn(this.browserWsUrl, method, params);
      }
      try {
        const targetParsed = new URL(safeWsUrl);
        const browserParsed = new URL(this.browserWsUrl);
        const pageMatch = targetParsed.pathname.match(/^\/devtools\/page\/([^/]+)$/);
        if (targetParsed.host === browserParsed.host && pageMatch) {
          const targetId = decodeURIComponent(pageMatch[1]);
          const conn = await this.#ensureBrowserConnection(this.browserWsUrl);
          let sessionId = conn.targetSessions.get(targetId);
          if (!sessionId) {
            try {
              const attached = await this.#sendOnBrowserConn(
                this.browserWsUrl,
                "Target.attachToTarget",
                { targetId, flatten: true },
              );
              if (attached?.sessionId) {
                sessionId = attached.sessionId;
                conn.targetSessions.set(targetId, sessionId);
              }
            } catch (attachErr) {
              if (/wasn't found|unknown|not implemented|method not found/i.test(attachErr.message)) {
                return this.#sendOneShotCommand(safeWsUrl, method, params);
              }
              throw attachErr;
            }
          }
          if (sessionId) {
            try {
              return await this.#sendOnBrowserConn(this.browserWsUrl, method, params, sessionId);
            } catch (cmdErr) {
              if (/session|target closed|no target/i.test(cmdErr.message)) {
                conn.targetSessions.delete(targetId);
                const reattached = await this.#sendOnBrowserConn(
                  this.browserWsUrl,
                  "Target.attachToTarget",
                  { targetId, flatten: true },
                );
                if (reattached?.sessionId) {
                  conn.targetSessions.set(targetId, reattached.sessionId);
                  return this.#sendOnBrowserConn(
                    this.browserWsUrl,
                    method,
                    params,
                    reattached.sessionId,
                  );
                }
              }
              throw cmdErr;
            }
          }
        }
      } catch (err) {
        if (err instanceof SecurityInvariantError) throw err;
        throw err;
      }
    }

    return this.#sendOneShotCommand(safeWsUrl, method, params);
  }

  async captureScreenshot(wsUrl, { quality = 72 } = {}) {
    const safeQuality = Math.max(25, Math.min(95, Math.round(Number(quality) || 72)));
    const result = await this.sendCommand(wsUrl, "Page.captureScreenshot", {
      format: "jpeg",
      quality: safeQuality,
    });
    return `data:image/jpeg;base64,${result.data}`;
  }

  async #getViewportSize(wsUrl, fallbackW = 1280, fallbackH = 800) {
    try {
      const dims = await this.sendCommand(wsUrl, "Runtime.evaluate", {
        expression: "({ w: window.innerWidth || 1280, h: window.innerHeight || 800 })",
        returnByValue: true,
      });
      if (dims?.result?.value?.w && dims?.result?.value?.h) {
        return { width: dims.result.value.w, height: dims.result.value.h };
      }
    } catch {
      // Fallback to default viewport geometry
    }
    return { width: fallbackW, height: fallbackH };
  }

  async clickAt(wsUrl, x, y, viewportWidth = 1280, viewportHeight = 800) {
    const { width, height } = await this.#getViewportSize(wsUrl, viewportWidth, viewportHeight);
    const px = x <= 1 ? Math.round(x * width) : Math.round(x);
    const py = y <= 1 ? Math.round(y * height) : Math.round(y);

    await this.sendCommand(wsUrl, "Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: px,
      y: py,
      button: "left",
      clickCount: 1,
    });
    await this.sendCommand(wsUrl, "Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: px,
      y: py,
      button: "left",
      clickCount: 1,
    });

    return { clicked: true, x: px, y: py, label: `CDP click (${px}, ${py})` };
  }

  async dragAt(wsUrl, x1, y1, x2, y2, steps = 10, viewportWidth = 1280, viewportHeight = 800) {
    const { width, height } = await this.#getViewportSize(wsUrl, viewportWidth, viewportHeight);
    const sx = x1 <= 1 ? Math.round(x1 * width) : Math.round(x1);
    const sy = y1 <= 1 ? Math.round(y1 * height) : Math.round(y1);
    const ex = x2 <= 1 ? Math.round(x2 * width) : Math.round(x2);
    const ey = y2 <= 1 ? Math.round(y2 * height) : Math.round(y2);
    const totalSteps = Math.max(2, Math.min(30, Number(steps) || 10));

    await this.sendCommand(wsUrl, "Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: sx,
      y: sy,
      button: "left",
      clickCount: 1,
    });

    for (let i = 1; i <= totalSteps; i += 1) {
      const ratio = i / totalSteps;
      const mx = Math.round(sx + (ex - sx) * ratio);
      const my = Math.round(sy + (ey - sy) * ratio);
      await this.sendCommand(wsUrl, "Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: mx,
        y: my,
        button: "left",
        buttons: 1,
      });
    }

    await this.sendCommand(wsUrl, "Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: ex,
      y: ey,
      button: "left",
      clickCount: 1,
    });

    return {
      dragged: true,
      x1: sx,
      y1: sy,
      x2: ex,
      y2: ey,
      steps: totalSteps,
      label: `CDP drag (${sx}, ${sy}) → (${ex}, ${ey})`,
    };
  }

  async typeText(wsUrl, text) {
    const value = String(text ?? "");
    if (!value) return { typed: false, length: 0 };
    await this.sendCommand(wsUrl, "Input.insertText", { text: value });
    return { typed: true, length: value.length };
  }

  async pressKey(wsUrl, keyName) {
    const def = KEY_DEFINITIONS[keyName] || { key: String(keyName || "Enter") };
    await this.sendCommand(wsUrl, "Input.dispatchKeyEvent", {
      type: "rawKeyDown",
      key: def.key,
      code: def.code || def.key,
      windowsVirtualKeyCode: def.windowsVirtualKeyCode || 0,
      text: def.text || "",
    });
    await this.sendCommand(wsUrl, "Input.dispatchKeyEvent", {
      type: "keyUp",
      key: def.key,
      code: def.code || def.key,
      windowsVirtualKeyCode: def.windowsVirtualKeyCode || 0,
    });
    return { pressed: true, key: def.key };
  }

  async scrollAt(wsUrl, x = 0.5, y = 0.5, deltaY = 320) {
    const { width, height } = await this.#getViewportSize(wsUrl);
    const px = x <= 1 ? Math.round(x * width) : Math.round(x);
    const py = y <= 1 ? Math.round(y * height) : Math.round(y);
    const dy = Number(deltaY) || 320;

    await this.sendCommand(wsUrl, "Input.dispatchMouseEvent", {
      type: "mouseWheel",
      x: px,
      y: py,
      deltaX: 0,
      deltaY: dy,
    });
    return { scrolled: true, deltaY: dy };
  }

  /**
   * Injects a sensitive credential or OTP directly into the active DOM element
   * without logging or returning the plaintext value. When expectedOrigin is
   * provided, atomically verifies location.origin inside the page first so a
   * mid-flight redirect can never hijack secret injection.
   */
  async injectBlindSecret(wsUrl, selector, secret, expectedOrigin = null, opts = {}) {
    const maskInput = opts?.maskInput !== false;
    const autoSubmit = Boolean(opts?.autoSubmit);
    const payloadJson = JSON.stringify({ selector, secret, expectedOrigin, maskInput, autoSubmit });
    const expression = `(() => {
      const { selector, secret, expectedOrigin, maskInput, autoSubmit } = ${payloadJson};
      if (expectedOrigin && location.origin !== expectedOrigin) {
        return { injected: false, reason: "DOM_ORIGIN_MISMATCH", selector };
      }

      const queryDeep = (root, sel, depth = 0, budget = { left: 2000 }) => {
        if (!root || depth > 4 || budget.left <= 0) return null;
        try {
          const direct = root.querySelector(sel);
          if (direct) return direct;
        } catch {
          return null;
        }
        const nodes = root.querySelectorAll ? root.querySelectorAll("*") : [];
        for (const node of nodes) {
          budget.left -= 1;
          if (budget.left <= 0) return null;
          if (node.shadowRoot) {
            const hit = queryDeep(node.shadowRoot, sel, depth + 1, budget);
            if (hit) return hit;
          }
          if ((node.tagName || "").toUpperCase() === "IFRAME") {
            try {
              const doc = node.contentDocument;
              if (doc) {
                const frameOrigin = doc.defaultView?.location?.origin || "";
                if (!expectedOrigin || frameOrigin === expectedOrigin) {
                  const hit = queryDeep(doc, sel, depth + 1, budget);
                  if (hit) return hit;
                }
              }
            } catch {
              // Cross-origin iframe skipped
            }
          }
        }
        return null;
      };

      const el = queryDeep(document, selector);
      if (!el) return { injected: false, reason: "SELECTOR_NOT_FOUND", selector };

      const maskEl = (input) => {
        if (!maskInput || !input || input.tagName !== "INPUT") return;
        const type = String(input.type || "text").toLowerCase();
        if (type === "password") return;
        try {
          input.style.setProperty("-webkit-text-security", "disc", "important");
          input.style.setProperty("text-security", "disc", "important");
          input.dataset.tiaraMasked = "1";
        } catch {
          // ignore style errors
        }
      };

      const setInputVal = (input, val) => {
        const view = input.ownerDocument?.defaultView || window;
        const proto = input.tagName === "TEXTAREA"
          ? view.HTMLTextAreaElement?.prototype
          : view.HTMLInputElement?.prototype;
        const setter = proto ? Object.getOwnPropertyDescriptor(proto, "value")?.set : null;
        if (setter) setter.call(input, val);
        else input.value = val;
        input.dispatchEvent(new Event("input", { bubbles: true }));
        input.dispatchEvent(new Event("change", { bubbles: true }));
      };

      let lastEl = el;
      let splitCount = 1;
      const isSingleCharBox =
        el.tagName === "INPUT" && (el.maxLength === 1 || el.getAttribute("maxlength") === "1");

      if (isSingleCharBox && secret.length > 1) {
        const scope = el.form || el.parentElement?.parentElement || el.parentElement || el.getRootNode?.() || document;
        const allBoxes = Array.from(scope.querySelectorAll('input:not([type="hidden"]):not([disabled])')).filter(
          (inp) => inp.maxLength === 1 || inp.getAttribute("maxlength") === "1",
        );
        const startIdx = allBoxes.indexOf(el);
        const boxes = startIdx >= 0 ? allBoxes.slice(startIdx, startIdx + secret.length) : [];
        if (boxes.length === secret.length) {
          for (let i = 0; i < secret.length; i += 1) {
            maskEl(boxes[i]);
            boxes[i].focus?.();
            setInputVal(boxes[i], secret[i]);
            boxes[i].dispatchEvent(new KeyboardEvent("keyup", { key: secret[i], bubbles: true }));
          }
          lastEl = boxes[boxes.length - 1];
          splitCount = secret.length;
        } else {
          maskEl(el);
          el.focus?.();
          try {
            const dt = new DataTransfer();
            dt.setData("text/plain", secret);
            el.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
          } catch {
            // ClipboardEvent unavailable fallback below
          }
          if (!el.value) setInputVal(el, secret);
        }
      } else {
        maskEl(el);
        el.focus?.();
        setInputVal(el, secret);
      }

      let submitted = false;
      if (autoSubmit) {
        try {
          if (lastEl.form?.requestSubmit) {
            lastEl.form.requestSubmit();
            submitted = true;
          } else if (lastEl.form?.submit) {
            lastEl.form.submit();
            submitted = true;
          } else {
            lastEl.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", code: "Enter", bubbles: true }));
            lastEl.dispatchEvent(new KeyboardEvent("keyup", { key: "Enter", code: "Enter", bubbles: true }));
            submitted = true;
          }
        } catch {
          submitted = false;
        }
      }

      return {
        injected: true,
        reason: null,
        selector,
        masked: maskInput,
        splitCount,
        submitted,
      };
    })()`;

    const res = await this.sendCommand(wsUrl, "Runtime.evaluate", {
      expression,
      returnByValue: true,
    });
    const value = res?.result?.value ?? {};
    return {
      injected: Boolean(value.injected),
      reason: value.reason || null,
      selector,
      masked: Boolean(value.masked),
      splitCount: Number(value.splitCount) || 1,
      submitted: Boolean(value.submitted),
    };
  }

  /**
   * Reads visible text for a non-sensitive DOM selector (e.g. live checkout total)
   * while atomically pinning `location.origin` inside the page context. Explicitly
   * refuses password input fields so secrets can never be exfiltrated via DOM re-check.
   */
  async readDomText(wsUrl, selector, expectedOrigin = null) {
    if (typeof selector !== "string" || selector.trim().length === 0) {
      throw new SecurityInvariantError("DOM selector is required.", {
        code: "INVALID_DOM_SELECTOR",
        statusCode: 400,
      });
    }
    const trimmedSelector = selector.trim();
    if (
      /(?:password|passcode|passwd|pwd|otp|totp|one-time-code|2fa|mfa|\bpin\b|cvv|cvc|cc-|secret|token|authcode|verify-?code)/i.test(
        trimmedSelector,
      ) ||
      /(?:^|[\s>+~,(])(?:input|textarea|select|option|script|style|noscript)\b/i.test(
        trimmedSelector,
      ) ||
      /contenteditable/i.test(trimmedSelector)
    ) {
      throw new SecurityInvariantError("Refusing to read DOM text from sensitive or input selector.", {
        code: "FORBIDDEN_DOM_SELECTOR",
        statusCode: 403,
      });
    }
    const payloadJson = JSON.stringify({ selector: trimmedSelector, expectedOrigin });
    const expression = `(() => {
      const { selector, expectedOrigin } = ${payloadJson};
      if (expectedOrigin && location.origin !== expectedOrigin) {
        return { found: false, originMismatch: true, text: "", selector };
      }
      const el = document.querySelector(selector);
      if (!el) return { found: false, originMismatch: false, text: "", selector };
      const tag = (el.tagName || "").toLowerCase();
      const forbiddenTags = new Set(["input", "textarea", "select", "option", "script", "style", "noscript"]);
      const sensitiveRx = /(?:password|passcode|passwd|otp|totp|one-time-code|2fa|mfa|\\bpin\\b|cvv|cvc|cc-|secret|token)/i;
      if (
        forbiddenTags.has(tag) ||
        el.isContentEditable ||
        el.hasAttribute?.("contenteditable") ||
        el.dataset?.tiaraMasked === "1" ||
        el.closest?.("input, textarea, select, [contenteditable], [data-tiara-masked='1']") ||
        el.querySelector?.("input, textarea, select, [contenteditable], [data-tiara-masked='1']")
      ) {
        return { found: false, originMismatch: false, forbidden: true, text: "", selector };
      }
      const attrVals = [
        el.getAttribute?.("name"),
        el.id,
        el.getAttribute?.("autocomplete"),
        el.getAttribute?.("aria-label"),
        el.getAttribute?.("placeholder"),
        typeof el.className === "string" ? el.className : "",
      ];
      if (attrVals.some((v) => v && sensitiveRx.test(String(v)))) {
        return { found: false, originMismatch: false, forbidden: true, text: "", selector };
      }
      if (el.hidden || el.getAttribute?.("aria-hidden") === "true") {
        return { found: false, originMismatch: false, forbidden: true, text: "", selector };
      }
      try {
        const st = window.getComputedStyle(el);
        if (st.display === "none" || st.visibility === "hidden" || st.opacity === "0") {
          return { found: false, originMismatch: false, forbidden: true, text: "", selector };
        }
      } catch {}
      const raw = String(el.innerText || "");
      return {
        found: true,
        originMismatch: false,
        forbidden: false,
        text: raw.replace(/\\s+/g, " ").trim().slice(0, 160),
        selector,
      };
    })()`;

    const res = await this.sendCommand(wsUrl, "Runtime.evaluate", {
      expression,
      returnByValue: true,
    });
    const value = res?.result?.value ?? {};
    if (value.forbidden) {
      throw new SecurityInvariantError("Refusing to read DOM text from sensitive or input element.", {
        code: "FORBIDDEN_DOM_SELECTOR",
        statusCode: 403,
      });
    }
    return {
      found: Boolean(value.found),
      originMismatch: Boolean(value.originMismatch),
      text: String(value.text || ""),
      selector: trimmedSelector,
    };
  }

  /**
   * Captures a strictly non-secret page/DOM state snapshot while atomically pinning
   * `location.origin`. NEVER reads input/textarea/select values, password/OTP/masked
   * elements, cookies, localStorage, sessionStorage, or URL query strings.
   */
  async capturePageState(wsUrl, expectedOrigin = null) {
    const payloadJson = JSON.stringify({ expectedOrigin: expectedOrigin || null });
    const expression = `(() => {
      const { expectedOrigin } = ${payloadJson};
      if (expectedOrigin && location.origin !== expectedOrigin) {
        return { captured: false, originMismatch: true, snapshot: null };
      }
      const isMaskedOrSecret = (el) => {
        if (!el || el.nodeType !== 1) return false;
        const tag = (el.tagName || "").toLowerCase();
        if (tag === "input" || tag === "textarea" || tag === "select") {
          const type = (el.getAttribute?.("type") || "").toLowerCase();
          if (tag === "input" && (type === "submit" || type === "button")) return false;
          return true;
        }
        if (el.dataset?.tiaraMasked === "1") return true;
        const cls = String(el.className || "").toLowerCase();
        if (/(?:password|otp|secret|token|masked)/i.test(cls)) return true;
        return false;
      };
      const isVisible = (el) => {
        if (!el || el.nodeType !== 1) return false;
        if (el.hidden) return false;
        try {
          const st = window.getComputedStyle(el);
          if (st.display === "none" || st.visibility === "hidden" || st.opacity === "0") return false;
        } catch {}
        return true;
      };
      const headingEl = Array.from(document.querySelectorAll("h1, h2")).find((el) => isVisible(el) && !isMaskedOrSecret(el));
      const amountRx = /(?:[$€£¥₩]\\s?\\d[\\d,.]*|\\b\\d[\\d,.]*\\s?(?:USD|EUR|GBP|KRW|JPY)\\b)/g;
      const amountSet = new Set();
      if (document.body) {
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        let visited = 0;
        let node;
        while ((node = walker.nextNode()) && visited < 1500 && amountSet.size < 8) {
          visited += 1;
          const parent = node.parentElement;
          if (!parent || isMaskedOrSecret(parent) || !isVisible(parent)) continue;
          const pTag = (parent.tagName || "").toLowerCase();
          if (pTag === "script" || pTag === "style" || pTag === "noscript") continue;
          const text = String(node.nodeValue || "");
          const matches = text.match(amountRx);
          if (matches) {
            for (const m of matches) {
              const cleaned = m.replace(/\\s+/g, " ").trim().slice(0, 48);
              if (cleaned) amountSet.add(cleaned);
              if (amountSet.size >= 8) break;
            }
          }
        }
      }
      const btnSet = new Set();
      for (const el of document.querySelectorAll('button, input[type="submit"], [role="button"]')) {
        if (btnSet.size >= 6) break;
        if (!isVisible(el)) continue;
        const tag = (el.tagName || "").toLowerCase();
        if (tag === "input") {
          const type = (el.getAttribute?.("type") || "").toLowerCase();
          if (type !== "submit" && type !== "button") continue;
          const lbl = String(el.getAttribute?.("value") || el.getAttribute?.("aria-label") || "").replace(/\\s+/g, " ").trim().slice(0, 64);
          if (lbl) btnSet.add(lbl);
        } else {
          if (isMaskedOrSecret(el)) continue;
          const lbl = String(el.innerText || el.textContent || el.getAttribute?.("aria-label") || "").replace(/\\s+/g, " ").trim().slice(0, 64);
          if (lbl) btnSet.add(lbl);
        }
      }
      const formSet = new Set();
      for (const f of document.querySelectorAll("form")) {
        if (formSet.size >= 4) break;
        const raw = f.getAttribute?.("action") || "";
        if (!raw) continue;
        try {
          const u = new URL(raw, location.origin);
          if (u.protocol === "http:" || u.protocol === "https:") {
            formSet.add(u.origin + u.pathname);
          }
        } catch {}
      }
      return {
        captured: true,
        originMismatch: false,
        snapshot: {
          origin: location.origin || "",
          pathname: location.pathname || "/",
          title: document.title || "",
          heading: headingEl ? String(headingEl.innerText || headingEl.textContent || "").replace(/\\s+/g, " ").trim().slice(0, 160) : "",
          visibleAmounts: Array.from(amountSet),
          primaryButtons: Array.from(btnSet),
          formActions: Array.from(formSet),
        },
      };
    })()`;

    const res = await this.sendCommand(wsUrl, "Runtime.evaluate", {
      expression,
      returnByValue: true,
    });
    const value = res?.result?.value ?? {};
    if (value.originMismatch) {
      return { captured: false, originMismatch: true, snapshot: null };
    }
    const snapshot = normalizePageStateSnapshot(value.snapshot);
    return {
      captured: Boolean(value.captured && snapshot),
      originMismatch: false,
      snapshot,
    };
  }

  async readSanitizedSummary(wsUrl) {
    const res = await this.sendCommand(wsUrl, "Runtime.evaluate", {
      expression:
        "({ title: document.title || '', origin: location.origin || '', snippet: (document.body?.innerText || '').replace(/\\s+/g, ' ').slice(0, 260) })",
      returnByValue: true,
    });
    const info = res?.result?.value ?? { title: "", origin: "", snippet: "" };
    return sanitizeScreenOutput(
      `Title: ${info.title}\nOrigin: ${info.origin}\nText: ${info.snippet}`,
    );
  }
}
