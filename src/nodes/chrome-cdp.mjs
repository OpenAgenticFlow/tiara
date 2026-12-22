import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { SecurityInvariantError, sanitizeScreenOutput } from "../guard/index.mjs";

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
    const roots = [env?.PROGRAMFILES, env?.["PROGRAMFILES(X86)"], env?.LOCALAPPDATA].filter(Boolean);
    for (const root of roots) {
      candidates.push(
        path.join(root, "Google", "Chrome", "Application", "chrome.exe"),
        path.join(root, "Chromium", "Application", "chrome.exe"),
        path.join(root, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
        path.join(root, "Microsoft", "Edge", "Application", "msedge.exe"),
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
 * Launches a detached isolated Chromium instance bound strictly to 127.0.0.1
 * and polls `/json/version` until CDP is ready.
 */
export async function launchIsolatedChrome({
  port = 9222,
  userDataDir = path.join(os.homedir(), ".opentiara-chrome-profile"),
  url = null,
  waitMs = 6000,
  binaryPath = null,
  platform = process.platform,
  env = process.env,
  spawnFn = spawn,
} = {}) {
  const bin = binaryPath || findLocalChromeBinary({ platform, env });
  if (!bin) {
    throw new Error(
      "No local Chrome/Chromium binary found. Install Chrome or set OPENTIARA_CHROME_BIN.",
    );
  }

  const args = buildIsolatedChromeArgs({ port, userDataDir, url });
  fs.mkdirSync(userDataDir, { recursive: true, mode: 0o700 });

  const child = spawnFn(bin, args, { detached: true, stdio: "ignore" });
  child.unref?.();

  const cdpUrl = assertLoopbackCdpUrl(`http://127.0.0.1:${port}`);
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
    ready,
    pid: child.pid ?? null,
    binaryPath: bin,
    cdpUrl,
    userDataDir,
  };
}

/**
 * Layer 4 Live Browser Node driving a local Chromium browser via loopback
 * Chrome DevTools Protocol (using Node's native fetch and WebSocket).
 */
export class ChromeCdpNode {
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
      const result = await this.sendCommand(browserWsUrl, "Target.getTargets", {});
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

  async sendCommand(wsUrl, method, params = {}) {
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

  async captureScreenshot(wsUrl) {
    const result = await this.sendCommand(wsUrl, "Page.captureScreenshot", {
      format: "jpeg",
      quality: 72,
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
  async injectBlindSecret(wsUrl, selector, secret, expectedOrigin = null) {
    const payloadJson = JSON.stringify({ selector, secret, expectedOrigin });
    const expression = `(() => {
      const { selector, secret, expectedOrigin } = ${payloadJson};
      if (expectedOrigin && location.origin !== expectedOrigin) {
        return { injected: false, reason: "DOM_ORIGIN_MISMATCH", selector };
      }
      const el = document.querySelector(selector);
      if (!el) return { injected: false, reason: "SELECTOR_NOT_FOUND", selector };
      el.focus();
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
      if (setter) setter.call(el, secret);
      else el.value = secret;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return { injected: true, reason: null, selector };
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
