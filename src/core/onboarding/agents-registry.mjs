/**
 * AI coding & computer-use agent detection registry and MCP proxy presets.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { SecurityInvariantError } from "../../guard/index.mjs";

export const DEFAULT_MCP_ENTRY = Object.freeze({
  command: "npx",
  args: ["-y", "opentiara", "mcp", "--auto-connect"],
});

export const PROXY_PRESETS = Object.freeze({
  playwright: Object.freeze({
    id: "playwright",
    serverName: "playwright",
    description: "Playwright MCP wrapped by opentiara proxy + Blind CDP Proxy (hard interception)",
    usesCdpProxy: true,
    buildUpstreamArgs: (cdpProxyPort) => [
      "npx",
      "-y",
      "@playwright/mcp@latest",
      "--cdp-endpoint",
      `http://127.0.0.1:${cdpProxyPort}`,
    ],
  }),
  "chrome-devtools": Object.freeze({
    id: "chrome-devtools",
    serverName: "chrome-devtools",
    description: "Chrome DevTools MCP wrapped by opentiara proxy + Blind CDP Proxy",
    usesCdpProxy: true,
    buildUpstreamArgs: (cdpProxyPort) => [
      "npx",
      "-y",
      "chrome-devtools-mcp@latest",
      "--browserUrl",
      `http://127.0.0.1:${cdpProxyPort}`,
    ],
  }),
  "playwright-raw": Object.freeze({
    id: "playwright-raw",
    serverName: "playwright",
    description: "Playwright MCP wrapped by opentiara proxy without CDP proxy port (Zero-CDP / standalone)",
    usesCdpProxy: false,
    buildUpstreamArgs: () => ["npx", "-y", "@playwright/mcp@latest"],
  }),
});

/**
 * Builds matched `opentiara` + proxy-wrapped browser MCP server entries for a named preset.
 */
export function buildProxyPresetConfig(
  presetId,
  { cdpProxyPort = 9223, bridgeElicitation = null } = {},
) {
  const key = String(presetId || "").trim().toLowerCase();
  if (!Object.hasOwn(PROXY_PRESETS, key)) {
    throw new SecurityInvariantError(
      `Unknown proxy preset "${presetId}". Supported presets: ${Object.keys(PROXY_PRESETS).join(", ")}.`,
      { code: "INVALID_PROXY_PRESET", statusCode: 400 },
    );
  }
  const port = Number(cdpProxyPort);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new SecurityInvariantError(
      `Invalid cdpProxyPort "${cdpProxyPort}". Expected integer 1024-65535.`,
      { code: "INVALID_CDP_PROXY_PORT", statusCode: 400 },
    );
  }

  const preset = PROXY_PRESETS[key];
  const proxyArgs = ["-y", "opentiara", "proxy"];
  if (bridgeElicitation && ["auto", "always", "off"].includes(String(bridgeElicitation).toLowerCase())) {
    proxyArgs.push("--bridge-elicitation", String(bridgeElicitation).toLowerCase());
  }
  proxyArgs.push("--", ...preset.buildUpstreamArgs(port));

  const opentiaraArgs = ["-y", "opentiara", "mcp", "--auto-connect"];
  if (preset.usesCdpProxy) {
    opentiaraArgs.push("--cdp-proxy-port", String(port));
  }

  return {
    presetId: preset.id,
    serverName: preset.serverName,
    description: preset.description,
    usesCdpProxy: preset.usesCdpProxy,
    cdpProxyPort: port,
    opentiaraEntry: { command: "npx", args: opentiaraArgs },
    proxyEntry: { command: "npx", args: proxyArgs },
  };
}

export function hasCli(bin, spawnSyncFn = spawnSync) {
  try {
    const res = spawnSyncFn(bin, ["--version"], { stdio: "ignore", timeout: 1500 });
    return res && res.status === 0;
  } catch {
    return false;
  }
}

export function getAppDataRoot({ homeDir = os.homedir(), platform = process.platform, env = process.env } = {}) {
  if (platform === "darwin") {
    return path.join(homeDir, "Library", "Application Support");
  }
  if (platform === "win32") {
    return env.APPDATA || path.join(homeDir, "AppData", "Roaming");
  }
  return env.XDG_CONFIG_HOME || path.join(homeDir, ".config");
}

export function resolveAgentPaths({ homeDir = os.homedir(), platform = process.platform, env = process.env } = {}) {
  const appData = getAppDataRoot({ homeDir, platform, env });
  const vscodeUserDir = path.join(appData, "Code", "User");
  return {
    claudeCodeDir: path.join(homeDir, ".claude"),
    claudeCodeConfig: path.join(homeDir, ".claude.json"),
    claudeDesktopDir: path.join(appData, "Claude"),
    claudeDesktopConfig: path.join(appData, "Claude", "claude_desktop_config.json"),
    cursorDir: path.join(homeDir, ".cursor"),
    cursorConfig: path.join(homeDir, ".cursor", "mcp.json"),
    vscodeUserDir,
    vscodeConfig: path.join(vscodeUserDir, "mcp.json"),
    windsurfDir: path.join(homeDir, ".codeium", "windsurf"),
    windsurfConfig: path.join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
    codexDir: path.join(homeDir, ".codex"),
    codexConfig: path.join(homeDir, ".codex", "config.toml"),
    clineDir: path.join(vscodeUserDir, "globalStorage", "saoudrizwan.claude-dev"),
    clineConfig: path.join(
      vscodeUserDir,
      "globalStorage",
      "saoudrizwan.claude-dev",
      "settings",
      "cline_mcp_settings.json",
    ),
    geminiDir: path.join(homeDir, ".gemini"),
    geminiConfig: path.join(homeDir, ".gemini", "settings.json"),
    antigravityDir: path.join(homeDir, ".gemini", "config"),
    antigravityConfig: path.join(homeDir, ".gemini", "config", "mcp_config.json"),
    openclawDir: path.join(homeDir, ".openclaw"),
    openclawConfig: path.join(homeDir, ".openclaw", "mcp.json"),
  };
}

/**
 * Detects locally installed AI coding & computer-use agents so
 * `npx opentiara` and `opentiara connect` can offer 1-click MCP registration.
 */
export function detectInstalledAgents({
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
  existsSync = fs.existsSync,
  spawnSyncFn = spawnSync,
} = {}) {
  const paths = resolveAgentPaths({ homeDir, platform, env });
  const claudeCli = hasCli("claude", spawnSyncFn);
  const codexCli = hasCli("codex", spawnSyncFn);
  const geminiCli = hasCli("gemini", spawnSyncFn);
  const openclawCli = hasCli("openclaw", spawnSyncFn);

  const safeExists = (p) => Boolean(homeDir && p && existsSync(p));

  return [
    {
      id: "claude-code",
      name: "Claude Code",
      format: "json",
      detected: claudeCli || safeExists(paths.claudeCodeDir),
      cliAvailable: claudeCli,
      configPath: paths.claudeCodeConfig,
    },
    {
      id: "claude-desktop",
      name: "Claude Desktop",
      format: "json",
      detected: safeExists(paths.claudeDesktopDir) || safeExists(paths.claudeDesktopConfig),
      cliAvailable: false,
      configPath: paths.claudeDesktopConfig,
    },
    {
      id: "cursor",
      name: "Cursor",
      format: "json",
      detected: safeExists(paths.cursorDir),
      cliAvailable: false,
      configPath: paths.cursorConfig,
    },
    {
      id: "vscode",
      name: "VS Code / GitHub Copilot",
      format: "json",
      detected: safeExists(paths.vscodeUserDir),
      cliAvailable: false,
      configPath: paths.vscodeConfig,
    },
    {
      id: "windsurf",
      name: "Windsurf",
      format: "json",
      detected: safeExists(paths.windsurfDir),
      cliAvailable: false,
      configPath: paths.windsurfConfig,
    },
    {
      id: "codex",
      name: "Codex CLI",
      format: "toml",
      detected: codexCli || safeExists(paths.codexDir),
      cliAvailable: codexCli,
      configPath: paths.codexConfig,
    },
    {
      id: "cline",
      name: "Cline",
      format: "json",
      detected: safeExists(paths.clineDir),
      cliAvailable: false,
      configPath: paths.clineConfig,
    },
    {
      id: "gemini-cli",
      name: "Gemini CLI",
      format: "json",
      detected: geminiCli || safeExists(paths.geminiDir),
      cliAvailable: geminiCli,
      configPath: paths.geminiConfig,
    },
    {
      id: "antigravity",
      name: "Antigravity",
      format: "json",
      detected: safeExists(paths.antigravityConfig) || safeExists(paths.antigravityDir),
      cliAvailable: false,
      configPath: paths.antigravityConfig,
    },
    {
      id: "openclaw",
      name: "OpenClaw",
      format: "json",
      detected: openclawCli || safeExists(paths.openclawDir) || safeExists(paths.openclawConfig),
      cliAvailable: openclawCli,
      configPath: paths.openclawConfig,
    },
  ];
}
