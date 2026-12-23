import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { SecurityInvariantError } from "../guard/index.mjs";

const DEFAULT_MCP_ENTRY = Object.freeze({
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

function hasCli(bin, spawnSyncFn = spawnSync) {
  try {
    const res = spawnSyncFn(bin, ["--version"], { stdio: "ignore", timeout: 1500 });
    return res && res.status === 0;
  } catch {
    return false;
  }
}

function getAppDataRoot({ homeDir = os.homedir(), platform = process.platform, env = process.env } = {}) {
  if (platform === "darwin") {
    return path.join(homeDir, "Library", "Application Support");
  }
  if (platform === "win32") {
    return env.APPDATA || path.join(homeDir, "AppData", "Roaming");
  }
  return env.XDG_CONFIG_HOME || path.join(homeDir, ".config");
}

function resolveAgentPaths({ homeDir = os.homedir(), platform = process.platform, env = process.env } = {}) {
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
 * Detects locally installed AI coding & computer-use agents (8 major clients) so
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

/**
 * Safely inserts or updates a JSON MCP server entry (`mcpServers` or VS Code `servers`)
 * without clobbering unrelated keys or corrupting malformed JSON files. Creates a `.bak` backup.
 */
export function upsertMcpServerConfig(
  configPath,
  {
    serverName = "opentiara",
    command = DEFAULT_MCP_ENTRY.command,
    args = [...DEFAULT_MCP_ENTRY.args],
    rootKey = "mcpServers",
    extraFields = null,
  } = {},
) {
  if (typeof configPath !== "string" || !configPath.trim()) {
    throw new Error("configPath is required.");
  }

  let data = {};
  const existed = fs.existsSync(configPath);
  if (existed) {
    const raw = fs.readFileSync(configPath, "utf8");
    if (raw.trim().length > 0) {
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("Root JSON value is not an object.");
        }
        data = parsed;
      } catch (err) {
        throw new Error(
          `Refusing to overwrite malformed JSON at ${configPath}: ${err.message}`,
        );
      }
    }
  }

  if (!data[rootKey] || typeof data[rootKey] !== "object" || Array.isArray(data[rootKey])) {
    data[rootKey] = {};
  }

  const desiredEntry = {
    ...(extraFields && typeof extraFields === "object" ? extraFields : {}),
    command,
    args,
  };

  const existing = data[rootKey][serverName];
  if (existing && JSON.stringify(existing) === JSON.stringify(desiredEntry)) {
    return {
      updated: false,
      alreadyConfigured: true,
      configPath,
      backupPath: null,
    };
  }

  fs.mkdirSync(path.dirname(configPath), { recursive: true, mode: 0o700 });
  let backupPath = null;
  if (existed) {
    backupPath = `${configPath}.bak`;
    fs.copyFileSync(configPath, backupPath);
    try {
      fs.chmodSync(backupPath, 0o600);
    } catch {
      // ignore chmod on Windows
    }
  }

  data[rootKey][serverName] = desiredEntry;
  fs.writeFileSync(configPath, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });

  return {
    updated: true,
    alreadyConfigured: false,
    configPath,
    backupPath,
  };
}

/**
 * Safely appends an idempotent `[mcp_servers.<serverName>]` TOML section (for Codex CLI)
 * while preserving existing config and creating a `.bak` backup on update.
 */
export function upsertTomlMcpServerConfig(
  configPath,
  {
    serverName = "opentiara",
    command = DEFAULT_MCP_ENTRY.command,
    args = [...DEFAULT_MCP_ENTRY.args],
  } = {},
) {
  if (typeof configPath !== "string" || !configPath.trim()) {
    throw new Error("configPath is required.");
  }

  const sectionHeader = `[mcp_servers.${serverName}]`;
  const existed = fs.existsSync(configPath);
  const existingText = existed ? fs.readFileSync(configPath, "utf8") : "";

  const headerRe = new RegExp(`^\\s*\\[mcp_servers\\.${serverName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\]\\s*$`, "m");
  if (headerRe.test(existingText)) {
    return {
      updated: false,
      alreadyConfigured: true,
      configPath,
      backupPath: null,
    };
  }

  fs.mkdirSync(path.dirname(configPath), { recursive: true, mode: 0o700 });
  let backupPath = null;
  if (existed) {
    backupPath = `${configPath}.bak`;
    fs.copyFileSync(configPath, backupPath);
    try {
      fs.chmodSync(backupPath, 0o600);
    } catch {
      // ignore chmod on Windows
    }
  }

  const serializedArgs = args.map((a) => JSON.stringify(String(a))).join(", ");
  const block = `${sectionHeader}\ncommand = ${JSON.stringify(String(command))}\nargs = [${serializedArgs}]\n`;
  const prefix = existingText.length > 0 && !existingText.endsWith("\n") ? `${existingText}\n\n` : existingText.length > 0 ? `${existingText}\n` : "";
  fs.writeFileSync(configPath, `${prefix}${block}`, { mode: 0o600 });

  return {
    updated: true,
    alreadyConfigured: false,
    configPath,
    backupPath,
  };
}

/**
 * Registers OpenTiara MCP (and optional `opentiara proxy` browser preset) in any of
 * the 9 supported AI coding agents.
 */
export function configureAgentMcp(
  agentId,
  {
    homeDir = os.homedir(),
    platform = process.platform,
    env = process.env,
    spawnSyncFn = spawnSync,
    proxyPreset = null,
    cdpProxyPort = 9223,
    bridgeElicitation = null,
  } = {},
) {
  const paths = resolveAgentPaths({ homeDir, platform, env });
  const preset = proxyPreset
    ? buildProxyPresetConfig(proxyPreset, { cdpProxyPort, bridgeElicitation })
    : null;

  const entriesToWrite = preset
    ? [
        { serverName: "opentiara", ...preset.opentiaraEntry },
        { serverName: preset.serverName, ...preset.proxyEntry },
      ]
    : [{ serverName: "opentiara", command: DEFAULT_MCP_ENTRY.command, args: [...DEFAULT_MCP_ENTRY.args] }];

  const applyJsonEntries = (configPath, { rootKey = "mcpServers", extraFields = null } = {}) => {
    let anyUpdated = false;
    let lastBackup = null;
    for (const entry of entriesToWrite) {
      const res = upsertMcpServerConfig(configPath, {
        serverName: entry.serverName,
        command: entry.command,
        args: entry.args,
        rootKey,
        extraFields,
      });
      if (res.updated) anyUpdated = true;
      if (res.backupPath) lastBackup = res.backupPath;
    }
    return {
      updated: anyUpdated,
      alreadyConfigured: !anyUpdated,
      configPath,
      backupPath: lastBackup,
      ...(preset ? { proxyPreset: preset.presetId, servers: entriesToWrite.map((e) => e.serverName) } : {}),
    };
  };

  if (agentId === "claude-code") {
    if (hasCli("claude", spawnSyncFn)) {
      let allOk = true;
      for (const entry of entriesToWrite) {
        const res = spawnSyncFn(
          "claude",
          ["mcp", "add", entry.serverName, "--", entry.command, ...entry.args],
          { stdio: "pipe", encoding: "utf8", timeout: 10_000, shell: false },
        );
        if (!res || res.status !== 0) {
          allOk = false;
          break;
        }
      }
      if (allOk) {
        return {
          updated: true,
          alreadyConfigured: false,
          viaCli: true,
          configPath: "claude mcp",
          backupPath: null,
          ...(preset ? { proxyPreset: preset.presetId, servers: entriesToWrite.map((e) => e.serverName) } : {}),
        };
      }
    }
    return applyJsonEntries(paths.claudeCodeConfig);
  }
  if (agentId === "claude-desktop") {
    return applyJsonEntries(paths.claudeDesktopConfig);
  }
  if (agentId === "cursor") {
    return applyJsonEntries(paths.cursorConfig);
  }
  if (agentId === "vscode") {
    return applyJsonEntries(paths.vscodeConfig, {
      rootKey: "servers",
      extraFields: { type: "stdio" },
    });
  }
  if (agentId === "windsurf") {
    return applyJsonEntries(paths.windsurfConfig);
  }
  if (agentId === "codex") {
    let anyUpdated = false;
    let lastBackup = null;
    for (const entry of entriesToWrite) {
      const res = upsertTomlMcpServerConfig(paths.codexConfig, {
        serverName: entry.serverName,
        command: entry.command,
        args: entry.args,
      });
      if (res.updated) anyUpdated = true;
      if (res.backupPath) lastBackup = res.backupPath;
    }
    return {
      updated: anyUpdated,
      alreadyConfigured: !anyUpdated,
      configPath: paths.codexConfig,
      backupPath: lastBackup,
      ...(preset ? { proxyPreset: preset.presetId, servers: entriesToWrite.map((e) => e.serverName) } : {}),
    };
  }
  if (agentId === "cline") {
    return applyJsonEntries(paths.clineConfig);
  }
  if (agentId === "gemini-cli") {
    return applyJsonEntries(paths.geminiConfig);
  }
  if (agentId === "antigravity") {
    return applyJsonEntries(paths.antigravityConfig);
  }
  if (agentId === "openclaw") {
    if (hasCli("openclaw", spawnSyncFn)) {
      let allOk = true;
      for (const entry of entriesToWrite) {
        const res = spawnSyncFn(
          "openclaw",
          ["mcp", "add", entry.serverName, "--", entry.command, ...entry.args],
          { stdio: "pipe", encoding: "utf8", timeout: 10_000, shell: false },
        );
        if (!res || res.status !== 0) {
          allOk = false;
          break;
        }
      }
      if (allOk) {
        return {
          updated: true,
          alreadyConfigured: false,
          viaCli: true,
          configPath: "openclaw mcp",
          backupPath: null,
          ...(preset ? { proxyPreset: preset.presetId, servers: entriesToWrite.map((e) => e.serverName) } : {}),
        };
      }
    }
    return applyJsonEntries(paths.openclawConfig);
  }
  throw new Error(`Unsupported agentId for auto-configuration: ${agentId}`);
}

export const CLAUDE_SHIELD_MATCHER = "Bash|Read|Edit|Write|Grep|Glob|WebFetch|mcp__.*";

function resolveClaudeSettingsPath(homeDir = os.homedir()) {
  return path.join(homeDir, ".claude", "settings.json");
}

export const CLAUDE_SHIELD_POST_MATCHER = "Bash|Read|Grep|WebFetch|mcp__.*";

function isOpenTiaraHookEntry(entry) {
  if (!entry || typeof entry !== "object") return false;
  const hooks = Array.isArray(entry.hooks) ? entry.hooks : [];
  return hooks.some(
    (h) =>
      typeof h?.command === "string" &&
      (h.command.includes("pre-tool-use-hook.mjs") || h.command.includes("post-tool-use-hook.mjs")),
  );
}

function isOpenTiaraPostHookEntry(entry) {
  if (!entry || typeof entry !== "object") return false;
  const hooks = Array.isArray(entry.hooks) ? entry.hooks : [];
  return hooks.some(
    (h) => typeof h?.command === "string" && h.command.includes("post-tool-use-hook.mjs"),
  );
}

function resolveOpenClawPluginsPath(homeDir = os.homedir()) {
  return path.join(homeDir, ".openclaw", "plugins.json");
}

/**
 * Installs or updates the OpenTiara Little Snitch `PreToolUse` (and optional `PostToolUse`)
 * firewall hooks in `~/.claude/settings.json` idempotently (creates a `.bak` backup with mode 0600).
 */
export function installClaudeCodeShield({
  homeDir = os.homedir(),
  hookScriptPath,
  postHookScriptPath = null,
  matcher = CLAUDE_SHIELD_MATCHER,
  postMatcher = CLAUDE_SHIELD_POST_MATCHER,
  dryRun = false,
} = {}) {
  if (!hookScriptPath || typeof hookScriptPath !== "string") {
    throw new Error("hookScriptPath is required.");
  }
  const settingsPath = resolveClaudeSettingsPath(homeDir);
  const desiredCommand = `node ${JSON.stringify(hookScriptPath)}`;
  const desiredEntry = {
    matcher,
    hooks: [{ type: "command", command: desiredCommand }],
  };
  const desiredPostEntry = postHookScriptPath
    ? {
        matcher: postMatcher,
        hooks: [{ type: "command", command: `node ${JSON.stringify(postHookScriptPath)}` }],
      }
    : null;

  let data = {};
  const existed = fs.existsSync(settingsPath);
  if (existed) {
    const raw = fs.readFileSync(settingsPath, "utf8");
    if (raw.trim().length > 0) {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error(`Refusing to overwrite non-object JSON at ${settingsPath}`);
      }
      data = parsed;
    }
  }

  if (!data.hooks || typeof data.hooks !== "object") data.hooks = {};
  const existingPre = Array.isArray(data.hooks.PreToolUse) ? [...data.hooks.PreToolUse] : [];
  const existingIdx = existingPre.findIndex(isOpenTiaraHookEntry);
  const preChanged =
    existingIdx < 0 || JSON.stringify(existingPre[existingIdx]) !== JSON.stringify(desiredEntry);

  if (existingIdx >= 0) existingPre[existingIdx] = desiredEntry;
  else existingPre.push(desiredEntry);
  data.hooks.PreToolUse = existingPre;

  let postChanged = false;
  if (desiredPostEntry) {
    const existingPost = Array.isArray(data.hooks.PostToolUse) ? [...data.hooks.PostToolUse] : [];
    const postIdx = existingPost.findIndex(isOpenTiaraPostHookEntry);
    postChanged =
      postIdx < 0 || JSON.stringify(existingPost[postIdx]) !== JSON.stringify(desiredPostEntry);
    if (postIdx >= 0) existingPost[postIdx] = desiredPostEntry;
    else existingPost.push(desiredPostEntry);
    data.hooks.PostToolUse = existingPost;
  }

  if (!preChanged && !postChanged) {
    return {
      installed: true,
      updated: false,
      alreadyConfigured: true,
      settingsPath,
      matcher,
      postHookInstalled: Boolean(desiredPostEntry),
      command: desiredCommand,
      backupPath: null,
    };
  }

  let backupPath = null;
  if (!dryRun) {
    fs.mkdirSync(path.dirname(settingsPath), { recursive: true, mode: 0o700 });
    if (existed) {
      backupPath = `${settingsPath}.bak`;
      fs.copyFileSync(settingsPath, backupPath);
      try {
        fs.chmodSync(backupPath, 0o600);
      } catch {
        // ignore chmod on Windows
      }
    }
    fs.writeFileSync(settingsPath, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  }

  return {
    installed: !dryRun,
    dryRun: Boolean(dryRun),
    updated: true,
    alreadyConfigured: false,
    settingsPath,
    matcher,
    postHookInstalled: Boolean(desiredPostEntry),
    command: desiredCommand,
    backupPath,
  };
}

/**
 * Removes the OpenTiara `PreToolUse` and `PostToolUse` hooks from `~/.claude/settings.json`
 * while preserving unrelated user hooks.
 */
export function uninstallClaudeCodeShield({ homeDir = os.homedir(), dryRun = false } = {}) {
  const settingsPath = resolveClaudeSettingsPath(homeDir);
  if (!fs.existsSync(settingsPath)) {
    return { removed: false, settingsPath };
  }
  const data = JSON.parse(fs.readFileSync(settingsPath, "utf8"));
  const existingPre = Array.isArray(data?.hooks?.PreToolUse) ? data.hooks.PreToolUse : [];
  const filteredPre = existingPre.filter((entry) => !isOpenTiaraHookEntry(entry));
  const existingPost = Array.isArray(data?.hooks?.PostToolUse) ? data.hooks.PostToolUse : [];
  const filteredPost = existingPost.filter((entry) => !isOpenTiaraPostHookEntry(entry));
  const removed = filteredPre.length !== existingPre.length || filteredPost.length !== existingPost.length;
  if (!removed) {
    return { removed: false, settingsPath };
  }
  if (!dryRun) {
    const backupPath = `${settingsPath}.bak`;
    fs.copyFileSync(settingsPath, backupPath);
    if (!data.hooks || typeof data.hooks !== "object") data.hooks = {};
    data.hooks.PreToolUse = filteredPre;
    if (Array.isArray(data.hooks.PostToolUse)) {
      data.hooks.PostToolUse = filteredPost;
    }
    fs.writeFileSync(settingsPath, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  }
  return { removed: true, dryRun: Boolean(dryRun), settingsPath };
}

/**
 * Registers the OpenTiara bidirectional firewall plugin in `~/.openclaw/plugins.json`.
 */
export function installOpenClawShield({
  homeDir = os.homedir(),
  pluginPath,
  dryRun = false,
} = {}) {
  if (!pluginPath || typeof pluginPath !== "string") {
    throw new Error("pluginPath is required.");
  }
  const pluginsPath = resolveOpenClawPluginsPath(homeDir);
  let data = { plugins: [] };
  const existed = fs.existsSync(pluginsPath);
  if (existed) {
    const raw = fs.readFileSync(pluginsPath, "utf8");
    if (raw.trim().length > 0) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        data = { plugins: parsed };
      } else if (parsed && typeof parsed === "object") {
        data = { ...parsed, plugins: Array.isArray(parsed.plugins) ? [...parsed.plugins] : [] };
      }
    }
  }

  const entry = {
    id: "opentiara-firewall",
    path: pluginPath,
    enabled: true,
    events: ["tool:pre", "tool:post"],
  };
  const idx = data.plugins.findIndex(
    (p) => (typeof p === "string" ? p.includes("opentiara-firewall-plugin") : p?.id === "opentiara-firewall"),
  );
  if (idx >= 0 && JSON.stringify(data.plugins[idx]) === JSON.stringify(entry)) {
    return { installed: true, updated: false, alreadyConfigured: true, pluginsPath, pluginPath };
  }
  if (idx >= 0) data.plugins[idx] = entry;
  else data.plugins.push(entry);

  if (!dryRun) {
    fs.mkdirSync(path.dirname(pluginsPath), { recursive: true, mode: 0o700 });
    if (existed) {
      const backupPath = `${pluginsPath}.bak`;
      fs.copyFileSync(pluginsPath, backupPath);
      try {
        fs.chmodSync(backupPath, 0o600);
      } catch {
        // ignore chmod on Windows
      }
    }
    fs.writeFileSync(pluginsPath, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  }
  return { installed: !dryRun, dryRun: Boolean(dryRun), updated: true, alreadyConfigured: false, pluginsPath, pluginPath };
}

/**
 * Removes the OpenTiara firewall plugin from `~/.openclaw/plugins.json`.
 */
export function uninstallOpenClawShield({ homeDir = os.homedir(), dryRun = false } = {}) {
  const pluginsPath = resolveOpenClawPluginsPath(homeDir);
  if (!fs.existsSync(pluginsPath)) return { removed: false, pluginsPath };
  const parsed = JSON.parse(fs.readFileSync(pluginsPath, "utf8"));
  const list = Array.isArray(parsed?.plugins) ? parsed.plugins : [];
  const filtered = list.filter(
    (p) => !(typeof p === "string" ? p.includes("opentiara-firewall-plugin") : p?.id === "opentiara-firewall"),
  );
  if (filtered.length === list.length) return { removed: false, pluginsPath };
  if (!dryRun) {
    fs.copyFileSync(pluginsPath, `${pluginsPath}.bak`);
    fs.writeFileSync(pluginsPath, `${JSON.stringify({ ...parsed, plugins: filtered }, null, 2)}\n`, { mode: 0o600 });
  }
  return { removed: true, dryRun: Boolean(dryRun), pluginsPath };
}

function getJsonAgentTargets({ homeDir = os.homedir(), platform = process.platform, env = process.env } = {}) {
  const paths = resolveAgentPaths({ homeDir, platform, env });
  return [
    { id: "claude-code", configPath: paths.claudeCodeConfig, rootKey: "mcpServers" },
    { id: "claude-desktop", configPath: paths.claudeDesktopConfig, rootKey: "mcpServers" },
    { id: "cursor", configPath: paths.cursorConfig, rootKey: "mcpServers" },
    { id: "vscode", configPath: paths.vscodeConfig, rootKey: "servers" },
    { id: "windsurf", configPath: paths.windsurfConfig, rootKey: "mcpServers" },
    { id: "cline", configPath: paths.clineConfig, rootKey: "mcpServers" },
    { id: "gemini-cli", configPath: paths.geminiConfig, rootKey: "mcpServers" },
    { id: "antigravity", configPath: paths.antigravityConfig, rootKey: "mcpServers" },
    { id: "openclaw", configPath: paths.openclawConfig, rootKey: "mcpServers" },
  ];
}

function isWrappedByOpenTiaraProxy(entry) {
  if (!entry || typeof entry !== "object" || !Array.isArray(entry.args)) return false;
  const args = entry.args.map((a) => String(a));
  const opentiaraIdx = args.indexOf("opentiara");
  const proxyIdx = args.indexOf("proxy");
  const dashDashIdx = args.indexOf("--");
  return opentiaraIdx >= 0 && proxyIdx > opentiaraIdx && dashDashIdx > proxyIdx && dashDashIdx < args.length - 1;
}

/**
 * Wraps third-party stdio MCP server entries across detected JSON agent configs
 * with `npx -y opentiara proxy --server-name <name> -- <origCmd> [origArgs...]`
 * so every MCP `tools/call` and upstream `tools/list` passes through the firewall.
 */
export function wrapAgentMcpConfigs({
  agentIds = null,
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
  dryRun = false,
} = {}) {
  const allowedSet = Array.isArray(agentIds) && agentIds.length > 0 ? new Set(agentIds) : null;
  const targets = getJsonAgentTargets({ homeDir, platform, env }).filter(
    (t) => !allowedSet || allowedSet.has(t.id),
  );

  const wrapped = [];
  const skipped = [];
  let agentsUpdated = 0;

  for (const target of targets) {
    if (!fs.existsSync(target.configPath)) continue;
    let data;
    try {
      const raw = fs.readFileSync(target.configPath, "utf8");
      if (!raw.trim()) continue;
      data = JSON.parse(raw);
    } catch (err) {
      skipped.push({ agentId: target.id, configPath: target.configPath, reason: `parse_error:${err.message}` });
      continue;
    }

    const bucket = data?.[target.rootKey];
    if (!bucket || typeof bucket !== "object" || Array.isArray(bucket)) continue;

    let modified = false;
    for (const [serverName, entry] of Object.entries(bucket)) {
      if (serverName === "opentiara") {
        skipped.push({ agentId: target.id, serverName, reason: "self" });
        continue;
      }
      if (!entry || typeof entry !== "object" || typeof entry.command !== "string" || !entry.command.trim()) {
        skipped.push({ agentId: target.id, serverName, reason: "non_stdio" });
        continue;
      }
      if (isWrappedByOpenTiaraProxy(entry)) {
        skipped.push({ agentId: target.id, serverName, reason: "already_wrapped" });
        continue;
      }

      const origArgs = Array.isArray(entry.args) ? entry.args : [];
      bucket[serverName] = {
        ...entry,
        command: "npx",
        args: ["-y", "opentiara", "proxy", "--server-name", serverName, "--", entry.command, ...origArgs],
      };
      wrapped.push({ agentId: target.id, configPath: target.configPath, serverName });
      modified = true;
    }

    if (modified) {
      agentsUpdated += 1;
      if (!dryRun) {
        const backupPath = `${target.configPath}.bak`;
        fs.copyFileSync(target.configPath, backupPath);
        try {
          fs.chmodSync(backupPath, 0o600);
        } catch {
          // ignore chmod on Windows
        }
        fs.writeFileSync(target.configPath, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
      }
    }
  }

  return { agentsUpdated, dryRun: Boolean(dryRun), wrapped, skipped };
}

/**
 * Unwraps MCP server entries previously wrapped with `opentiara proxy -- <origCmd> [origArgs...]`.
 */
export function unwrapAgentMcpConfigs({
  agentIds = null,
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
  dryRun = false,
} = {}) {
  const allowedSet = Array.isArray(agentIds) && agentIds.length > 0 ? new Set(agentIds) : null;
  const targets = getJsonAgentTargets({ homeDir, platform, env }).filter(
    (t) => !allowedSet || allowedSet.has(t.id),
  );

  const unwrapped = [];
  let agentsUpdated = 0;

  for (const target of targets) {
    if (!fs.existsSync(target.configPath)) continue;
    let data;
    try {
      const raw = fs.readFileSync(target.configPath, "utf8");
      if (!raw.trim()) continue;
      data = JSON.parse(raw);
    } catch {
      continue;
    }

    const bucket = data?.[target.rootKey];
    if (!bucket || typeof bucket !== "object" || Array.isArray(bucket)) continue;

    let modified = false;
    for (const [serverName, entry] of Object.entries(bucket)) {
      if (!isWrappedByOpenTiaraProxy(entry)) continue;
      const args = entry.args.map((a) => String(a));
      const dashDashIdx = args.indexOf("--");
      const origCmd = args[dashDashIdx + 1];
      const origArgs = entry.args.slice(dashDashIdx + 2);
      bucket[serverName] = {
        ...entry,
        command: origCmd,
        args: origArgs,
      };
      unwrapped.push({ agentId: target.id, configPath: target.configPath, serverName });
      modified = true;
    }

    if (modified) {
      agentsUpdated += 1;
      if (!dryRun) {
        const backupPath = `${target.configPath}.bak`;
        fs.copyFileSync(target.configPath, backupPath);
        try {
          fs.chmodSync(backupPath, 0o600);
        } catch {
          // ignore chmod on Windows
        }
        fs.writeFileSync(target.configPath, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
      }
    }
  }

  return { agentsUpdated, dryRun: Boolean(dryRun), unwrapped };
}

/**
 * Checks whether the OpenTiara firewall shield is currently installed in Claude Code
 * and counts third-party MCP servers wrapped with `opentiara proxy`.
 */
export function getShieldStatus({
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
} = {}) {
  const settingsPath = resolveClaudeSettingsPath(homeDir);
  let claudeCode = { installed: false, preToolUse: false, postToolUse: false, settingsPath, matcher: null };
  if (fs.existsSync(settingsPath)) {
    try {
      const data = JSON.parse(fs.readFileSync(settingsPath, "utf8"));
      const existingPre = Array.isArray(data?.hooks?.PreToolUse) ? data.hooks.PreToolUse : [];
      const existingPost = Array.isArray(data?.hooks?.PostToolUse) ? data.hooks.PostToolUse : [];
      const entry = existingPre.find(isOpenTiaraHookEntry);
      const postEntry = existingPost.find(isOpenTiaraPostHookEntry);
      claudeCode = {
        installed: Boolean(entry),
        preToolUse: Boolean(entry),
        postToolUse: Boolean(postEntry),
        settingsPath,
        matcher: entry?.matcher || null,
      };
    } catch {
      // ignore parse failure
    }
  }

  const pluginsPath = resolveOpenClawPluginsPath(homeDir);
  let openclaw = { installed: false, pluginsPath };
  if (fs.existsSync(pluginsPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(pluginsPath, "utf8"));
      const list = Array.isArray(parsed?.plugins) ? parsed.plugins : [];
      const found = list.some(
        (p) => (typeof p === "string" ? p.includes("opentiara-firewall-plugin") : p?.id === "opentiara-firewall"),
      );
      openclaw = { installed: found, pluginsPath };
    } catch {
      // ignore parse failure
    }
  }

  const wrappedServers = [];
  for (const target of getJsonAgentTargets({ homeDir, platform, env })) {
    if (!fs.existsSync(target.configPath)) continue;
    try {
      const data = JSON.parse(fs.readFileSync(target.configPath, "utf8"));
      const bucket = data?.[target.rootKey];
      if (!bucket || typeof bucket !== "object") continue;
      for (const [serverName, entry] of Object.entries(bucket)) {
        if (isWrappedByOpenTiaraProxy(entry)) {
          wrappedServers.push({ agentId: target.id, serverName, configPath: target.configPath });
        }
      }
    } catch {
      // ignore unreadable configs
    }
  }

  return {
    claudeCode,
    openclaw,
    wrappedMcpCount: wrappedServers.length,
    wrappedServers,
  };
}

/**
 * Opens a strictly loopback local Hub URL in the user's default desktop browser.
 */
export function openInDefaultBrowser(
  targetUrl,
  { platform = process.platform, spawnFn = spawn } = {},
) {
  let parsed;
  try {
    parsed = new URL(String(targetUrl || ""));
  } catch {
    throw new SecurityInvariantError("Invalid browser URL.", {
      code: "INVALID_BROWSER_URL",
      statusCode: 400,
    });
  }
  if (
    parsed.protocol !== "http:" ||
    !["127.0.0.1", "localhost"].includes(parsed.hostname.toLowerCase())
  ) {
    throw new SecurityInvariantError(
      `Refusing to auto-open non-loopback URL (${parsed.origin}).`,
      { code: "NON_LOOPBACK_BROWSER_URL", statusCode: 403 },
    );
  }

  let cmd;
  let args;
  if (platform === "darwin") {
    cmd = "open";
    args = [parsed.toString()];
  } else if (platform === "win32") {
    cmd = "cmd";
    args = ["/c", "start", "", parsed.toString()];
  } else {
    cmd = "xdg-open";
    args = [parsed.toString()];
  }

  const child = spawnFn(cmd, args, { detached: true, stdio: "ignore" });
  child.unref?.();
  return { opened: true, cmd, url: parsed.toString() };
}
