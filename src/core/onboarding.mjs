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
      (h.command.includes("pre-tool-use-hook.mjs") ||
        h.command.includes("post-tool-use-hook.mjs") ||
        h.command.includes("opentiara hook claude-code")),
  );
}

function isOpenTiaraPostHookEntry(entry) {
  if (!entry || typeof entry !== "object") return false;
  const hooks = Array.isArray(entry.hooks) ? entry.hooks : [];
  return hooks.some(
    (h) =>
      typeof h?.command === "string" &&
      (h.command.includes("post-tool-use-hook.mjs") ||
        (h.command.includes("opentiara hook claude-code") && h.command.includes("--event post"))),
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
  permanentBin = undefined,
  dryRun = false,
} = {}) {
  if (!hookScriptPath || typeof hookScriptPath !== "string") {
    throw new Error("hookScriptPath is required.");
  }
  const settingsPath = resolveClaudeSettingsPath(homeDir);
  const desiredCommand = isEphemeralNpxPath(hookScriptPath)
    ? buildUniversalHookCommand(hookScriptPath, "claude-code", "pre", { permanentBin })
    : `node ${JSON.stringify(hookScriptPath)}`;
  const desiredPostCommand = postHookScriptPath
    ? isEphemeralNpxPath(postHookScriptPath)
      ? buildUniversalHookCommand(postHookScriptPath, "claude-code", "post", { permanentBin })
      : `node ${JSON.stringify(postHookScriptPath)}`
    : null;
  const desiredEntry = {
    matcher,
    hooks: [{ type: "command", command: desiredCommand }],
  };
  const desiredPostEntry = desiredPostCommand
    ? {
        matcher: postMatcher,
        hooks: [{ type: "command", command: desiredPostCommand }],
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

function writeJsonWithBackup(targetPath, data, { existed, dryRun }) {
  let backupPath = null;
  if (!dryRun) {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o700 });
    if (existed) {
      backupPath = `${targetPath}.bak`;
      fs.copyFileSync(targetPath, backupPath);
      try {
        fs.chmodSync(backupPath, 0o600);
      } catch {
        // ignore chmod on Windows
      }
    }
    fs.writeFileSync(targetPath, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  }
  return backupPath;
}

function readJsonObjectOrEmpty(targetPath) {
  const existed = fs.existsSync(targetPath);
  if (!existed) return { data: {}, existed: false };
  const raw = fs.readFileSync(targetPath, "utf8");
  if (!raw.trim()) return { data: {}, existed: true };
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Refusing to overwrite non-object JSON at ${targetPath}`);
  }
  return { data: parsed, existed: true };
}

/**
 * Returns true when a file path points inside npm's ephemeral `_npx` cache directory,
 * which may be garbage-collected later and should not be hardcoded into permanent hooks
 * or OS background services.
 */
export function isEphemeralNpxPath(filePath) {
  return /[/\\]_npx[/\\]/i.test(String(filePath || ""));
}

/**
 * Resolves a permanent global `opentiara` CLI binary on PATH (excluding `_npx` cache paths).
 */
export function resolvePermanentCliBinary({
  platform = process.platform,
  spawnSyncFn = spawnSync,
} = {}) {
  const probeCmd = platform === "win32" ? "where" : "which";
  try {
    const res = spawnSyncFn(probeCmd, ["opentiara"], {
      encoding: "utf8",
      timeout: 2000,
      shell: false,
    });
    if (!res || res.status !== 0) return null;
    const candidates = String(res.stdout || "")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    for (const candidate of candidates) {
      if (isEphemeralNpxPath(candidate)) continue;
      let resolved = candidate;
      try {
        resolved = fs.realpathSync(candidate);
      } catch {
        // keep candidate if symlink cannot be resolved
      }
      if (!isEphemeralNpxPath(resolved)) {
        return candidate;
      }
    }
    return null;
  } catch {
    return null;
  }
}

function isOpenTiaraUniversalCommand(cmd) {
  return (
    typeof cmd === "string" &&
    (cmd.includes("integrations/universal/hook.mjs") ||
      cmd.includes("integrations\\universal\\hook.mjs") ||
      cmd.includes("opentiara hook "))
  );
}

export function buildUniversalHookCommand(
  hookScriptPath,
  agent,
  event = "pre",
  { permanentBin = undefined } = {},
) {
  if (!isEphemeralNpxPath(hookScriptPath)) {
    return `node ${JSON.stringify(hookScriptPath)} --agent ${agent} --event ${event}`;
  }
  const bin = permanentBin !== undefined ? permanentBin : resolvePermanentCliBinary();
  if (bin) {
    return `${JSON.stringify(bin)} hook ${agent} --event ${event}`;
  }
  return `npx -y opentiara hook ${agent} --event ${event}`;
}

export const ANTIGRAVITY_SHIELD_MATCHER =
  "run_command|read_file|write_file|edit_file|view_file|replace_file_content|multi_replace_file_content|call_mcp_tool|browser_.*";

/**
 * Installs or updates the OpenTiara `PreToolUse` firewall hook for Antigravity
 * in `~/.gemini/config/hooks.json` (global) or `<workspaceDir>/.agents/hooks.json`.
 */
export function installAntigravityShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  hookScriptPath,
  matcher = ANTIGRAVITY_SHIELD_MATCHER,
  dryRun = false,
} = {}) {
  if (!hookScriptPath || typeof hookScriptPath !== "string") {
    throw new Error("hookScriptPath is required.");
  }
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".agents", "hooks.json")
    : path.join(homeDir, ".gemini", "config", "hooks.json");
  const { data, existed } = readJsonObjectOrEmpty(configPath);
  const command = buildUniversalHookCommand(hookScriptPath, "antigravity", "pre");
  const desired = {
    enabled: true,
    PreToolUse: [
      {
        matcher,
        hooks: [{ type: "command", command, timeout: 15 }],
      },
    ],
  };

  if (JSON.stringify(data["opentiara-firewall"]) === JSON.stringify(desired)) {
    return {
      agent: "antigravity",
      installed: true,
      updated: false,
      alreadyConfigured: true,
      dryRun: Boolean(dryRun),
      configPath,
      command,
      backupPath: null,
    };
  }

  data["opentiara-firewall"] = desired;
  const backupPath = writeJsonWithBackup(configPath, data, { existed, dryRun });
  return {
    agent: "antigravity",
    installed: !dryRun,
    updated: true,
    alreadyConfigured: false,
    dryRun: Boolean(dryRun),
    configPath,
    command,
    backupPath,
  };
}

export function uninstallAntigravityShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  dryRun = false,
} = {}) {
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".agents", "hooks.json")
    : path.join(homeDir, ".gemini", "config", "hooks.json");
  if (!fs.existsSync(configPath)) return { agent: "antigravity", removed: false, configPath };
  const { data } = readJsonObjectOrEmpty(configPath);
  if (!Object.hasOwn(data, "opentiara-firewall")) {
    return { agent: "antigravity", removed: false, configPath };
  }
  delete data["opentiara-firewall"];
  writeJsonWithBackup(configPath, data, { existed: true, dryRun });
  return { agent: "antigravity", removed: true, dryRun: Boolean(dryRun), configPath };
}

/**
 * Installs or updates OpenTiara `BeforeTool` + `AfterTool` hooks for Gemini CLI
 * in `~/.gemini/settings.json` (global) or `<workspaceDir>/.gemini/settings.json`.
 */
export function installGeminiCliShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  hookScriptPath,
  dryRun = false,
} = {}) {
  if (!hookScriptPath || typeof hookScriptPath !== "string") {
    throw new Error("hookScriptPath is required.");
  }
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".gemini", "settings.json")
    : path.join(homeDir, ".gemini", "settings.json");
  const { data, existed } = readJsonObjectOrEmpty(configPath);
  if (!data.hooks || typeof data.hooks !== "object") data.hooks = {};

  const preCmd = buildUniversalHookCommand(hookScriptPath, "gemini-cli", "pre");
  const postCmd = buildUniversalHookCommand(hookScriptPath, "gemini-cli", "post");
  const desiredPre = {
    matcher: "*",
    hooks: [{ name: "opentiara-firewall", type: "command", command: preCmd, timeout: 5000 }],
  };
  const desiredPost = {
    matcher: "*",
    hooks: [{ name: "opentiara-firewall-dlp", type: "command", command: postCmd, timeout: 5000 }],
  };

  const matchPre = (e) =>
    Array.isArray(e?.hooks) && e.hooks.some((h) => h?.name === "opentiara-firewall" || isOpenTiaraUniversalCommand(h?.command));
  const matchPost = (e) =>
    Array.isArray(e?.hooks) && e.hooks.some((h) => h?.name === "opentiara-firewall-dlp" || isOpenTiaraUniversalCommand(h?.command));

  const preList = Array.isArray(data.hooks.BeforeTool) ? [...data.hooks.BeforeTool] : [];
  const postList = Array.isArray(data.hooks.AfterTool) ? [...data.hooks.AfterTool] : [];
  const preIdx = preList.findIndex(matchPre);
  const postIdx = postList.findIndex(matchPost);

  const preChanged = preIdx < 0 || JSON.stringify(preList[preIdx]) !== JSON.stringify(desiredPre);
  const postChanged = postIdx < 0 || JSON.stringify(postList[postIdx]) !== JSON.stringify(desiredPost);

  if (!preChanged && !postChanged) {
    return {
      agent: "gemini-cli",
      installed: true,
      updated: false,
      alreadyConfigured: true,
      dryRun: Boolean(dryRun),
      configPath,
      backupPath: null,
    };
  }

  if (preIdx >= 0) preList[preIdx] = desiredPre;
  else preList.push(desiredPre);
  if (postIdx >= 0) postList[postIdx] = desiredPost;
  else postList.push(desiredPost);
  data.hooks.BeforeTool = preList;
  data.hooks.AfterTool = postList;

  const backupPath = writeJsonWithBackup(configPath, data, { existed, dryRun });
  return {
    agent: "gemini-cli",
    installed: !dryRun,
    updated: true,
    alreadyConfigured: false,
    dryRun: Boolean(dryRun),
    configPath,
    backupPath,
  };
}

export function uninstallGeminiCliShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  dryRun = false,
} = {}) {
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".gemini", "settings.json")
    : path.join(homeDir, ".gemini", "settings.json");
  if (!fs.existsSync(configPath)) return { agent: "gemini-cli", removed: false, configPath };
  const { data } = readJsonObjectOrEmpty(configPath);
  const preList = Array.isArray(data?.hooks?.BeforeTool) ? data.hooks.BeforeTool : [];
  const postList = Array.isArray(data?.hooks?.AfterTool) ? data.hooks.AfterTool : [];
  const isOt = (e) =>
    Array.isArray(e?.hooks) &&
    e.hooks.some(
      (h) =>
        h?.name === "opentiara-firewall" ||
        h?.name === "opentiara-firewall-dlp" ||
        isOpenTiaraUniversalCommand(h?.command),
    );
  const nextPre = preList.filter((e) => !isOt(e));
  const nextPost = postList.filter((e) => !isOt(e));
  if (nextPre.length === preList.length && nextPost.length === postList.length) {
    return { agent: "gemini-cli", removed: false, configPath };
  }
  data.hooks.BeforeTool = nextPre;
  data.hooks.AfterTool = nextPost;
  writeJsonWithBackup(configPath, data, { existed: true, dryRun });
  return { agent: "gemini-cli", removed: true, dryRun: Boolean(dryRun), configPath };
}

/**
 * Installs or updates OpenTiara `PreToolUse` hook for OpenAI Codex CLI
 * in `~/.codex/hooks.json` (global) or `<workspaceDir>/.codex/hooks.json`.
 */
export function installCodexShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  hookScriptPath,
  dryRun = false,
} = {}) {
  if (!hookScriptPath || typeof hookScriptPath !== "string") {
    throw new Error("hookScriptPath is required.");
  }
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".codex", "hooks.json")
    : path.join(homeDir, ".codex", "hooks.json");
  const { data, existed } = readJsonObjectOrEmpty(configPath);
  if (!data.hooks || typeof data.hooks !== "object") data.hooks = {};

  const command = buildUniversalHookCommand(hookScriptPath, "codex", "pre");
  const desired = {
    matcher: ".*",
    hooks: [{ type: "command", command, timeout: 15 }],
  };
  const preList = Array.isArray(data.hooks.PreToolUse) ? [...data.hooks.PreToolUse] : [];
  const idx = preList.findIndex(
    (e) => Array.isArray(e?.hooks) && e.hooks.some((h) => isOpenTiaraUniversalCommand(h?.command)),
  );
  if (idx >= 0 && JSON.stringify(preList[idx]) === JSON.stringify(desired)) {
    return {
      agent: "codex",
      installed: true,
      updated: false,
      alreadyConfigured: true,
      dryRun: Boolean(dryRun),
      configPath,
      backupPath: null,
    };
  }
  if (idx >= 0) preList[idx] = desired;
  else preList.push(desired);
  data.hooks.PreToolUse = preList;

  const backupPath = writeJsonWithBackup(configPath, data, { existed, dryRun });
  return {
    agent: "codex",
    installed: !dryRun,
    updated: true,
    alreadyConfigured: false,
    dryRun: Boolean(dryRun),
    configPath,
    backupPath,
  };
}

export function uninstallCodexShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  dryRun = false,
} = {}) {
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".codex", "hooks.json")
    : path.join(homeDir, ".codex", "hooks.json");
  if (!fs.existsSync(configPath)) return { agent: "codex", removed: false, configPath };
  const { data } = readJsonObjectOrEmpty(configPath);
  const preList = Array.isArray(data?.hooks?.PreToolUse) ? data.hooks.PreToolUse : [];
  const next = preList.filter(
    (e) => !(Array.isArray(e?.hooks) && e.hooks.some((h) => isOpenTiaraUniversalCommand(h?.command))),
  );
  if (next.length === preList.length) return { agent: "codex", removed: false, configPath };
  data.hooks.PreToolUse = next;
  writeJsonWithBackup(configPath, data, { existed: true, dryRun });
  return { agent: "codex", removed: true, dryRun: Boolean(dryRun), configPath };
}

/**
 * Installs or updates OpenTiara firewall hooks for Cursor (`hooks.json`, version 1)
 * in `~/.cursor/hooks.json` (global) or `<workspaceDir>/.cursor/hooks.json`.
 */
export function installCursorShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  hookScriptPath,
  dryRun = false,
} = {}) {
  if (!hookScriptPath || typeof hookScriptPath !== "string") {
    throw new Error("hookScriptPath is required.");
  }
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".cursor", "hooks.json")
    : path.join(homeDir, ".cursor", "hooks.json");
  const { data, existed } = readJsonObjectOrEmpty(configPath);
  if (typeof data.version !== "number") data.version = 1;
  if (!data.hooks || typeof data.hooks !== "object") data.hooks = {};

  const command = buildUniversalHookCommand(hookScriptPath, "cursor", "pre");
  const events = ["beforeShellExecution", "beforeReadFile", "beforeMCPExecution", "preToolUse"];
  let changed = false;

  for (const ev of events) {
    const desired = { command, timeout: 10, failClosed: true };
    const list = Array.isArray(data.hooks[ev]) ? [...data.hooks[ev]] : [];
    const idx = list.findIndex((item) => isOpenTiaraUniversalCommand(item?.command));
    if (idx >= 0 && JSON.stringify(list[idx]) === JSON.stringify(desired)) continue;
    if (idx >= 0) list[idx] = desired;
    else list.push(desired);
    data.hooks[ev] = list;
    changed = true;
  }

  if (!changed) {
    return {
      agent: "cursor",
      installed: true,
      updated: false,
      alreadyConfigured: true,
      dryRun: Boolean(dryRun),
      configPath,
      backupPath: null,
    };
  }
  const backupPath = writeJsonWithBackup(configPath, data, { existed, dryRun });
  return {
    agent: "cursor",
    installed: !dryRun,
    updated: true,
    alreadyConfigured: false,
    dryRun: Boolean(dryRun),
    configPath,
    backupPath,
  };
}

export function uninstallCursorShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  dryRun = false,
} = {}) {
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".cursor", "hooks.json")
    : path.join(homeDir, ".cursor", "hooks.json");
  if (!fs.existsSync(configPath)) return { agent: "cursor", removed: false, configPath };
  const { data } = readJsonObjectOrEmpty(configPath);
  const events = ["beforeShellExecution", "beforeReadFile", "beforeMCPExecution", "preToolUse"];
  let removed = false;
  for (const ev of events) {
    if (!Array.isArray(data?.hooks?.[ev])) continue;
    const next = data.hooks[ev].filter((item) => !isOpenTiaraUniversalCommand(item?.command));
    if (next.length !== data.hooks[ev].length) {
      data.hooks[ev] = next;
      removed = true;
    }
  }
  if (!removed) return { agent: "cursor", removed: false, configPath };
  writeJsonWithBackup(configPath, data, { existed: true, dryRun });
  return { agent: "cursor", removed: true, dryRun: Boolean(dryRun), configPath };
}

/**
 * Installs or updates OpenTiara Cascade hooks for Windsurf
 * in `~/.codeium/windsurf/hooks.json` (global) or `<workspaceDir>/.windsurf/hooks.json`.
 */
export function installWindsurfShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  hookScriptPath,
  dryRun = false,
} = {}) {
  if (!hookScriptPath || typeof hookScriptPath !== "string") {
    throw new Error("hookScriptPath is required.");
  }
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".windsurf", "hooks.json")
    : path.join(homeDir, ".codeium", "windsurf", "hooks.json");
  const { data, existed } = readJsonObjectOrEmpty(configPath);
  if (!data.hooks || typeof data.hooks !== "object") data.hooks = {};

  const command = buildUniversalHookCommand(hookScriptPath, "windsurf", "pre");
  const events = ["pre_run_command", "pre_read_code", "pre_write_code", "pre_mcp_tool_use"];
  let changed = false;

  for (const ev of events) {
    const desired = { command, show_output: true };
    const list = Array.isArray(data.hooks[ev]) ? [...data.hooks[ev]] : [];
    const idx = list.findIndex((item) => isOpenTiaraUniversalCommand(item?.command));
    if (idx >= 0 && JSON.stringify(list[idx]) === JSON.stringify(desired)) continue;
    if (idx >= 0) list[idx] = desired;
    else list.push(desired);
    data.hooks[ev] = list;
    changed = true;
  }

  if (!changed) {
    return {
      agent: "windsurf",
      installed: true,
      updated: false,
      alreadyConfigured: true,
      dryRun: Boolean(dryRun),
      configPath,
      backupPath: null,
    };
  }
  const backupPath = writeJsonWithBackup(configPath, data, { existed, dryRun });
  return {
    agent: "windsurf",
    installed: !dryRun,
    updated: true,
    alreadyConfigured: false,
    dryRun: Boolean(dryRun),
    configPath,
    backupPath,
  };
}

export function uninstallWindsurfShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  dryRun = false,
} = {}) {
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".windsurf", "hooks.json")
    : path.join(homeDir, ".codeium", "windsurf", "hooks.json");
  if (!fs.existsSync(configPath)) return { agent: "windsurf", removed: false, configPath };
  const { data } = readJsonObjectOrEmpty(configPath);
  const events = ["pre_run_command", "pre_read_code", "pre_write_code", "pre_mcp_tool_use"];
  let removed = false;
  for (const ev of events) {
    if (!Array.isArray(data?.hooks?.[ev])) continue;
    const next = data.hooks[ev].filter((item) => !isOpenTiaraUniversalCommand(item?.command));
    if (next.length !== data.hooks[ev].length) {
      data.hooks[ev] = next;
      removed = true;
    }
  }
  if (!removed) return { agent: "windsurf", removed: false, configPath };
  writeJsonWithBackup(configPath, data, { existed: true, dryRun });
  return { agent: "windsurf", removed: true, dryRun: Boolean(dryRun), configPath };
}

/**
 * Installs or updates OpenTiara hooks for GitHub Copilot / VS Code Agent Mode
 * in `~/.copilot/hooks/opentiara-firewall.json` (global) or `<workspaceDir>/.github/hooks/opentiara-firewall.json`.
 */
export function installCopilotShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  hookScriptPath,
  dryRun = false,
} = {}) {
  if (!hookScriptPath || typeof hookScriptPath !== "string") {
    throw new Error("hookScriptPath is required.");
  }
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".github", "hooks", "opentiara-firewall.json")
    : path.join(homeDir, ".copilot", "hooks", "opentiara-firewall.json");
  const cmdPre = buildUniversalHookCommand(hookScriptPath, "vscode", "pre");
  const cmdPost = buildUniversalHookCommand(hookScriptPath, "vscode", "post");
  const desired = {
    version: 1,
    hooks: {
      preToolUse: [{ type: "command", bash: cmdPre, command: cmdPre, timeout: 15 }],
      postToolUse: [{ type: "command", bash: cmdPost, command: cmdPost, timeout: 15 }],
    },
  };

  const existed = fs.existsSync(configPath);
  if (existed) {
    try {
      const current = JSON.parse(fs.readFileSync(configPath, "utf8"));
      if (JSON.stringify(current) === JSON.stringify(desired)) {
        return {
          agent: "vscode",
          installed: true,
          updated: false,
          alreadyConfigured: true,
          dryRun: Boolean(dryRun),
          configPath,
          backupPath: null,
        };
      }
    } catch {
      // overwrite malformed OpenTiara-owned hook file
    }
  }

  const backupPath = writeJsonWithBackup(configPath, desired, { existed, dryRun });
  return {
    agent: "vscode",
    installed: !dryRun,
    updated: true,
    alreadyConfigured: false,
    dryRun: Boolean(dryRun),
    configPath,
    backupPath,
  };
}

export function uninstallCopilotShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  dryRun = false,
} = {}) {
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".github", "hooks", "opentiara-firewall.json")
    : path.join(homeDir, ".copilot", "hooks", "opentiara-firewall.json");
  if (!fs.existsSync(configPath)) return { agent: "vscode", removed: false, configPath };
  if (!dryRun) {
    fs.unlinkSync(configPath);
  }
  return { agent: "vscode", removed: true, dryRun: Boolean(dryRun), configPath };
}

const CLINE_MANAGED_MARKER = "# opentiara-firewall-managed";

/**
 * Installs or updates the executable `PreToolUse` hook script for Cline
 * in `~/Documents/Cline/Hooks/PreToolUse` (global) or `<workspaceDir>/.clinerules/hooks/PreToolUse`.
 */
export function installClineShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  hookScriptPath,
  dryRun = false,
} = {}) {
  if (!hookScriptPath || typeof hookScriptPath !== "string") {
    throw new Error("hookScriptPath is required.");
  }
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".clinerules", "hooks", "PreToolUse")
    : path.join(homeDir, "Documents", "Cline", "Hooks", "PreToolUse");
  const desired = [
    "#!/usr/bin/env sh",
    CLINE_MANAGED_MARKER,
    `exec node ${JSON.stringify(hookScriptPath)} --agent cline --event pre`,
    "",
  ].join("\n");

  const existed = fs.existsSync(configPath);
  if (existed) {
    const existing = fs.readFileSync(configPath, "utf8");
    if (existing === desired) {
      return {
        agent: "cline",
        installed: true,
        updated: false,
        alreadyConfigured: true,
        dryRun: Boolean(dryRun),
        configPath,
        backupPath: null,
      };
    }
  }

  let backupPath = null;
  if (!dryRun) {
    fs.mkdirSync(path.dirname(configPath), { recursive: true, mode: 0o700 });
    if (existed) {
      backupPath = `${configPath}.bak`;
      fs.copyFileSync(configPath, backupPath);
    }
    fs.writeFileSync(configPath, desired, { mode: 0o755 });
    try {
      fs.chmodSync(configPath, 0o755);
    } catch {
      // ignore chmod on Windows
    }
  }
  return {
    agent: "cline",
    installed: !dryRun,
    updated: true,
    alreadyConfigured: false,
    dryRun: Boolean(dryRun),
    configPath,
    backupPath,
  };
}

export function uninstallClineShield({
  homeDir = os.homedir(),
  workspaceDir = null,
  dryRun = false,
} = {}) {
  const configPath = workspaceDir
    ? path.join(workspaceDir, ".clinerules", "hooks", "PreToolUse")
    : path.join(homeDir, "Documents", "Cline", "Hooks", "PreToolUse");
  if (!fs.existsSync(configPath)) return { agent: "cline", removed: false, configPath };
  const content = fs.readFileSync(configPath, "utf8");
  if (!content.includes(CLINE_MANAGED_MARKER)) {
    return { agent: "cline", removed: false, reason: "not_managed_by_opentiara", configPath };
  }
  if (!dryRun) {
    fs.unlinkSync(configPath);
  }
  return { agent: "cline", removed: true, dryRun: Boolean(dryRun), configPath };
}

/**
 * Dispatcher installing the OpenTiara firewall shield for any of the 9 supported agents.
 */
export function installAgentShield(
  agentId,
  {
    homeDir = os.homedir(),
    workspaceDir = null,
    universalHookPath,
    claudePreHookPath,
    claudePostHookPath,
    openclawPluginPath,
    dryRun = false,
  } = {},
) {
  const key = String(agentId || "").trim().toLowerCase();
  if (key === "claude-code" || key === "claude") {
    return installClaudeCodeShield({
      homeDir,
      hookScriptPath: claudePreHookPath,
      postHookScriptPath: claudePostHookPath,
      dryRun,
    });
  }
  if (key === "openclaw") {
    return installOpenClawShield({ homeDir, pluginPath: openclawPluginPath, dryRun });
  }
  if (key === "antigravity" || key === "agy") {
    return installAntigravityShield({ homeDir, workspaceDir, hookScriptPath: universalHookPath, dryRun });
  }
  if (key === "gemini-cli" || key === "gemini") {
    return installGeminiCliShield({ homeDir, workspaceDir, hookScriptPath: universalHookPath, dryRun });
  }
  if (key === "codex") {
    return installCodexShield({ homeDir, workspaceDir, hookScriptPath: universalHookPath, dryRun });
  }
  if (key === "cursor") {
    return installCursorShield({ homeDir, workspaceDir, hookScriptPath: universalHookPath, dryRun });
  }
  if (key === "windsurf" || key === "cascade") {
    return installWindsurfShield({ homeDir, workspaceDir, hookScriptPath: universalHookPath, dryRun });
  }
  if (key === "vscode" || key === "copilot" || key === "github-copilot") {
    return installCopilotShield({ homeDir, workspaceDir, hookScriptPath: universalHookPath, dryRun });
  }
  if (key === "cline") {
    return installClineShield({ homeDir, workspaceDir, hookScriptPath: universalHookPath, dryRun });
  }
  throw new Error(
    `Unsupported shield agent "${agentId}". Supported: antigravity, claude-code, codex, gemini-cli, cursor, windsurf, copilot (vscode), cline, openclaw.`,
  );
}

/**
 * Dispatcher uninstalling the OpenTiara firewall shield for any of the 9 supported agents.
 */
export function uninstallAgentShield(
  agentId,
  { homeDir = os.homedir(), workspaceDir = null, dryRun = false } = {},
) {
  const key = String(agentId || "").trim().toLowerCase();
  if (key === "claude-code" || key === "claude") return uninstallClaudeCodeShield({ homeDir, dryRun });
  if (key === "openclaw") return uninstallOpenClawShield({ homeDir, dryRun });
  if (key === "antigravity" || key === "agy") return uninstallAntigravityShield({ homeDir, workspaceDir, dryRun });
  if (key === "gemini-cli" || key === "gemini") return uninstallGeminiCliShield({ homeDir, workspaceDir, dryRun });
  if (key === "codex") return uninstallCodexShield({ homeDir, workspaceDir, dryRun });
  if (key === "cursor") return uninstallCursorShield({ homeDir, workspaceDir, dryRun });
  if (key === "windsurf" || key === "cascade") return uninstallWindsurfShield({ homeDir, workspaceDir, dryRun });
  if (key === "vscode" || key === "copilot" || key === "github-copilot") {
    return uninstallCopilotShield({ homeDir, workspaceDir, dryRun });
  }
  if (key === "cline") return uninstallClineShield({ homeDir, workspaceDir, dryRun });
  throw new Error(`Unsupported shield agent "${agentId}".`);
}

/**
 * Checks whether the OpenTiara firewall shield is currently installed across all 9
 * supported AI agents and counts third-party MCP servers wrapped with `opentiara proxy`.
 */
export function getShieldStatus({
  homeDir = os.homedir(),
  workspaceDir = null,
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

  const agyPath = workspaceDir
    ? path.join(workspaceDir, ".agents", "hooks.json")
    : path.join(homeDir, ".gemini", "config", "hooks.json");
  let antigravity = { installed: false, enabled: false, configPath: agyPath };
  if (fs.existsSync(agyPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(agyPath, "utf8"));
      const entry = parsed?.["opentiara-firewall"];
      antigravity = {
        installed: Boolean(entry),
        enabled: Boolean(entry && entry.enabled !== false),
        configPath: agyPath,
      };
    } catch {
      // ignore
    }
  }

  const geminiPath = workspaceDir
    ? path.join(workspaceDir, ".gemini", "settings.json")
    : path.join(homeDir, ".gemini", "settings.json");
  let geminiCli = { installed: false, configPath: geminiPath };
  if (fs.existsSync(geminiPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(geminiPath, "utf8"));
      const list = Array.isArray(parsed?.hooks?.BeforeTool) ? parsed.hooks.BeforeTool : [];
      geminiCli = {
        installed: list.some(
          (e) => Array.isArray(e?.hooks) && e.hooks.some((h) => h?.name === "opentiara-firewall" || isOpenTiaraUniversalCommand(h?.command)),
        ),
        configPath: geminiPath,
      };
    } catch {
      // ignore
    }
  }

  const codexPath = workspaceDir
    ? path.join(workspaceDir, ".codex", "hooks.json")
    : path.join(homeDir, ".codex", "hooks.json");
  let codex = { installed: false, configPath: codexPath };
  if (fs.existsSync(codexPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(codexPath, "utf8"));
      const list = Array.isArray(parsed?.hooks?.PreToolUse) ? parsed.hooks.PreToolUse : [];
      codex = {
        installed: list.some(
          (e) => Array.isArray(e?.hooks) && e.hooks.some((h) => isOpenTiaraUniversalCommand(h?.command)),
        ),
        configPath: codexPath,
      };
    } catch {
      // ignore
    }
  }

  const cursorPath = workspaceDir
    ? path.join(workspaceDir, ".cursor", "hooks.json")
    : path.join(homeDir, ".cursor", "hooks.json");
  let cursor = { installed: false, configPath: cursorPath };
  if (fs.existsSync(cursorPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(cursorPath, "utf8"));
      const list = Array.isArray(parsed?.hooks?.beforeShellExecution) ? parsed.hooks.beforeShellExecution : [];
      cursor = {
        installed: list.some((item) => isOpenTiaraUniversalCommand(item?.command)),
        configPath: cursorPath,
      };
    } catch {
      // ignore
    }
  }

  const windsurfPath = workspaceDir
    ? path.join(workspaceDir, ".windsurf", "hooks.json")
    : path.join(homeDir, ".codeium", "windsurf", "hooks.json");
  let windsurf = { installed: false, configPath: windsurfPath };
  if (fs.existsSync(windsurfPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(windsurfPath, "utf8"));
      const list = Array.isArray(parsed?.hooks?.pre_run_command) ? parsed.hooks.pre_run_command : [];
      windsurf = {
        installed: list.some((item) => isOpenTiaraUniversalCommand(item?.command)),
        configPath: windsurfPath,
      };
    } catch {
      // ignore
    }
  }

  const copilotPath = workspaceDir
    ? path.join(workspaceDir, ".github", "hooks", "opentiara-firewall.json")
    : path.join(homeDir, ".copilot", "hooks", "opentiara-firewall.json");
  const copilot = { installed: fs.existsSync(copilotPath), configPath: copilotPath };

  const clinePath = workspaceDir
    ? path.join(workspaceDir, ".clinerules", "hooks", "PreToolUse")
    : path.join(homeDir, "Documents", "Cline", "Hooks", "PreToolUse");
  let cline = { installed: false, configPath: clinePath };
  if (fs.existsSync(clinePath)) {
    try {
      cline = {
        installed: fs.readFileSync(clinePath, "utf8").includes(CLINE_MANAGED_MARKER),
        configPath: clinePath,
      };
    } catch {
      // ignore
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
    antigravity,
    codex,
    geminiCli,
    cursor,
    windsurf,
    copilot,
    cline,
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
