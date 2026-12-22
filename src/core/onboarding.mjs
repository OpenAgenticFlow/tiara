import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { SecurityInvariantError } from "../guard/index.mjs";

const DEFAULT_MCP_ENTRY = Object.freeze({
  command: "npx",
  args: ["-y", "opentiara", "mcp", "--auto-connect"],
});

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
 * Registers OpenTiara MCP in any of the 8 supported AI coding agents.
 */
export function configureAgentMcp(
  agentId,
  {
    homeDir = os.homedir(),
    platform = process.platform,
    env = process.env,
    spawnSyncFn = spawnSync,
  } = {},
) {
  const paths = resolveAgentPaths({ homeDir, platform, env });

  if (agentId === "claude-code") {
    if (hasCli("claude", spawnSyncFn)) {
      const res = spawnSyncFn(
        "claude",
        ["mcp", "add", "opentiara", "--", "npx", "-y", "opentiara", "mcp", "--auto-connect"],
        { stdio: "pipe", encoding: "utf8", timeout: 10_000, shell: false },
      );
      if (res && res.status === 0) {
        return {
          updated: true,
          alreadyConfigured: false,
          viaCli: true,
          configPath: "claude mcp",
          backupPath: null,
        };
      }
    }
    return upsertMcpServerConfig(paths.claudeCodeConfig);
  }
  if (agentId === "claude-desktop") {
    return upsertMcpServerConfig(paths.claudeDesktopConfig);
  }
  if (agentId === "cursor") {
    return upsertMcpServerConfig(paths.cursorConfig);
  }
  if (agentId === "vscode") {
    return upsertMcpServerConfig(paths.vscodeConfig, {
      rootKey: "servers",
      extraFields: { type: "stdio" },
    });
  }
  if (agentId === "windsurf") {
    return upsertMcpServerConfig(paths.windsurfConfig);
  }
  if (agentId === "codex") {
    return upsertTomlMcpServerConfig(paths.codexConfig);
  }
  if (agentId === "cline") {
    return upsertMcpServerConfig(paths.clineConfig);
  }
  if (agentId === "gemini-cli") {
    return upsertMcpServerConfig(paths.geminiConfig);
  }
  if (agentId === "antigravity") {
    return upsertMcpServerConfig(paths.antigravityConfig);
  }
  throw new Error(`Unsupported agentId for auto-configuration: ${agentId}`);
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
