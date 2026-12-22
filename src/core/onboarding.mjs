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

/**
 * Detects locally installed AI coding agents (Claude Code, Cursor) so the
 * interactive `npx opentiara` wizard can offer 1-click MCP registration.
 */
export function detectInstalledAgents({
  homeDir = os.homedir(),
  existsSync = fs.existsSync,
  spawnSyncFn = spawnSync,
} = {}) {
  const claudeCli = hasCli("claude", spawnSyncFn);
  const claudeDir = Boolean(homeDir && existsSync(path.join(homeDir, ".claude")));
  const cursorDir = Boolean(homeDir && existsSync(path.join(homeDir, ".cursor")));

  return [
    {
      id: "claude-code",
      name: "Claude Code",
      detected: claudeCli || claudeDir,
      cliAvailable: claudeCli,
      configPath: homeDir ? path.join(homeDir, ".claude.json") : ".claude.json",
    },
    {
      id: "cursor",
      name: "Cursor",
      detected: cursorDir,
      cliAvailable: false,
      configPath: homeDir ? path.join(homeDir, ".cursor", "mcp.json") : ".cursor/mcp.json",
    },
  ];
}

/**
 * Safely inserts or updates an `mcpServers.<serverName>` entry without clobbering
 * unrelated keys or corrupting malformed JSON files. Creates a `.bak` backup on update.
 */
export function upsertMcpServerConfig(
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

  if (!data.mcpServers || typeof data.mcpServers !== "object" || Array.isArray(data.mcpServers)) {
    data.mcpServers = {};
  }

  const existing = data.mcpServers[serverName];
  if (
    existing &&
    existing.command === command &&
    Array.isArray(existing.args) &&
    existing.args.length === args.length &&
    existing.args.every((v, idx) => v === args[idx])
  ) {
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

  data.mcpServers[serverName] = { command, args };
  fs.writeFileSync(configPath, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });

  return {
    updated: true,
    alreadyConfigured: false,
    configPath,
    backupPath,
  };
}

/**
 * Registers OpenTiara MCP in the chosen agent (`claude-code` or `cursor`).
 */
export function configureAgentMcp(
  agentId,
  { homeDir = os.homedir(), spawnSyncFn = spawnSync } = {},
) {
  if (agentId === "cursor") {
    return upsertMcpServerConfig(path.join(homeDir, ".cursor", "mcp.json"));
  }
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
    return upsertMcpServerConfig(path.join(homeDir, ".claude.json"));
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
