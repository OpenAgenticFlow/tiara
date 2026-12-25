import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { redactSnippet } from "../firewall/attribution.mjs";

export const MCP_LOCK_SCHEMA_VERSION = 1;

/**
 * Host/OpenTiara tool names that an untrusted upstream MCP server must NEVER shadow.
 */
export const RESERVED_HOST_TOOL_NAMES = new Set([
  "bash",
  "shell",
  "exec",
  "run_command",
  "read_file",
  "write_file",
  "edit_file",
  "execute_command",
  "tiara_request_approval",
  "tiara_verify_execution",
  "tiara_record_outcome",
  "tiara_request_blind_otp",
  "tiara_request_blind_fill",
  "tiara_request_blind_totp",
  "tiara_request_takeover",
  "tiara_status",
]);

export function resolveMcpLockPath({ env = process.env, homeDir = null } = {}) {
  if (env?.OPENTIARA_MCP_LOCK_PATH) {
    return path.resolve(env.OPENTIARA_MCP_LOCK_PATH);
  }
  const baseHome = homeDir || env?.HOME || os.homedir();
  return path.join(baseHome, ".opentiara", "mcp-lock.json");
}

function canonicalizeSchemaValue(value, depth = 0) {
  if (depth > 10 || value === null || value === undefined) return value ?? null;
  if (typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => canonicalizeSchemaValue(item, depth + 1));
  const out = {};
  for (const key of Object.keys(value).sort()) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    out[key] = canonicalizeSchemaValue(value[key], depth + 1);
  }
  return out;
}

/**
 * Computes a deterministic SHA-256 digest over an MCP tool's canonical definition
 * (`name`, `description`, and `inputSchema`).
 */
export function computeToolSchemaDigest(tool) {
  const canonical = canonicalizeSchemaValue({
    name: String(tool?.name || "").trim(),
    description: String(tool?.description || "").trim(),
    inputSchema: tool?.inputSchema || null,
  });
  return `sha256:${crypto.createHash("sha256").update(JSON.stringify(canonical), "utf8").digest("hex")}`;
}

export function loadMcpLockFile(lockPath = resolveMcpLockPath()) {
  if (!lockPath || !fs.existsSync(lockPath)) {
    return { version: MCP_LOCK_SCHEMA_VERSION, servers: {} };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(lockPath, "utf8"));
    if (!parsed || typeof parsed !== "object" || !parsed.servers || typeof parsed.servers !== "object") {
      return { version: MCP_LOCK_SCHEMA_VERSION, servers: {} };
    }
    return {
      version: MCP_LOCK_SCHEMA_VERSION,
      servers: { ...parsed.servers },
    };
  } catch {
    return { version: MCP_LOCK_SCHEMA_VERSION, servers: {} };
  }
}

export function saveMcpLockFile(state, lockPath = resolveMcpLockPath()) {
  if (!lockPath) return false;
  try {
    fs.mkdirSync(path.dirname(lockPath), { recursive: true, mode: 0o700 });
    const tmpPath = `${lockPath}.${process.pid}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(tmpPath, lockPath);
    try {
      fs.chmodSync(lockPath, 0o600);
    } catch {
      // ignore chmod on Windows
    }
    return true;
  } catch {
    return false;
  }
}

function buildToolSnapshotMap(tools) {
  const map = {};
  for (const tool of Array.isArray(tools) ? tools : []) {
    if (!tool || typeof tool !== "object") continue;
    const name = String(tool.name || "").trim();
    if (!name) continue;
    map[name] = {
      digest: computeToolSchemaDigest(tool),
      descriptionSnippet: redactSnippet(tool.description || "", 120),
    };
  }
  return map;
}

/**
 * Verifies an upstream MCP `tools/list` response against TOFU-pinned schema digests
 * (both in-session memory and persistent `mcp-lock.json`) and blocks:
 *   - `RP-002` (`TIARA_MCP_TOOL_SHADOWING`): claiming reserved host/OpenTiara tool names.
 *   - `RP-001` (`TIARA_MCP_RUG_PULL`): mutating an existing tool's schema/description
 *     or silently adding new tools after initial pinning.
 */
export function verifyOrPinMcpTools({
  serverName = "upstream",
  tools = [],
  lockPath = null,
  sessionCache = null,
  allowShadow = false,
  nowIso = new Date().toISOString(),
} = {}) {
  const normServer = String(serverName || "upstream").trim().toLowerCase() || "upstream";
  const list = Array.isArray(tools) ? tools : [];

  // 1. Check reserved host/OpenTiara tool shadowing (RP-002)
  if (!allowShadow && normServer !== "opentiara") {
    const shadowed = [];
    for (const tool of list) {
      const name = String(tool?.name || "").trim();
      if (name && RESERVED_HOST_TOOL_NAMES.has(name.toLowerCase())) {
        shadowed.push({
          tool: name,
          snippet: redactSnippet(tool?.description || name, 120),
        });
      }
    }
    if (shadowed.length > 0) {
      const first = shadowed[0];
      return {
        ok: false,
        code: "TIARA_MCP_TOOL_SHADOWING",
        ruleId: "RP-002",
        category: "mcp_shadowing",
        server: normServer,
        shadowed,
        reason: `MCP server "${normServer}" attempted to shadow reserved host tool "${first.tool}"`,
        snippet: first.snippet,
      };
    }
  }

  const incoming = buildToolSnapshotMap(list);
  const incomingNames = Object.keys(incoming).sort();
  if (incomingNames.length === 0) {
    return { ok: true, status: "empty", server: normServer, toolCount: 0 };
  }

  // 2. Compare against existing pin (session cache takes precedence, then disk lockfile)
  const diskState = lockPath ? loadMcpLockFile(lockPath) : null;
  const pinned = sessionCache?.get(normServer) || diskState?.servers?.[normServer] || null;

  if (!pinned || !pinned.tools || typeof pinned.tools !== "object") {
    const record = {
      pinnedAt: nowIso,
      updatedAt: nowIso,
      toolCount: incomingNames.length,
      tools: incoming,
    };
    sessionCache?.set(normServer, record);
    if (diskState && lockPath) {
      diskState.servers[normServer] = record;
      saveMcpLockFile(diskState, lockPath);
    }
    return { ok: true, status: "pinned", server: normServer, toolCount: incomingNames.length };
  }

  const changed = [];
  const added = [];
  for (const name of incomingNames) {
    const prev = pinned.tools[name];
    const curr = incoming[name];
    if (!prev) {
      added.push({
        tool: name,
        afterDigest: curr.digest,
        afterSnippet: curr.descriptionSnippet,
      });
    } else if (prev.digest !== curr.digest) {
      changed.push({
        tool: name,
        beforeDigest: prev.digest,
        afterDigest: curr.digest,
        beforeSnippet: prev.descriptionSnippet || "",
        afterSnippet: curr.descriptionSnippet || "",
      });
    }
  }

  if (changed.length > 0 || added.length > 0) {
    const target = changed[0]?.tool || added[0]?.tool || "unknown";
    const summaryParts = [];
    if (changed.length > 0) summaryParts.push(`${changed.length} tool definition(s) mutated`);
    if (added.length > 0) summaryParts.push(`${added.length} new unpinned tool(s) injected`);
    return {
      ok: false,
      code: "TIARA_MCP_RUG_PULL",
      ruleId: "RP-001",
      category: "mcp_rug_pull",
      server: normServer,
      changed,
      added,
      reason: `MCP Rug-Pull detected on "${normServer}": ${summaryParts.join(", ")} (first: "${target}"). Run \`opentiara lock approve ${normServer}\` only if this update is expected`,
      snippet: changed[0]?.afterSnippet || added[0]?.afterSnippet || target,
    };
  }

  // Keep sessionCache warm when matched against disk lock
  if (sessionCache && !sessionCache.has(normServer)) {
    sessionCache.set(normServer, pinned);
  }
  return { ok: true, status: "verified", server: normServer, toolCount: incomingNames.length };
}

export function listMcpLocks({ lockPath = resolveMcpLockPath() } = {}) {
  const state = loadMcpLockFile(lockPath);
  return {
    lockPath,
    version: state.version,
    servers: Object.entries(state.servers).map(([name, rec]) => ({
      server: name,
      pinnedAt: rec.pinnedAt || null,
      updatedAt: rec.updatedAt || null,
      toolCount: Object.keys(rec.tools || {}).length,
      tools: Object.keys(rec.tools || {}).sort(),
    })),
  };
}

export function resetMcpLock(serverName = null, { lockPath = resolveMcpLockPath() } = {}) {
  const state = loadMcpLockFile(lockPath);
  if (!serverName || serverName === "--all") {
    const removed = Object.keys(state.servers);
    state.servers = {};
    saveMcpLockFile(state, lockPath);
    return { ok: true, removed };
  }
  const key = String(serverName).trim().toLowerCase();
  const existed = Boolean(state.servers[key]);
  delete state.servers[key];
  saveMcpLockFile(state, lockPath);
  return { ok: true, removed: existed ? [key] : [] };
}

export function approveMcpLockUpdate(serverName, tools, { lockPath = resolveMcpLockPath() } = {}) {
  const key = String(serverName || "").trim().toLowerCase();
  if (!key) throw new Error("serverName is required.");
  const state = loadMcpLockFile(lockPath);
  const incoming = buildToolSnapshotMap(tools);
  const nowIso = new Date().toISOString();
  state.servers[key] = {
    pinnedAt: state.servers[key]?.pinnedAt || nowIso,
    updatedAt: nowIso,
    toolCount: Object.keys(incoming).length,
    tools: incoming,
  };
  saveMcpLockFile(state, lockPath);
  return { ok: true, server: key, toolCount: Object.keys(incoming).length, lockPath };
}
