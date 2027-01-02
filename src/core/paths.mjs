/**
 * Single source of truth for OpenVeto's local state directory (`~/.openveto` by default,
 * with automatic fallback to legacy `~/.opentiara` when upgrading existing installations).
 *
 * Every module that resolves `~/.openveto/...` paths goes through these helpers so the
 * `OPENVETO_HOME` / `OPENTIARA_HOME` and `OPENVETO_RUNTIME_PATH` / `OPENTIARA_RUNTIME_PATH`
 * overrides stay consistent across the Hub, CLI, hooks and MCP proxy.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/** Resolves the OpenVeto state directory (`OPENVETO_HOME` / `OPENTIARA_HOME` / `~/.openveto`). */
export function openvetoHome({ env = process.env, homeDir = os.homedir() } = {}) {
  if (env.OPENVETO_HOME) return env.OPENVETO_HOME;
  if (env.OPENTIARA_HOME) return env.OPENTIARA_HOME;
  const nextDir = path.join(homeDir, ".openveto");
  const legacyDir = path.join(homeDir, ".opentiara");
  if (!fs.existsSync(nextDir) && fs.existsSync(legacyDir)) {
    return legacyDir;
  }
  return nextDir;
}

/** Resolves the Hub runtime file (`OPENVETO_RUNTIME_PATH` / `OPENTIARA_RUNTIME_PATH` / `<home>/runtime.json`). */
export function resolveRuntimePath({ env = process.env, homeDir = os.homedir() } = {}) {
  return (
    env.OPENVETO_RUNTIME_PATH ||
    env.OPENTIARA_RUNTIME_PATH ||
    path.join(openvetoHome({ env, homeDir }), "runtime.json")
  );
}

/**
 * Returns deduplicated runtime.json candidates in priority order so CLI tools
 * (`doctor`, `open`, `mcp`) never suffer `~/.openveto` vs `~/.opentiara` split-brain.
 */
export function resolveRuntimePathCandidates({ env = process.env, homeDir = os.homedir() } = {}) {
  const candidates = [];
  const primary = resolveRuntimePath({ env, homeDir });
  candidates.push(primary);
  if (!env.OPENVETO_RUNTIME_PATH && !env.OPENTIARA_RUNTIME_PATH && !env.OPENVETO_HOME && !env.OPENTIARA_HOME) {
    for (const dirName of [".openveto", ".opentiara"]) {
      const candidate = path.join(homeDir, dirName, "runtime.json");
      if (!candidates.includes(candidate)) candidates.push(candidate);
    }
  }
  return candidates;
}

/** Joins a relative file name onto the resolved state directory. */
export function openvetoStatePath(fileName, options = {}) {
  return path.join(openvetoHome(options), fileName);
}

// Backward-compatible aliases for legacy OpenTiara callers.
export const opentiaraHome = openvetoHome;
export const opentiaraStatePath = openvetoStatePath;
