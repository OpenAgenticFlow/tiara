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

/** Joins a relative file name onto the resolved state directory. */
export function openvetoStatePath(fileName, options = {}) {
  return path.join(openvetoHome(options), fileName);
}

// Backward-compatible aliases for legacy OpenTiara callers.
export const opentiaraHome = openvetoHome;
export const opentiaraStatePath = openvetoStatePath;
