/**
 * Single source of truth for OpenTiara's local state directory (`~/.opentiara` by default).
 *
 * Every module that resolves `~/.opentiara/...` paths goes through these helpers so the
 * `OPENTIARA_HOME` / `OPENTIARA_RUNTIME_PATH` overrides stay consistent across the Hub,
 * CLI, hooks and MCP proxy.
 */

import os from "node:os";
import path from "node:path";

/** Resolves the OpenTiara state directory (`OPENTIARA_HOME` or `~/.opentiara`). */
export function opentiaraHome({ env = process.env, homeDir = os.homedir() } = {}) {
  return env.OPENTIARA_HOME || path.join(homeDir, ".opentiara");
}

/** Resolves the Hub runtime file (`OPENTIARA_RUNTIME_PATH` or `~/.opentiara/runtime.json`). */
export function resolveRuntimePath({ env = process.env, homeDir = os.homedir() } = {}) {
  return env.OPENTIARA_RUNTIME_PATH || path.join(opentiaraHome({ env, homeDir }), "runtime.json");
}

/** Joins a relative file name onto the resolved state directory. */
export function opentiaraStatePath(fileName, options = {}) {
  return path.join(opentiaraHome(options), fileName);
}
