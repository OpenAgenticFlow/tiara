/**
 * Native Pure-Rust Engine Discovery & Delegation (`esbuild` / `Biome` pattern).
 *
 * Automatically resolves an installed `veto-rs` (or legacy `tiara-rs`) native binary
 * (~2ms cold start, mathematically O(n) Rust regex automaton, `zeroize` RAM vault) and
 * transparently falls back to the zero-dep Node.js implementation when unavailable or
 * when `OPENVETO_NO_RUST=1` / `OPENTIARA_NO_RUST=1` is set.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");

function isExecutableFile(filePath) {
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return false;
    if (process.platform === "win32") return true;
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolves the native `veto-rs` (or legacy `tiara-rs`) binary path, or `null` if unavailable.
 */
export function resolveNativeRustBinary({ env = process.env, homeDir = os.homedir() } = {}) {
  if (
    env?.OPENVETO_NO_RUST === "1" ||
    env?.OPENVETO_NO_RUST === "true" ||
    env?.OPENTIARA_NO_RUST === "1" ||
    env?.OPENTIARA_NO_RUST === "true"
  ) {
    return null;
  }

  const vetoBin = process.platform === "win32" ? "veto-rs.exe" : "veto-rs";
  const legacyBin = process.platform === "win32" ? "tiara-rs.exe" : "tiara-rs";
  const candidates = [];

  if (env?.OPENVETO_RUST_BIN) candidates.push(path.resolve(env.OPENVETO_RUST_BIN));
  if (env?.OPENTIARA_RUST_BIN) candidates.push(path.resolve(env.OPENTIARA_RUST_BIN));
  for (const binName of [vetoBin, legacyBin]) {
    const dirName = binName.startsWith("veto") ? "veto-rs" : "tiara-rs";
    const dotHome = binName.startsWith("veto") ? ".openveto" : ".opentiara";
    candidates.push(
      path.join(REPO_ROOT, dirName, "target", "release", binName),
      path.join(REPO_ROOT, dirName, "target", "debug", binName),
      path.join(homeDir, dotHome, "bin", binName),
      path.join("/opt/homebrew/bin", binName),
      path.join("/usr/local/bin", binName),
      path.join(homeDir, ".cargo", "bin", binName),
    );
  }

  for (const candidate of candidates) {
    if (isExecutableFile(candidate)) return candidate;
  }

  const whichCmd = process.platform === "win32" ? "where" : "which";
  for (const binName of [vetoBin, legacyBin]) {
    const found = spawnSync(whichCmd, [binName], { encoding: "utf8", shell: false });
    if (found.status === 0 && found.stdout) {
      const first = found.stdout.trim().split(/\r?\n/)[0];
      if (first && isExecutableFile(first)) return first;
    }
  }
  return null;
}

/**
 * Returns native Rust engine diagnostics for `openveto doctor`.
 */
export function getNativeEngineStatus({ env = process.env } = {}) {
  const binPath = resolveNativeRustBinary({ env });
  if (!binPath) {
    return { available: false, binary: null, version: null, runtime: "node-js-fallback" };
  }
  const ver = spawnSync(binPath, ["--version"], { encoding: "utf8", shell: false, timeout: 3000 });
  return {
    available: ver.status === 0,
    binary: binPath,
    version: ver.status === 0 ? ver.stdout.trim() : null,
    runtime: "rust-native",
  };
}

/**
 * Delegates a CLI invocation directly to the native `veto-rs` binary when present.
 */
export function tryDelegateToRust(args = [], { env = process.env, inheritStdio = true } = {}) {
  const binPath = resolveNativeRustBinary({ env });
  if (!binPath) return { delegated: false, status: null };

  const res = spawnSync(binPath, args, {
    stdio: inheritStdio ? "inherit" : "pipe",
    encoding: "utf8",
    env,
    shell: false,
  });
  return {
    delegated: true,
    binary: binPath,
    status: res.status ?? 1,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
  };
}
