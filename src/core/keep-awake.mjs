import { spawn, spawnSync } from "node:child_process";

/**
 * Checks whether native sleep prevention (`caffeinate`) is supported on this platform.
 */
export function isKeepAwakeSupported({
  platform = process.platform,
  spawnSyncFn = spawnSync,
} = {}) {
  if (platform !== "darwin") {
    return { supported: false, binary: null };
  }
  try {
    const res = spawnSyncFn("caffeinate", ["-V"], { stdio: "ignore", timeout: 1500, shell: false });
    if (res && !res.error) {
      return { supported: true, binary: "caffeinate" };
    }
  } catch {
    // fall through
  }
  return { supported: false, binary: null };
}

/**
 * Prevents idle display/system sleep while the OpenTiara Hub process stays alive.
 * On macOS uses `caffeinate -di -w <pid>` with `shell: false`. Gracefully no-ops elsewhere.
 */
export function startKeepAwake({
  platform = process.platform,
  pid = process.pid,
  spawnFn = spawn,
  logger = null,
} = {}) {
  if (platform !== "darwin") {
    return {
      active: false,
      platform,
      pid,
      childPid: null,
      reason: `Keep-awake via caffeinate is only supported on macOS (current: ${platform}).`,
      stop() {},
    };
  }

  let child;
  try {
    child = spawnFn("caffeinate", ["-di", "-w", String(pid)], {
      shell: false,
      stdio: "ignore",
    });
  } catch (err) {
    logger?.(`[opentiara] keep-awake unavailable: ${err?.message || "spawn error"}`);
    return {
      active: false,
      platform,
      pid,
      childPid: null,
      reason: err?.message || "Failed to spawn caffeinate.",
      stop() {},
    };
  }

  child.on?.("error", (err) => {
    logger?.(`[opentiara] caffeinate error: ${err?.message || "error"}`);
  });
  child.unref?.();

  let stopped = false;
  return {
    active: true,
    platform,
    pid,
    childPid: child.pid ?? null,
    reason: null,
    stop() {
      if (stopped) return;
      stopped = true;
      try {
        if (!child.killed) {
          child.kill("SIGTERM");
        }
      } catch {
        // ignore cleanup error
      }
    },
  };
}
