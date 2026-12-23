import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import EventEmitter from "node:events";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { bootHub } from "../src/cli.mjs";
import { generateShellCompletion } from "../src/core/completions.mjs";
import { isKeepAwakeSupported, startKeepAwake } from "../src/core/keep-awake.mjs";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../src/cli.mjs");

test("keep-awake spawns caffeinate -di -w <pid> with shell:false on darwin and no-ops elsewhere", () => {
  // Non-darwin graceful no-op
  const linuxHandle = startKeepAwake({ platform: "linux", pid: 4242 });
  assert.equal(linuxHandle.active, false);
  assert.equal(linuxHandle.childPid, null);
  assert.equal(isKeepAwakeSupported({ platform: "linux" }).supported, false);
  linuxHandle.stop();

  // Darwin spawn + stop
  let captured = null;
  let killedWith = null;
  let unrefCalled = false;
  const fakeChild = Object.assign(new EventEmitter(), {
    pid: 9876,
    killed: false,
    unref() { unrefCalled = true; },
    kill(sig) {
      killedWith = sig;
      this.killed = true;
    },
  });
  const macHandle = startKeepAwake({
    platform: "darwin",
    pid: 1234,
    spawnFn: (cmd, args, opts) => {
      captured = { cmd, args, opts };
      return fakeChild;
    },
  });
  assert.equal(macHandle.active, true);
  assert.equal(macHandle.childPid, 9876);
  assert.equal(captured.cmd, "caffeinate");
  assert.deepEqual(captured.args, ["-di", "-w", "1234"]);
  assert.equal(captured.opts.shell, false);
  assert.equal(unrefCalled, true);

  macHandle.stop();
  assert.equal(killedWith, "SIGTERM");
});

test("service install --keep-awake --dry-run and shell completions include --keep-awake", async () => {
  const { stdout } = await execFileAsync(process.execPath, [
    CLI_PATH, "service", "install", "--keep-awake", "--dry-run",
  ]);
  assert.ok(stdout.includes("--keep-awake"));

  for (const shell of ["zsh", "bash", "fish", "powershell"]) {
    const script = generateShellCompletion(shell);
    assert.ok(
      script.includes("--keep-awake") || script.includes('"keep-awake"'),
      `Expected ${shell} completion to include keep-awake`,
    );
  }
});

test("opentiara doctor --json reports tunnels, vaults (booleans only, 0 leaked env secrets), extensionBridge & keepAwake", async () => {
  const canaryBwSession = "CANARY_BW_SESSION_SECRET_DO_NOT_LEAK_771";
  const canaryOpToken = "CANARY_OP_SA_TOKEN_DO_NOT_LEAK_882";
  const { stdout } = await execFileAsync(process.execPath, [CLI_PATH, "doctor", "--json"], {
    env: {
      ...process.env,
      BW_SESSION: canaryBwSession,
      OP_SERVICE_ACCOUNT_TOKEN: canaryOpToken,
    },
  });

  // ZERO secret leakage from vault env vars
  assert.equal(stdout.includes(canaryBwSession), false);
  assert.equal(stdout.includes(canaryOpToken), false);

  const report = JSON.parse(stdout);
  assert.equal(typeof report.tunnels.cloudflared, "boolean");
  assert.equal(typeof report.tunnels.tailscale, "boolean");
  assert.equal(typeof report.tunnels.hasNamedCloudflareEnv, "boolean");
  assert.equal(typeof report.tunnels.activePermanent, "boolean");

  assert.equal(typeof report.vaults.osKeychain, "boolean");
  assert.equal(typeof report.vaults.bitwardenCli, "boolean");
  assert.equal(report.vaults.bitwardenUnlocked, true);
  assert.equal(report.vaults.onePasswordServiceToken, true);
  assert.equal(typeof report.vaults.keepassxcCli, "boolean");
  assert.equal(typeof report.vaults.passCli, "boolean");

  assert.equal(typeof report.extensionBridge.manifestInstalled, "boolean");
  assert.equal(typeof report.extensionBridge.hubBridgeConnected, "boolean");
  assert.equal(typeof report.keepAwake.supported, "boolean");
});

test("bootHub logs ephemeral trycloudflare.com trial warning when publicUrl is a Quick Tunnel URL", async () => {
  const logs = [];
  const hub = await bootHub({
    host: "127.0.0.1",
    port: 0,
    cdpUrl: "http://127.0.0.1:1",
    publicUrl: "https://random-trial.trycloudflare.com",
    persistRuntime: false,
    showQr: false,
    log: (msg) => logs.push(String(msg)),
  });
  try {
    const joined = logs.join("\n");
    assert.match(joined, /Ephemeral trycloudflare\.com/i);
    assert.match(joined, /--tunnel tailscale/i);
  } finally {
    await hub.stop();
  }
});
