import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  PersistentSessionStore,
  loadConfig,
  loadOrCreateHubToken,
  saveConfig,
} from "../src/core/config.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import {
  configureAgentMcp,
  detectInstalledAgents,
  upsertTomlMcpServerConfig,
} from "../src/core/onboarding.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import {
  generateLaunchAgentPlist,
  generateSystemdUserUnit,
  generateWindowsTaskSpec,
  installService,
} from "../src/core/service.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { startNamedCloudflareTunnel } from "../src/tunnel/cloudflare.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { resolveTailscaleDnsName, startTailscaleServe } from "../src/tunnel/tailscale.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../src/cli.mjs");

test("Persistent pairing stores only SHA-256 session hashes, survives Hub restart with devices, and revokes cleanly", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-persist-"));
  const tokenPath = path.join(tmpDir, "hub-token");
  const sessionStorePath = path.join(tmpDir, "sessions.json");
  const deviceStorePath = path.join(tmpDir, "devices.json");
  const configPath = path.join(tmpDir, "config.json");

  try {
    // 1. Config strips secrets and persists safe preferences
    saveConfig({ port: 7742, tunnel: "tailscale", persistentPair: true, token: "MUST_NOT_SAVE" }, configPath);
    const loadedCfg = loadConfig(configPath);
    assert.equal(loadedCfg.port, 7742);
    assert.equal(loadedCfg.tunnel, "tailscale");
    assert.equal(loadedCfg.persistentPair, true);
    assert.equal("token" in loadedCfg, false);

    // 2. Persistent Hub master token stays stable across loads
    const hubToken1 = loadOrCreateHubToken({ filePath: tokenPath });
    const hubToken2 = loadOrCreateHubToken({ filePath: tokenPath });
    assert.equal(hubToken1, hubToken2);

    const makeServer = () => {
      const vault = new BlindOtpVault();
      const simulatorNode = new SimulatorNode();
      const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19235" });
      const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
      const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
      return createTiaraServer({
        orchestrator,
        handoffQueue,
        vault,
        chromeCdpNode,
        host: "127.0.0.1",
        port: 0,
        token: hubToken1,
        sessionStorePath,
        deviceStorePath,
      });
    };

    // 3. Pair cookie + register P-256 device key on Server 1
    const s1 = makeServer();
    const addr1 = await s1.start();
    const base1 = `http://${addr1.host}:${addr1.port}`;
    const pairRes = await fetch(`${base1}/auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: hubToken1 }),
    });
    assert.equal(pairRes.status, 200);
    const setCookie = pairRes.headers.get("set-cookie") || "";
    const cookieMatch = setCookie.match(/tiara_session=([^;]+)/);
    assert.ok(cookieMatch, "Expected tiara_session cookie");
    const rawCookieValue = decodeURIComponent(cookieMatch[1]);
    const cookieHeader = `tiara_session=${cookieMatch[1]}`;

    // Verify disk file NEVER contains plaintext cookie token (only SHA-256 hex digest)
    const rawSessionsDisk = fs.readFileSync(sessionStorePath, "utf8");
    assert.equal(rawSessionsDisk.includes(rawCookieValue), false, "Plaintext session cookie MUST NOT be stored on disk");
    const parsedDisk = JSON.parse(rawSessionsDisk);
    assert.equal(parsedDisk.length, 1);
    assert.match(parsedDisk[0].hash, /^[a-f0-9]{64}$/);

    // Register P-256 device key
    const { publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const spkiB64 = publicKey.export({ type: "spki", format: "der" }).toString("base64url");
    const regRes = await fetch(`${base1}/api/devices/register`, {
      method: "POST",
      headers: { Authorization: `Bearer ${hubToken1}`, "Content-Type": "application/json" },
      body: JSON.stringify({ publicKeySpki: spkiB64, deviceLabel: "Galaxy Persistent Test", hardwareBacked: true }),
    });
    assert.equal(regRes.status, 200);
    await s1.stop();

    // 4. Restart fresh Server 2 -> SAME cookie & SAME device key survive restart!
    const s2 = makeServer();
    const addr2 = await s2.start();
    const base2 = `http://${addr2.host}:${addr2.port}`;
    try {
      const statusRes = await fetch(`${base2}/api/status`, {
        headers: { Cookie: cookieHeader },
      });
      assert.equal(statusRes.status, 200);
      const statusJson = await statusRes.json();
      assert.equal(statusJson.registeredDevices, 1);
      assert.equal(statusJson.persistentSessions, 1);

      // 5. Revoke sessions -> persisted hashes cleared immediately
      const revokeRes = await fetch(`${base2}/auth/revoke-sessions`, {
        method: "POST",
        headers: { Authorization: `Bearer ${hubToken1}` },
      });
      assert.equal(revokeRes.status, 200);
      const afterRevoke = await fetch(`${base2}/api/status`, {
        headers: { Cookie: cookieHeader },
      });
      assert.equal(afterRevoke.status, 401);
      const diskAfterRevoke = JSON.parse(fs.readFileSync(sessionStorePath, "utf8"));
      assert.equal(diskAfterRevoke.length, 0);
    } finally {
      await s2.stop();
    }

    // Direct store unit check
    const store = new PersistentSessionStore({ filePath: null });
    store.add("tok-a");
    assert.equal(store.matches("tok-a"), true);
    assert.equal(store.matches("tok-b"), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Tailscale Serve and Named Cloudflare Tunnel enforce HTTPS and pass TUNNEL_TOKEN strictly via env", async () => {
  // Tailscale Serve valid *.ts.net resolution
  const calls = [];
  const mockSpawnSync = (bin, args) => {
    calls.push({ bin, args });
    if (args[0] === "status") {
      return { status: 0, stdout: JSON.stringify({ Self: { DNSName: "macbook.tail999.ts.net." } }), stderr: "" };
    }
    return { status: 0, stdout: "", stderr: "" };
  };
  assert.equal(resolveTailscaleDnsName({ spawnSyncFn: mockSpawnSync }), "macbook.tail999.ts.net");
  const tsHandle = startTailscaleServe({ port: 7742, spawnSyncFn: mockSpawnSync });
  assert.equal(tsHandle.publicUrl, "https://macbook.tail999.ts.net");
  assert.equal(tsHandle.permanent, true);
  assert.ok(calls.some((c) => c.args.includes("serve") && c.args.includes("http://127.0.0.1:7742")));

  // Rejects non-ts.net DNS
  assert.throws(
    () =>
      resolveTailscaleDnsName({
        spawnSyncFn: () => ({ status: 0, stdout: JSON.stringify({ Self: { DNSName: "evil.example.com" } }) }),
      }),
    /MagicDNS hostname is missing or invalid/,
  );

  // Named Cloudflare Tunnel: rejects HTTP & credentials, passes TUNNEL_TOKEN only in env
  assert.throws(
    () => startNamedCloudflareTunnel({ port: 7742, tunnelToken: "tok", publicUrl: "http://hub.example.com" }),
    /MUST use HTTPS/,
  );

  let spawnedArgs = null;
  let spawnedEnv = null;
  const named = await startNamedCloudflareTunnel({
    port: 7742,
    tunnelToken: "secret-cf-token-xyz",
    publicUrl: "https://tiara.example.com/path-ignored",
    spawnFn: (_bin, args, opts) => {
      spawnedArgs = args;
      spawnedEnv = opts.env;
      const child = new EventEmitter();
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      child.killed = false;
      child.kill = () => {
        child.killed = true;
      };
      setTimeout(() => child.stderr.emit("data", Buffer.from("INF Registered tunnel connection connIndex=0")), 10);
      return child;
    },
  });
  assert.equal(named.publicUrl, "https://tiara.example.com");
  assert.equal(named.permanent, true);
  assert.equal(spawnedArgs.join(" ").includes("secret-cf-token-xyz"), false, "TUNNEL_TOKEN MUST NOT appear in CLI argv");
  assert.equal(spawnedEnv.TUNNEL_TOKEN, "secret-cf-token-xyz");
  named.stop();
});

test("detectInstalledAgents detects all 8 AI agents and configureAgentMcp writes JSON (mcpServers/servers) and TOML safely", () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-agents-"));
  try {
    // Verify all 10 agent IDs are detected when dirs exist
    const allDetected = detectInstalledAgents({
      homeDir: "/virtual-home",
      platform: "darwin",
      existsSync: () => true,
      spawnSyncFn: () => ({ status: 0 }),
    });
    assert.equal(allDetected.length, 10);
    assert.deepEqual(
      allDetected.map((a) => a.id),
      [
        "claude-code",
        "claude-desktop",
        "cursor",
        "vscode",
        "windsurf",
        "codex",
        "cline",
        "gemini-cli",
        "antigravity",
        "openclaw",
      ],
    );
    assert.ok(allDetected.every((a) => a.detected));

    // Configure VS Code (uses `servers` root key + `type: "stdio"`)
    const vsRes = configureAgentMcp("vscode", { homeDir: tmpHome, platform: "linux", env: {} });
    assert.equal(vsRes.updated, true);
    const vsJson = JSON.parse(fs.readFileSync(vsRes.configPath, "utf8"));
    assert.equal(vsJson.servers.opentiara.type, "stdio");
    assert.equal(vsJson.servers.opentiara.command, "npx");

    // Configure Claude Desktop, Windsurf, Cline, Gemini CLI, Antigravity
    for (const id of ["claude-desktop", "windsurf", "cline", "gemini-cli", "antigravity"]) {
      const r = configureAgentMcp(id, { homeDir: tmpHome, platform: "linux", env: {} });
      assert.equal(r.updated, true, `Expected ${id} to update`);
      const parsed = JSON.parse(fs.readFileSync(r.configPath, "utf8"));
      assert.equal(parsed.mcpServers.opentiara.command, "npx");
    }

    // Configure Codex CLI (TOML format, idempotent, preserves existing content + creates .bak)
    const codexPath = path.join(tmpHome, ".codex", "config.toml");
    fs.mkdirSync(path.dirname(codexPath), { recursive: true });
    fs.writeFileSync(codexPath, 'model = "o3"\n', "utf8");
    const c1 = upsertTomlMcpServerConfig(codexPath);
    assert.equal(c1.updated, true);
    assert.ok(c1.backupPath && fs.existsSync(c1.backupPath));
    const tomlText = fs.readFileSync(codexPath, "utf8");
    assert.ok(tomlText.includes('model = "o3"'));
    assert.ok(tomlText.includes("[mcp_servers.opentiara]"));
    assert.ok(tomlText.includes('command = "npx"'));
    const c2 = upsertTomlMcpServerConfig(codexPath);
    assert.equal(c2.alreadyConfigured, true);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("OS background service generators & CLI commands (doctor, connect --list, service install --dry-run) work cleanly", () => {
  const plist = generateLaunchAgentPlist({
    nodeBin: "/opt/node/bin/node",
    cliPath: "/opt/opentiara/src/cli.mjs",
    homeDir: "/virtual-home",
  });
  assert.ok(plist.includes("<string>dev.opentiara.hub</string>"));
  assert.ok(plist.includes("--persistent-pair"));

  const unit = generateSystemdUserUnit({
    nodeBin: "/usr/bin/node",
    cliPath: "/opt/opentiara/src/cli.mjs",
  });
  assert.ok(unit.includes("NoNewPrivileges=yes"));
  assert.ok(unit.includes("--persistent-pair"));

  const winSpec = generateWindowsTaskSpec({
    nodeBin: "node.exe",
    cliPath: "opentiara\\src\\cli.mjs",
  });
  assert.ok(winSpec.createArgs.includes("/Create"));

  const dry = installService({
    platform: "darwin",
    homeDir: "/virtual-home",
    cliPath: "/opt/opentiara/src/cli.mjs",
    dryRun: true,
  });
  assert.equal(dry.dryRun, true);
  assert.ok(dry.content.includes("dev.opentiara.hub"));

  // CLI smoke checks
  const connectList = spawnSync(process.execPath, [CLI_PATH, "connect", "--list"], { encoding: "utf8" });
  assert.equal(connectList.status, 0, connectList.stderr);
  assert.ok(connectList.stdout.includes("claude-code"));
  assert.ok(connectList.stdout.includes("codex"));
  assert.ok(connectList.stdout.includes("gemini-cli"));

  const serviceDry = spawnSync(process.execPath, [CLI_PATH, "service", "install", "--dry-run"], { encoding: "utf8" });
  assert.equal(serviceDry.status, 0, serviceDry.stderr);
  assert.ok(serviceDry.stdout.includes("--persistent-pair"));

  const doctorRes = spawnSync(process.execPath, [CLI_PATH, "doctor", "--cdp-url", "http://127.0.0.1:19236", "--json"], {
    encoding: "utf8",
    env: { ...process.env, OPENTIARA_RUNTIME_PATH: "/nonexistent/runtime.json" },
  });
  assert.equal(doctorRes.status, 0, doctorRes.stderr);
  const report = JSON.parse(doctorRes.stdout);
  assert.equal(report.detectedAgents.length, 10);
  assert.equal(typeof report.service.supported, "boolean");
  assert.equal(typeof report.persistence.configExists, "boolean");
});
