import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  MACOS_MENUBAR_BUNDLE_ID,
  MACOS_MENUBAR_SWIFT_PATH,
  buildMacOsMenuBarApp,
  computeSwiftSourceHash,
  generateMenuBarInfoPlist,
  generateMenuBarLaunchAgentPlist,
  getMacOsMenuBarPaths,
  getMacOsMenuBarStatus,
} from "../desktop/macos-menubar/index.mjs";
import { AuditLog } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { parsePolicyFile, updatePolicyFirewall } from "../src/core/policy.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(REPO_ROOT, "src", "cli.mjs");

test("macos-menubar: Info.plist and LaunchAgent plist invariants", () => {
  const infoPlist = generateMenuBarInfoPlist({ version: "0.8.1" });
  assert.ok(infoPlist.includes(`<string>${MACOS_MENUBAR_BUNDLE_ID}</string>`));
  assert.ok(infoPlist.includes("<key>LSUIElement</key>\n  <true/>"));
  assert.ok(infoPlist.includes("<key>CFBundleName</key>\n  <string>OpenTiara</string>"));
  assert.ok(infoPlist.includes("<key>CFBundleIconFile</key>\n  <string>opentiara</string>"));
  assert.ok(infoPlist.includes("<key>CFBundleShortVersionString</key>\n  <string>0.8.1</string>"));

  const agentPlist = generateMenuBarLaunchAgentPlist({
    binaryPath: "/tmp/OpenTiara & Co/OpenTiaraMenuBar",
    cliPath: "/tmp/cli.mjs",
    nodeBin: "/tmp/node",
    homeDir: "/tmp/fakehome",
  });
  assert.ok(agentPlist.includes("OpenTiara &amp; Co"));
  assert.ok(agentPlist.includes("<key>RunAtLoad</key>\n  <true/>"));
  assert.ok(agentPlist.includes("<key>KeepAlive</key>\n  <false/>"));
  assert.ok(agentPlist.includes("menubar.log"));
});

test("macos-menubar: Swift source enforces Menu Bar app & loopback security invariants", () => {
  const src = fs.readFileSync(MACOS_MENUBAR_SWIFT_PATH, "utf8");
  assert.ok(src.includes("NSStatusBar.system.statusItem"));
  assert.ok(src.includes(".setActivationPolicy(.accessory)"));
  assert.ok(src.includes("isLoopbackBaseURL"));
  assert.ok(src.includes('"/api/status?light=1"'));
  assert.ok(src.includes('"/api/auth/local-link"'));
  assert.ok(src.includes('"/api/firewall/allow"'));
  assert.ok(src.includes('"/api/handoffs/'));
  assert.ok(src.includes('["127.0.0.1", "localhost", "::1"]'));
  assert.equal(/\/Users\/|\/home\/|C:\\Users\\/i.test(src), false);
});

test("macos-menubar: buildMacOsMenuBarApp handles non-darwin, dry-run, and cache hits", () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-menubar-mock-"));
  try {
    assert.throws(
      () => buildMacOsMenuBarApp({ homeDir: tmpHome, platform: "linux" }),
      /only supported on macOS/i,
    );

    const statusLinux = getMacOsMenuBarStatus({ homeDir: tmpHome, platform: "linux" });
    assert.equal(statusLinux.supported, false);
    assert.equal(statusLinux.running, false);

    if (process.platform === "darwin" && fs.existsSync("/usr/bin/swiftc")) {
      const dry = buildMacOsMenuBarApp({ homeDir: tmpHome, dryRun: true, platform: "darwin" });
      assert.equal(dry.dryRun, true);
      assert.equal(dry.rebuilt, true);

      let swiftcCalls = 0;
      const mockSpawnSync = (cmd, args) => {
        if (cmd === "/usr/bin/swiftc") {
          swiftcCalls += 1;
          const outIdx = args.indexOf("-o");
          fs.writeFileSync(args[outIdx + 1], "#!/bin/sh\nexit 0\n", { mode: 0o755 });
          return { status: 0, stdout: "", stderr: "" };
        }
        return { status: 1, stdout: "", stderr: "" };
      };

      const first = buildMacOsMenuBarApp({
        homeDir: tmpHome,
        platform: "darwin",
        spawnSyncFn: mockSpawnSync,
      });
      assert.equal(first.rebuilt, true);
      assert.equal(swiftcCalls, 1);

      const second = buildMacOsMenuBarApp({
        homeDir: tmpHome,
        platform: "darwin",
        spawnSyncFn: mockSpawnSync,
      });
      assert.equal(second.rebuilt, false);
      assert.equal(swiftcCalls, 1);
      assert.equal(first.sourceHash, computeSwiftSourceHash());

      const paths = getMacOsMenuBarPaths({ homeDir: tmpHome });
      assert.ok(fs.existsSync(paths.plistPath));
      const status = getMacOsMenuBarStatus({ homeDir: tmpHome, platform: "darwin" });
      assert.equal(status.built, true);
      assert.equal(status.upToDate, true);
    }
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("macos-menubar: Hub /api/status?light=1 exposes live firewall summary and Pause/Resume toggle", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-menubar-hub-"));
  const policyPath = path.join(tmpDir, "policy.yaml");
  const auditPath = path.join(tmpDir, "audit.jsonl");

  const initial = updatePolicyFirewall({ filePath: policyPath, mode: "smart", enabled: true });
  assert.equal(initial.firewall.enabled, true);
  assert.equal(initial.firewall.mode, "smart");

  const pausedLocal = updatePolicyFirewall({ filePath: policyPath, enabled: false });
  assert.equal(pausedLocal.firewall.enabled, false);
  assert.equal(parsePolicyFile(policyPath).firewall.enabled, false);
  updatePolicyFirewall({ filePath: policyPath, enabled: true });

  const vault = new BlindOtpVault();
  const auditLog = new AuditLog({ filePath: auditPath });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode: new SimulatorNode(),
    chromeCdpNode: new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:1" }),
    auditLog,
    policy: parsePolicyFile(policyPath),
  });
  const orchestrator = new TiaraOrchestrator({
    workflows: [],
    vault,
    simulatorNode: new SimulatorNode(),
    chromeCdpNode: new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:1" }),
  });

  const token = "menubar-test-token-123456";
  const hub = createTiaraServer({
    orchestrator,
    handoffQueue,
    chromeCdpNode: new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:1" }),
    vault,
    host: "127.0.0.1",
    port: 0,
    token,
    policyPath,
  });

  const { port } = await hub.start();
  const baseUrl = `http://127.0.0.1:${port}`;
  const headers = {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  };

  try {
    const light1 = await (await fetch(`${baseUrl}/api/status?light=1`, { headers })).json();
    assert.equal(light1.ok, true);
    assert.equal(light1.cdp, undefined);
    assert.equal(light1.firewall.enabled, true);
    assert.equal(light1.firewall.mode, "smart");
    assert.equal(light1.firewall.blockCount, 0);
    assert.deepEqual(light1.firewall.recentEvents, []);

    const fwPost = await fetch(`${baseUrl}/api/firewall/events`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        agent: "claude-code",
        toolName: "Bash",
        decision: "block",
        severity: "critical",
        ruleId: "SF-001",
        targetSummary: "cat ~/.env",
        reason: "Secret file read blocked",
      }),
    });
    assert.equal(fwPost.status, 201);

    const allowAllowEvent = await fetch(`${baseUrl}/api/firewall/events`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        agent: "claude-code",
        toolName: "Read",
        decision: "allow",
        severity: "none",
        ruleId: "ALLOW",
        targetSummary: "README",
      }),
    });
    assert.equal(allowAllowEvent.status, 201);

    const light2 = await (await fetch(`${baseUrl}/api/status?light=1`, { headers })).json();
    assert.equal(light2.firewall.blockCount, 1);
    assert.equal(light2.firewall.recentEvents.length, 2);
    assert.equal(light2.firewall.recentEvents[1].ruleId, "SF-001");

    const pauseRes = await fetch(`${baseUrl}/api/firewall/allow`, {
      method: "POST",
      headers,
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(pauseRes.status, 200);
    const pauseJson = await pauseRes.json();
    assert.equal(pauseJson.firewall.enabled, false);

    const light3 = await (await fetch(`${baseUrl}/api/status?light=1`, { headers })).json();
    assert.equal(light3.firewall.enabled, false);
    assert.equal(parsePolicyFile(policyPath).firewall.enabled, false);

    const strictRes = await fetch(`${baseUrl}/api/firewall/allow`, {
      method: "POST",
      headers,
      body: JSON.stringify({ enabled: true, mode: "strict" }),
    });
    assert.equal(strictRes.status, 200);
    const light4 = await (await fetch(`${baseUrl}/api/status?light=1`, { headers })).json();
    assert.equal(light4.firewall.enabled, true);
    assert.equal(light4.firewall.mode, "strict");

    // Verify SSE /api/events snapshot also exposes firewall summary
    const ac = new AbortController();
    const sseRes = await fetch(`${baseUrl}/api/events`, { headers, signal: ac.signal });
    const reader = sseRes.body.getReader();
    const firstChunk = new TextDecoder().decode((await reader.read()).value || new Uint8Array());
    ac.abort();
    const dataLine = firstChunk.split("\n").find((l) => l.startsWith("data: "));
    assert.ok(dataLine, "Expected SSE snapshot data line");
    const snap = JSON.parse(dataLine.slice(6));
    assert.equal(snap.firewall.enabled, true);
    assert.equal(snap.firewall.mode, "strict");
    assert.equal(snap.firewall.blockCount, 1);
  } finally {
    await hub.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("macos-menubar: CLI menubar status --json and zsh completion work", () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-menubar-cli-"));
  try {
    const statusRes = spawnSync(process.execPath, [CLI_PATH, "menubar", "status", "--json"], {
      env: { ...process.env, HOME: tmpHome },
      encoding: "utf8",
      shell: false,
    });
    assert.equal(statusRes.status, 0, statusRes.stderr);
    const parsed = JSON.parse(statusRes.stdout);
    assert.equal(parsed.supported, process.platform === "darwin");
    assert.equal(parsed.running, false);

    const compRes = spawnSync(process.execPath, [CLI_PATH, "completion", "zsh"], {
      encoding: "utf8",
      shell: false,
    });
    assert.equal(compRes.status, 0, compRes.stderr);
    assert.ok(compRes.stdout.includes("menubar:"));
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test(
  "macos-menubar: real Swift compile, cache reuse, --version, and --self-test on macOS",
  { skip: !(process.platform === "darwin" && fs.existsSync("/usr/bin/swiftc")) },
  () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-menubar-swift-"));
    try {
      const built1 = buildMacOsMenuBarApp({ homeDir: tmpHome, platform: "darwin" });
      assert.equal(built1.ok, true);
      assert.equal(built1.rebuilt, true);
      assert.ok(fs.existsSync(built1.binaryPath));

      const built2 = buildMacOsMenuBarApp({ homeDir: tmpHome, platform: "darwin" });
      assert.equal(built2.ok, true);
      assert.equal(built2.rebuilt, false);

      const verRes = spawnSync(built1.binaryPath, ["--version"], { encoding: "utf8", shell: false });
      assert.equal(verRes.status, 0, verRes.stderr);
      assert.match(verRes.stdout.trim(), /^OpenTiaraMenuBar\s+\d+\.\d+/);

      const selfTest = spawnSync(built1.binaryPath, ["--self-test"], { encoding: "utf8", shell: false });
      assert.equal(selfTest.status, 0, selfTest.stderr);
      const report = JSON.parse(selfTest.stdout.trim());
      assert.equal(report.ok, true);
      assert.equal(report.loopbackGuard, "verified");
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  },
);
