import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AuditLog } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import {
  buildUniversalHookCommand,
  installAntigravityShield,
  installClaudeCodeShield,
  installCodexShield,
  isEphemeralNpxPath,
  uninstallAntigravityShield,
  uninstallClaudeCodeShield,
} from "../src/core/onboarding.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import {
  generateLaunchAgentPlist,
  generateSystemdUserUnit,
  generateWindowsTaskSpec,
} from "../src/core/service.mjs";
import { runSafeOnboardingDemo } from "../src/firewall/demo.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(REPO_ROOT, "src", "cli.mjs");

test("permanent-path safety: detects _npx paths and avoids hardcoding ephemeral cache in hooks & daemons", () => {
  assert.equal(isEphemeralNpxPath("/tmp/cache/_npx/abc123/node_modules/opentiara/src/cli.mjs"), true);
  assert.equal(isEphemeralNpxPath("C:\\npm-cache\\_npx\\abc123\\opentiara\\src\\cli.mjs"), true);
  assert.equal(isEphemeralNpxPath("/opt/homebrew/lib/node_modules/opentiara/src/cli.mjs"), false);

  const npxHook = "/tmp/cache/_npx/abc123/node_modules/opentiara/integrations/universal/hook.mjs";
  const withBin = buildUniversalHookCommand(npxHook, "antigravity", "pre", {
    permanentBin: "/opt/homebrew/bin/opentiara",
  });
  assert.equal(withBin, '"/opt/homebrew/bin/opentiara" hook antigravity --event pre');
  assert.equal(withBin.includes("_npx"), false);

  const withFallback = buildUniversalHookCommand(npxHook, "codex", "pre", { permanentBin: null });
  assert.equal(withFallback, "npx -y opentiara hook codex --event pre");
  assert.equal(withFallback.includes("_npx"), false);

  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-npx-safety-"));
  try {
    const claudeRes = installClaudeCodeShield({
      homeDir: tmpHome,
      hookScriptPath: "/tmp/cache/_npx/abc123/node_modules/opentiara/integrations/claude-code/pre-tool-use-hook.mjs",
      postHookScriptPath: "/tmp/cache/_npx/abc123/node_modules/opentiara/integrations/claude-code/post-tool-use-hook.mjs",
      permanentBin: null,
    });
    assert.equal(claudeRes.installed, true);
    assert.equal(claudeRes.command.includes("_npx"), false);
    assert.ok(claudeRes.command.includes("opentiara hook claude-code --event pre"));

    const unClaude = uninstallClaudeCodeShield({ homeDir: tmpHome });
    assert.equal(unClaude.removed, true);

    const agyRes = installAntigravityShield({
      homeDir: tmpHome,
      hookScriptPath: npxHook,
    });
    assert.equal(agyRes.installed, true);
    assert.equal(agyRes.command.includes("_npx"), false);
    assert.equal(uninstallAntigravityShield({ homeDir: tmpHome }).removed, true);

    const codexRes = installCodexShield({
      homeDir: tmpHome,
      hookScriptPath: npxHook,
    });
    assert.equal(codexRes.installed, true);
    const codexJson = JSON.parse(fs.readFileSync(codexRes.configPath, "utf8"));
    assert.equal(JSON.stringify(codexJson).includes("_npx"), false);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }

  const npxCli = "/tmp/cache/_npx/abc123/node_modules/opentiara/src/cli.mjs";
  const launchPlist = generateLaunchAgentPlist({
    cliPath: npxCli,
    homeDir: "/tmp/fakehome",
    permanentBin: null,
  });
  assert.equal(launchPlist.includes("_npx"), false);
  assert.ok(launchPlist.includes("<string>/usr/bin/env</string>"));
  assert.ok(launchPlist.includes("<string>npx</string>"));

  const systemdUnit = generateSystemdUserUnit({
    cliPath: npxCli,
    permanentBin: "/usr/local/bin/opentiara",
  });
  assert.equal(systemdUnit.includes("_npx"), false);
  assert.ok(systemdUnit.includes("ExecStart=/usr/local/bin/opentiara start"));

  const winTask = generateWindowsTaskSpec({ cliPath: npxCli, permanentBin: null });
  assert.equal(winTask.createArgs.join(" ").includes("_npx"), false);
  assert.ok(winTask.createArgs.join(" ").includes("npx -y opentiara"));
});

test("#162: runSafeOnboardingDemo works offline, against live Hub, and via CLI without hanging", async () => {
  const chunks = [];
  const offline = await runSafeOnboardingDemo({
    fast: true,
    json: true,
    interactive: false,
    stdout: { write: (s) => chunks.push(s) },
  });
  assert.equal(offline.ok, true);
  assert.equal(offline.zeroRealSecretsTouched, true);
  assert.equal(offline.firewallDemo.blocked, true);
  assert.equal(offline.approvalDemo.initialStatus, "PAUSED_FOR_HUMAN");
  assert.equal(offline.approvalDemo.finalStatus, "APPROVED");
  assert.equal(JSON.parse(chunks.join("")).mode, "safe-onboarding-demo");

  // Live Hub verification
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:1" });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    auditLog: new AuditLog({ filePath: null }),
  });
  const orchestrator = new TiaraOrchestrator({
    workflows: [],
    vault,
    simulatorNode,
    chromeCdpNode,
  });
  const token = "onboarding-demo-test-token";
  const hub = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    token,
  });
  const { port } = await hub.start();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    const live = await runSafeOnboardingDemo({
      fast: true,
      json: false,
      interactive: false,
      hubUrl: baseUrl,
      token,
      stdout: { write: () => {} },
    });
    assert.equal(live.ok, true);
    assert.equal(live.firewallDemo.hubNotified, true);
    assert.equal(live.approvalDemo.liveHub, true);
    assert.equal(live.approvalDemo.finalStatus, "APPROVED");
    assert.equal(handoffQueue.getFirewallStats().blockCount, 1);
    const pendingLeft = handoffQueue
      .listTickets()
      .filter((t) => t.status === "PAUSED_FOR_HUMAN");
    assert.equal(pendingLeft.length, 0);
  } finally {
    await hub.stop();
  }

  // CLI smoke
  const cliRes = spawnSync(
    process.execPath,
    [CLI_PATH, "demo", "onboarding", "--fast", "--json"],
    { encoding: "utf8", shell: false, timeout: 10_000 },
  );
  assert.equal(cliRes.status, 0, cliRes.stderr);
  const cliJson = JSON.parse(cliRes.stdout);
  assert.equal(cliJson.ok, true);
  assert.equal(cliJson.zeroRealSecretsTouched, true);
});

test("zero-touch opentiara setup: --dry-run and --yes complete non-blockingly across detected agents", () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-zero-touch-"));
  try {
    // Simulate installed Claude Code, Antigravity/Gemini, Codex, and Cursor configs
    fs.mkdirSync(path.join(tmpHome, ".claude"), { recursive: true });
    fs.mkdirSync(path.join(tmpHome, ".gemini", "config"), { recursive: true });
    fs.mkdirSync(path.join(tmpHome, ".codex"), { recursive: true });
    fs.mkdirSync(path.join(tmpHome, ".cursor"), { recursive: true });

    const dryRes = spawnSync(process.execPath, [CLI_PATH, "setup", "--dry-run", "--json"], {
      env: { ...process.env, HOME: tmpHome, CI: "true" },
      encoding: "utf8",
      shell: false,
      timeout: 15_000,
    });
    assert.equal(dryRes.status, 0, dryRes.stderr);
    const dryJson = JSON.parse(dryRes.stdout);
    assert.equal(dryJson.ok, true);
    assert.equal(dryJson.dryRun, true);
    assert.ok(dryJson.detectedAgents.includes("claude-code"));
    assert.ok(dryJson.detectedAgents.includes("codex"));
    assert.ok(dryJson.detectedAgents.includes("cursor"));
    assert.equal(fs.existsSync(path.join(tmpHome, ".openveto", "policy.yaml")), false);

    const runRes = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        "setup",
        "--yes",
        "--no-service",
        "--no-menubar",
        "--no-open",
        "--demo",
        "--json",
      ],
      {
        env: { ...process.env, HOME: tmpHome, CI: "true" },
        encoding: "utf8",
        shell: false,
        timeout: 15_000,
      },
    );
    assert.equal(runRes.status, 0, runRes.stderr);
    const runJson = JSON.parse(runRes.stdout);
    assert.equal(runJson.ok, true);
    assert.equal(runJson.dryRun, false);
    assert.equal(runJson.shield.claudeCode.installed, true);
    assert.equal(runJson.shield.agents.codex.installed, true);
    assert.equal(runJson.shield.agents.cursor.installed, true);
    assert.equal(runJson.policy.firewall.enabled, true);
    assert.equal(runJson.demo.ok, true);
    assert.equal(runJson.demo.zeroRealSecretsTouched, true);
    assert.equal(fs.existsSync(path.join(tmpHome, ".openveto", "policy.yaml")), true);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("README.md documents all 9 AI agent platforms, Desktop-First commands, and valid local links", () => {
  const readme = fs.readFileSync(path.join(REPO_ROOT, "README.md"), "utf8");
  const requiredTokens = [
    "Claude Code",
    "Antigravity",
    "Codex",
    "Gemini CLI",
    "Cursor",
    "Windsurf",
    "Copilot",
    "Cline",
    "OpenClaw",
    "openveto setup",
    "openveto menubar",
    "openveto open",
    "demo onboarding",
  ];
  for (const token of requiredTokens) {
    assert.ok(readme.includes(token), `README.md is missing expected mention: "${token}"`);
  }

  // Verify every relative markdown link target exists on disk
  const linkRe = /\]\(((?:docs|spec|integrations|mobile|security|extensions|veto-rs|tiara-rs)\/[^)#\s]+)\)/g;
  let match;
  while ((match = linkRe.exec(readme)) !== null) {
    const relTarget = match[1];
    const absTarget = path.join(REPO_ROOT, relTarget);
    assert.ok(fs.existsSync(absTarget), `Broken relative link in README.md: ${relTarget}`);
  }
});
