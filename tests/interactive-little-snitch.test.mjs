import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AuditLog } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { parsePolicyFile } from "../src/core/policy.mjs";
import {
  getShieldStatus,
  installClaudeCodeShield,
  installOpenClawShield,
  uninstallClaudeCodeShield,
  uninstallOpenClawShield,
} from "../src/core/onboarding.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(REPO_ROOT, "src", "cli.mjs");
const PRE_HOOK = path.join(REPO_ROOT, "integrations", "claude-code", "pre-tool-use-hook.mjs");
const POST_HOOK = path.join(REPO_ROOT, "integrations", "claude-code", "post-tool-use-hook.mjs");
const OC_PLUGIN = path.join(REPO_ROOT, "integrations", "openclaw", "opentiara-firewall-plugin.mjs");

test("POST /api/firewall/allow: updates policy.yaml, hot-reloads HandoffQueue policy, and emits SSE firewall_policy", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-fw-allow-api-"));
  const policyPath = path.join(tmpDir, "policy.yaml");
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19298" });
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

  const hub = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    token: "test-allow-token",
    policyPath,
  });

  const { port } = await hub.start();
  const baseUrl = `http://127.0.0.1:${port}`;
  const sseAbort = new AbortController();

  try {
    const sseRes = await fetch(`${baseUrl}/api/events`, {
      headers: { Authorization: "Bearer test-allow-token" },
      signal: sseAbort.signal,
    });
    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    await reader.read(); // initial snapshot

    const allowRes = await fetch(`${baseUrl}/api/firewall/allow`, {
      method: "POST",
      headers: {
        Authorization: "Bearer test-allow-token",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        kind: "domain",
        value: "docs.internal.example",
        mode: "strict",
      }),
    });
    assert.equal(allowRes.status, 200);
    const data = await allowRes.json();
    assert.equal(data.ok, true);
    assert.equal(data.firewall.mode, "strict");
    assert.deepEqual(data.firewall.allowlist_domains, ["docs.internal.example"]);

    // Verify hot-reload into live HandoffQueue
    assert.equal(handoffQueue.getPolicy().firewall.mode, "strict");
    assert.deepEqual(handoffQueue.getPolicy().firewall.allowlist_domains, ["docs.internal.example"]);

    // Verify persistence on disk
    const persisted = parsePolicyFile(policyPath);
    assert.equal(persisted.firewall.mode, "strict");

    // Verify SSE broadcast
    const chunk = await reader.read();
    const text = decoder.decode(chunk.value || new Uint8Array());
    assert.ok(text.includes("event: firewall_policy"));
    assert.ok(text.includes("docs.internal.example"));
  } finally {
    sseAbort.abort();
    await hub.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("installClaudeCodeShield (Pre+Post), installOpenClawShield, and opentiara shield --all --dry-run", () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-shield-all-"));
  try {
    const cc = installClaudeCodeShield({
      homeDir: tmpHome,
      hookScriptPath: PRE_HOOK,
      postHookScriptPath: POST_HOOK,
    });
    assert.equal(cc.installed, true);
    assert.equal(cc.postHookInstalled, true);

    const oc = installOpenClawShield({
      homeDir: tmpHome,
      pluginPath: OC_PLUGIN,
    });
    assert.equal(oc.installed, true);

    const st = getShieldStatus({ homeDir: tmpHome });
    assert.equal(st.claudeCode.preToolUse, true);
    assert.equal(st.claudeCode.postToolUse, true);
    assert.equal(st.openclaw.installed, true);

    assert.equal(uninstallClaudeCodeShield({ homeDir: tmpHome }).removed, true);
    assert.equal(uninstallOpenClawShield({ homeDir: tmpHome }).removed, true);
    const stAfter = getShieldStatus({ homeDir: tmpHome });
    assert.equal(stAfter.claudeCode.preToolUse, false);
    assert.equal(stAfter.claudeCode.postToolUse, false);
    assert.equal(stAfter.openclaw.installed, false);

    // Dry-run CLI --all --json must succeed cleanly without touching real user home
    const cli = spawnSync(process.execPath, [CLI_PATH, "shield", "--all", "--dry-run", "--json"], {
      encoding: "utf8",
      env: { ...process.env, HOME: tmpHome },
    });
    assert.equal(cli.status, 0, cli.stderr);
    const parsed = JSON.parse(cli.stdout);
    assert.equal(parsed.claudeCode.dryRun, true);
    assert.equal(parsed.openclaw.dryRun, true);
    assert.equal(parsed.wrapMcp.dryRun, true);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});
