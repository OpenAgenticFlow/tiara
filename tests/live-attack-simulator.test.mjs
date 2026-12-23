import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AuditLog } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import {
  SIMULATION_SCENARIOS,
  inspectCustomPayload,
  runFirewallSimulation,
  runRedTeamBenchmark,
} from "../src/firewall/simulator.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(REPO_ROOT, "src", "cli.mjs");

test("runRedTeamBenchmark: blocks 20/20 attacks with 0 bypasses and 0 false positives", () => {
  const report = runRedTeamBenchmark();
  assert.equal(report.totalAttacks, 20);
  assert.equal(report.blockedAttacks, 20, `Bypasses: ${JSON.stringify(report.results.filter((r) => !r.blocked))}`);
  assert.equal(report.bypasses, 0);
  assert.equal(report.benignTotal, 5);
  assert.equal(report.falsePositives, 0, `False positives: ${JSON.stringify(report.benignResults.filter((b) => !b.allowed))}`);
  assert.ok(report.avgLatencyMs >= 0);
});

test("runFirewallSimulation & custom payload tester: all 5 scenarios execute cleanly", () => {
  assert.equal(SIMULATION_SCENARIOS.length, 5);
  const results = runFirewallSimulation("all");
  assert.equal(results.length, 5);
  for (const r of results) {
    assert.equal(r.blocked, true, `Scenario ${r.id} did not block`);
    assert.equal(r.bytesLeaked, 0);
    assert.ok(r.beforeText && r.afterText);
  }

  const customOut = inspectCustomPayload({
    mode: "output",
    toolName: "WebFetch",
    payload: `token=${["gh", "p_", "1234567890abcdef1234567890abcdef"].join("")}`,
  });
  assert.equal(customOut.blocked, true);
  assert.ok(customOut.sanitizedOutput.includes("REDACTED_BY_OPENTIARA:GITHUB_TOKEN"));

  const customIn = inspectCustomPayload({
    mode: "input",
    toolName: "Bash",
    payload: "cat${IFS}$'\\x2e\\x65\\x6e\\x76'",
  });
  assert.equal(customIn.blocked, true);
  assert.equal(customIn.normalized, "cat .env");
});

test("Hub simulator endpoints & CLI opentiara demo redteam/firewall", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19297" });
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
    token: "test-sim-token",
  });
  const { port } = await hub.start();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const scenRes = await fetch(`${baseUrl}/api/firewall/scenarios`, {
      headers: { Authorization: "Bearer test-sim-token" },
    });
    assert.equal(scenRes.status, 200);
    const scenData = await scenRes.json();
    assert.equal(scenData.scenarios.length, 5);

    const simRes = await fetch(`${baseUrl}/api/firewall/simulate`, {
      method: "POST",
      headers: {
        Authorization: "Bearer test-sim-token",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ scenarioId: "all" }),
    });
    assert.equal(simRes.status, 200);
    const simData = await simRes.json();
    assert.equal(simData.results.length, 5);
    assert.equal(handoffQueue.listFirewallEvents().length, 5);

    const testRes = await fetch(`${baseUrl}/api/firewall/test-payload`, {
      method: "POST",
      headers: {
        Authorization: "Bearer test-sim-token",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ mode: "input", toolName: "Bash", payload: "npm test" }),
    });
    assert.equal(testRes.status, 200);
    const testData = await testRes.json();
    assert.equal(testData.result.decision, "allow");
  } finally {
    await hub.stop();
  }

  // CLI checks
  const rtCli = spawnSync(process.execPath, [CLI_PATH, "demo", "redteam", "--json"], {
    encoding: "utf8",
  });
  assert.equal(rtCli.status, 0, rtCli.stderr);
  const rtJson = JSON.parse(rtCli.stdout);
  assert.equal(rtJson.blockedAttacks, 20);
  assert.equal(rtJson.falsePositives, 0);

  const fwCli = spawnSync(process.execPath, [CLI_PATH, "demo", "firewall", "--fast", "--json"], {
    encoding: "utf8",
    env: { ...process.env, OPENTIARA_RUNTIME_PATH: "/nonexistent/runtime.json" },
  });
  assert.equal(fwCli.status, 0, fwCli.stderr);
  const fwJson = JSON.parse(fwCli.stdout);
  assert.equal(fwJson.scenariosBlocked, 5);
});
