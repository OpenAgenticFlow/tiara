import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { inspectClaudeToolCall } from "../integrations/claude-code/pre-tool-use-hook.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HOOK_PATH = path.resolve(__dirname, "../integrations/claude-code/pre-tool-use-hook.mjs");
const PY_CLIENT_DIR = path.resolve(__dirname, "../integrations/browser-use");

function runHook(eventObj, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [HOOK_PATH], {
      env: { ...process.env, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stderr = "";
    child.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    child.on("close", (code) => resolve({ code, stderr }));
    child.stdin.end(JSON.stringify(eventObj));
  });
}

test("Claude Code PreToolUse hook allows benign tools, fail-closes when Hub offline, and gates destructive commands on PAUSED_FOR_HUMAN", async () => {
  assert.equal(inspectClaudeToolCall({ tool_name: "Read", tool_input: { file_path: "README.md" } }).requiresApproval, false);
  assert.equal(inspectClaudeToolCall({ tool_name: "Bash", tool_input: { command: "rm -rf /tmp/prod" } }).requiresApproval, true);
  assert.equal(inspectClaudeToolCall({ tool_name: "Bash", tool_input: { command: "git push --force origin main" } }).requiresApproval, true);

  // 1. Benign tool exits 0 immediately even without Hub
  const benign = await runHook(
    { tool_name: "Bash", tool_input: { command: "ls -la" } },
    { OPENTIARA_HUB_URL: "", OPENTIARA_TOKEN: "", OPENTIARA_RUNTIME_PATH: "/nonexistent/runtime.json" },
  );
  assert.equal(benign.code, 0);

  // 2. Destructive tool with no Hub fails closed (exit 2)
  const offline = await runHook(
    { tool_name: "Bash", tool_input: { command: "rm -rf ./dist" } },
    { OPENTIARA_HUB_URL: "", OPENTIARA_TOKEN: "", OPENTIARA_RUNTIME_PATH: "/nonexistent/runtime.json" },
  );
  assert.equal(offline.code, 2);
  assert.equal(offline.stderr.includes("fail-closed"), true);

  // 3. Real loopback Hub: approve -> exit 0; reject -> exit 2
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
  const server = createTiaraServer({ orchestrator, handoffQueue, vault, chromeCdpNode, host: "127.0.0.1", port: 0 });
  const addr = await server.start();
  const hubUrl = `http://${addr.host}:${addr.port}`;

  try {
    // 3a. Approved flow
    const approveHookPromise = runHook(
      { tool_name: "Bash", tool_input: { command: "git push --force origin feature" } },
      { OPENTIARA_HUB_URL: hubUrl, OPENTIARA_TOKEN: server.token },
    );
    let ticket = null;
    for (let i = 0; i < 40; i += 1) {
      ticket = handoffQueue.listTickets().find((t) => t.status === "PAUSED_FOR_HUMAN");
      if (ticket) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(ticket, "Expected hook to create PAUSED_FOR_HUMAN ticket");
    await handoffQueue.approve(ticket.id, { note: "Approved in test" });
    const approvedRes = await approveHookPromise;
    assert.equal(approvedRes.code, 0);

    // 3b. Rejected flow
    const rejectHookPromise = runHook(
      { tool_name: "Bash", tool_input: { command: "terraform destroy -auto-approve" } },
      { OPENTIARA_HUB_URL: hubUrl, OPENTIARA_TOKEN: server.token },
    );
    let ticket2 = null;
    for (let i = 0; i < 40; i += 1) {
      ticket2 = handoffQueue.listTickets().find((t) => t.status === "PAUSED_FOR_HUMAN");
      if (ticket2) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(ticket2);
    handoffQueue.reject(ticket2.id, { note: "Rejected in test" });
    const rejectedRes = await rejectHookPromise;
    assert.equal(rejectedRes.code, 2);
  } finally {
    await server.stop();
  }
});

test("browser-use Python OpenTiaraClient integrates cleanly with live OpenTiara Hub", async (t) => {
  const pyCheck = spawnSync("python3", ["--version"], { encoding: "utf8" });
  if (pyCheck.status !== 0) {
    t.skip("python3 not available in this environment");
    return;
  }

  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
  const server = createTiaraServer({ orchestrator, handoffQueue, vault, chromeCdpNode, host: "127.0.0.1", port: 0 });
  const addr = await server.start();
  const hubUrl = `http://${addr.host}:${addr.port}`;

  try {
    const pyScript = `
import sys, json
sys.path.insert(0, ${JSON.stringify(PY_CLIENT_DIR)})
from opentiara_client import OpenTiaraClient
c = OpenTiaraClient(hub_url=${JSON.stringify(hubUrl)}, token=${JSON.stringify(server.token)})
st = c.status()
assert st["ok"] is True
res = c.request_approval("confirm_booking", "Python test booking", origin="https://py.example.com", wait=False)
assert res["ticket"]["status"] == "PAUSED_FOR_HUMAN"
print("PY_OK")
`;
    const run = await new Promise((resolve) => {
      const child = spawn("python3", ["-c", pyScript], { stdio: ["ignore", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => {
        stdout += d.toString("utf8");
      });
      child.stderr.on("data", (d) => {
        stderr += d.toString("utf8");
      });
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    });
    assert.equal(run.status, 0, `Python client test failed: ${run.stderr}`);
    assert.equal(run.stdout.trim(), "PY_OK");
  } finally {
    await server.stop();
  }
});
