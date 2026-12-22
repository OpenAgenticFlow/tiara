import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import {
  detectInstalledAgents,
  openInDefaultBrowser,
  upsertMcpServerConfig,
} from "../src/core/onboarding.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

test("detectInstalledAgents identifies Claude Code and Cursor cleanly", () => {
  const agents = detectInstalledAgents({
    homeDir: "/virtual-home",
    existsSync: (p) => p === "/virtual-home/.cursor",
    spawnSyncFn: (bin) => (bin === "claude" ? { status: 0 } : { status: 1 }),
  });
  const claude = agents.find((a) => a.id === "claude-code");
  const cursor = agents.find((a) => a.id === "cursor");
  assert.equal(claude.detected, true);
  assert.equal(claude.cliAvailable, true);
  assert.equal(cursor.detected, true);
  assert.equal(cursor.cliAvailable, false);
});

test("upsertMcpServerConfig preserves existing servers, creates .bak backup, is idempotent, and refuses malformed JSON", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-onboard-"));
  try {
    const cfgPath = path.join(tmpDir, "mcp.json");
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({ theme: "light", mcpServers: { playwright: { command: "npx", args: ["@playwright/mcp"] } } }, null, 2),
      "utf8",
    );

    const first = upsertMcpServerConfig(cfgPath);
    assert.equal(first.updated, true);
    assert.equal(first.alreadyConfigured, false);
    assert.ok(first.backupPath && fs.existsSync(first.backupPath));

    const saved = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
    assert.equal(saved.theme, "light");
    assert.ok(saved.mcpServers.playwright);
    assert.deepEqual(saved.mcpServers.opentiara, {
      command: "npx",
      args: ["-y", "opentiara", "mcp", "--auto-connect"],
    });

    // Idempotent second run
    const second = upsertMcpServerConfig(cfgPath);
    assert.equal(second.updated, false);
    assert.equal(second.alreadyConfigured, true);

    // Refuses to clobber malformed JSON
    const badPath = path.join(tmpDir, "bad.json");
    fs.writeFileSync(badPath, "{ broken json", "utf8");
    assert.throws(() => upsertMcpServerConfig(badPath), /Refusing to overwrite malformed JSON/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("openInDefaultBrowser strictly enforces loopback URLs", () => {
  assert.throws(
    () => openInDefaultBrowser("https://evil.example.com/phish"),
    /non-loopback URL/,
  );
  let spawned = null;
  const res = openInDefaultBrowser("http://127.0.0.1:7742/#onboarding", {
    platform: "darwin",
    spawnFn: (cmd, args) => {
      spawned = { cmd, args };
      return { unref() {} };
    },
  });
  assert.equal(res.opened, true);
  assert.equal(spawned.cmd, "open");
  assert.equal(spawned.args[0], "http://127.0.0.1:7742/#onboarding");
});

test("10-second onboarding phone handshake settles approval cleanly with zero secret leak", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19222" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
  const server = createTiaraServer({ orchestrator, handoffQueue, vault, chromeCdpNode, host: "127.0.0.1", port: 0 });
  const addr = await server.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;
  const headers = { Authorization: `Bearer ${server.token}`, "Content-Type": "application/json" };

  try {
    const createRes = await fetch(`${baseUrl}/api/handoffs`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        kind: "approval",
        agent: "onboarding-check",
        action: "confirm_connection",
        summary: "10-Second Phone Handshake — tap Approve on your phone",
        riskLevel: "medium",
      }),
    });
    assert.equal(createRes.status, 201);
    const { ticket } = await createRes.json();
    assert.equal(ticket.status, "PAUSED_FOR_HUMAN");

    const approveRes = await fetch(`${baseUrl}/api/handoffs/${ticket.id}/approve`, {
      method: "POST",
      headers,
      body: JSON.stringify({ note: "Phone connected" }),
    });
    assert.equal(approveRes.status, 200);
    const approved = await approveRes.json();
    assert.equal(approved.ticket.status, "APPROVED");
    assert.equal(JSON.stringify(approved).includes(server.token), false);
  } finally {
    await server.stop();
  }
});
