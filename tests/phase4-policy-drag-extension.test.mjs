import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createChannelManager } from "../channels/index.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { evaluateApprovalPolicy, parsePolicyFile } from "../src/core/policy.mjs";
import {
  ChromeCdpNode,
  NATIVE_HOST_NAME,
  SimulatorNode,
  decodeNativeMessages,
  encodeNativeMessage,
  generateNativeMessagingManifest,
} from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

test("Phase 4 Policy Engine: YAML parsing, blocked origins, risk elevation, and escalation", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-policy-"));
  const policyPath = path.join(tmpDir, "policy.yaml");
  fs.writeFileSync(
    policyPath,
    [
      "blocked_origins:",
      "  - https://evil.example",
      "  - '*.blocked-corp.example'",
      "critical_origins:",
      "  - https://bank.example",
      "amount_thresholds:",
      "  high: 100",
      "  critical: 500",
      "escalation:",
      "  after_sec: 0.05",
      "  channels:",
      "    - slack",
    ].join("\n"),
    "utf8",
  );

  try {
    const policy = parsePolicyFile(policyPath);
    assert.deepEqual(policy.blocked_origins, ["https://evil.example", "*.blocked-corp.example"]);
    assert.equal(policy.amount_thresholds.critical, 500);

    // 1. Blocked origin throws POLICY_DENIED (403)
    assert.throws(
      () =>
        evaluateApprovalPolicy(policy, {
          action: "login",
          origin: "https://evil.example",
          riskLevel: "medium",
        }),
      (err) => err.code === "POLICY_DENIED" && err.statusCode === 403,
    );
    assert.throws(
      () =>
        evaluateApprovalPolicy(policy, {
          action: "wire",
          origin: "https://pay.blocked-corp.example",
          riskLevel: "medium",
        }),
      (err) => err.code === "POLICY_DENIED" && err.statusCode === 403,
    );

    // 2. Critical origin & amount threshold elevate risk
    const bankDecision = evaluateApprovalPolicy(policy, {
      action: "transfer",
      origin: "https://bank.example",
      riskLevel: "medium",
    });
    assert.equal(bankDecision.effectiveRiskLevel, "critical");
    assert.ok(bankDecision.matchedRules.some((r) => r.startsWith("critical_origin:")));

    const amountDecision = evaluateApprovalPolicy(policy, {
      action: "checkout",
      origin: "https://shop.example",
      riskLevel: "medium",
      boundParams: { total: "$750.00" },
    });
    assert.equal(amountDecision.effectiveRiskLevel, "critical");
    assert.equal(amountDecision.extractedAmount, 750);

    // 3. HandoffQueue enforces policy + triggers escalation channel re-notify
    const vault = new BlindOtpVault();
    const simulatorNode = new SimulatorNode();
    const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9" });
    const handoffQueue = new HandoffQueue({
      vault,
      simulatorNode,
      chromeCdpNode,
      policy,
    });

    const notified = [];
    const manager = createChannelManager({
      handoffQueue,
      channels: [
        {
          name: "slack-hitl",
          notify: (ticket) => notified.push({ channel: "slack-hitl", escalated: Boolean(ticket.escalated), summary: ticket.summary }),
        },
        {
          name: "discord-hitl",
          notify: (ticket) => notified.push({ channel: "discord-hitl", escalated: Boolean(ticket.escalated), summary: ticket.summary }),
        },
      ],
    });
    manager.start();

    await assert.rejects(
      () =>
        handoffQueue.requestApproval({
          action: "wire_funds",
          summary: "Blocked origin test",
          origin: "https://evil.example",
        }),
      (err) => err.code === "POLICY_DENIED",
    );

    const created = await handoffQueue.requestApproval({
      action: "submit_payment",
      summary: "Pay hotel deposit",
      origin: "https://hotel.example",
      riskLevel: "medium",
      boundParams: { amount: "$620.00" },
      timeoutSec: 30,
    });
    assert.equal(created.ticket.riskLevel, "critical");
    assert.ok(created.ticket.policyRules.some((r) => r.includes("amount_threshold:critical")));

    // Wait for 50ms escalation timer
    await new Promise((resolve) => setTimeout(resolve, 140));
    const escalatedNotifs = notified.filter((n) => n.escalated);
    assert.equal(escalatedNotifs.length, 1);
    assert.equal(escalatedNotifs[0].channel, "slack-hitl");
    assert.match(escalatedNotifs[0].summary, /^\[ESCALATED\]/);

    const auditEvents = handoffQueue.getAuditLog().list({ limit: 20 }).map((e) => e.event);
    assert.ok(auditEvents.includes("policy_denied"));
    assert.ok(auditEvents.includes("policy_escalated"));
    assert.equal(handoffQueue.getAuditLog().verify().valid, true);

    await handoffQueue.approve(created.ticket.id, { note: "approved after escalation" });
    await manager.stop();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Phase 4 Drag/Swipe Live Takeover & Raw Binary Frame Endpoint", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9" });
  const orchestrator = new TiaraOrchestrator({
    workflows: [],
    vault,
    simulatorNode,
    chromeCdpNode,
  });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    frameIntervalMs: 0,
  });
  const server = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    token: "phase4-test-token-1234567890",
  });
  const addr = await server.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;
  const headers = {
    Authorization: "Bearer phase4-test-token-1234567890",
    "Content-Type": "application/json",
  };

  try {
    const createRes = await fetch(`${baseUrl}/api/handoffs`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        kind: "takeover",
        agent: "test-agent",
        reason: "Drag slider puzzle",
      }),
    });
    assert.equal(createRes.status, 201);
    const { ticket } = await createRes.json();

    // 1. Raw binary frame endpoint returns SVG/image bytes with Cache-Control: no-store
    const frameRes = await fetch(`${baseUrl}/api/handoffs/${ticket.id}/frame`, {
      headers: { Authorization: headers.Authorization },
    });
    assert.equal(frameRes.status, 200);
    assert.match(frameRes.headers.get("content-type") || "", /^image\//);
    assert.equal(frameRes.headers.get("cache-control"), "no-store");
    const frameBytes = Buffer.from(await frameRes.arrayBuffer());
    assert.ok(frameBytes.length > 100);

    // Unknown ticket frame returns 404
    const missingFrameRes = await fetch(`${baseUrl}/api/handoffs/does-not-exist/frame`, {
      headers: { Authorization: headers.Authorization },
    });
    assert.equal(missingFrameRes.status, 404);

    // 2. Drag takeover action updates cursor and actionsPerformed
    const dragRes = await fetch(`${baseUrl}/api/handoffs/${ticket.id}/takeover/action`, {
      method: "POST",
      headers,
      body: JSON.stringify({ type: "drag", x1: 0.2, y1: 0.5, x2: 0.78, y2: 0.52, steps: 8 }),
    });
    assert.equal(dragRes.status, 200);
    const dragged = await dragRes.json();
    assert.equal(dragged.ticket.actionsPerformed, 1);
    assert.equal(dragged.ticket.cursor.x, 0.78);
    assert.equal(dragged.ticket.cursor.y, 0.52);
    assert.ok(dragged.ticket.timeline.some((e) => e.message.includes("Drag:")));

    // Invalid drag coordinates return 400
    const badDragRes = await fetch(`${baseUrl}/api/handoffs/${ticket.id}/takeover/action`, {
      method: "POST",
      headers,
      body: JSON.stringify({ type: "drag", x1: "bad", y1: 0.5, x2: 0.8, y2: 0.5 }),
    });
    assert.equal(badDragRes.status, 400);

    await handoffQueue.handBack(ticket.id, { note: "drag completed" });
  } finally {
    await server.stop();
  }
});

test("Phase 4 Chrome Extension MV3 & Native Messaging framing + manifest validation", () => {
  const manifestPath = path.join(REPO_ROOT, "extensions/chrome/manifest.json");
  const bgPath = path.join(REPO_ROOT, "extensions/chrome/background.js");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const bgSource = fs.readFileSync(bgPath, "utf8");

  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ["activeTab", "nativeMessaging", "scripting"]);
  assert.ok(bgSource.includes("DOM_ORIGIN_MISMATCH"));
  assert.ok(bgSource.includes("new URL(activeTab.url).origin"));
  assert.ok(!bgSource.includes("console.log("));

  // Native Messaging framing round-trip across split chunks
  const frame1 = encodeNativeMessage({ type: "ping", requestId: "r1" });
  const frame2 = encodeNativeMessage({ type: "pong", requestId: "r2", ok: true });
  const combined = Buffer.concat([frame1, frame2]);
  const splitPoint = frame1.length + 3;

  const part1 = decodeNativeMessages(combined.subarray(0, splitPoint));
  assert.equal(part1.messages.length, 1);
  assert.equal(part1.messages[0].type, "ping");
  assert.ok(part1.remainder.length > 0);

  const part2 = decodeNativeMessages(Buffer.concat([part1.remainder, combined.subarray(splitPoint)]));
  assert.equal(part2.messages.length, 1);
  assert.equal(part2.messages[0].type, "pong");
  assert.equal(part2.remainder.length, 0);

  // Manifest generation & strict 32-char [a-p] ID validation
  const validId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const generated = generateNativeMessagingManifest({
    hostPath: "/usr/local/bin/opentiara",
    extensionId: validId,
    platform: "darwin",
    homeDir: "/virtual-home",
  });
  assert.equal(generated.hostName, NATIVE_HOST_NAME);
  assert.equal(generated.manifest.allowed_origins[0], `chrome-extension://${validId}/`);
  assert.ok(generated.manifestPath.endsWith(`${NATIVE_HOST_NAME}.json`));

  assert.throws(
    () =>
      generateNativeMessagingManifest({
        hostPath: "/usr/local/bin/opentiara",
        extensionId: "not-a-valid-chrome-id",
      }),
    (err) => err.code === "INVALID_EXTENSION_ID",
  );
});

test("Phase 4 CLI smoke tests: opentiara policy check & opentiara extension manifest", () => {
  const cliPath = path.join(REPO_ROOT, "src/cli.mjs");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-cli-p4-"));
  const policyFile = path.join(tmpDir, "policy.yaml");
  fs.writeFileSync(
    policyFile,
    "amount_thresholds:\n  high: 50\n  critical: 200\n",
    "utf8",
  );

  try {
    const policyOut = execFileSync(
      process.execPath,
      [
        cliPath,
        "policy",
        "check",
        "--path",
        policyFile,
        "--origin",
        "https://shop.example",
        "--amount",
        "$250.00",
        "--json",
      ],
      { encoding: "utf8" },
    );
    const parsedPolicy = JSON.parse(policyOut);
    assert.equal(parsedPolicy.allowed, true);
    assert.equal(parsedPolicy.effectiveRiskLevel, "critical");

    const extOut = execFileSync(
      process.execPath,
      [
        cliPath,
        "extension",
        "manifest",
        "--extension-id",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--dry-run",
        "--json",
      ],
      { encoding: "utf8" },
    );
    const parsedExt = JSON.parse(extOut);
    assert.equal(parsedExt.dryRun, true);
    assert.equal(parsedExt.manifest.name, NATIVE_HOST_NAME);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
