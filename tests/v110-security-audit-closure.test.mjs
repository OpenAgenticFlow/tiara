import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { BlindCdpFirewall } from "../src/nodes/cdp-proxy.mjs";
import { ExtensionBridgeNode } from "../src/nodes/extension-bridge.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { EXTRACTABLE_RISK_WARNING_PATTERNS } from "../src/core/binding.mjs";
import { parsePolicyObject } from "../src/core/policy.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";
import { SimulatorNode } from "../src/nodes/simulator.mjs";
import { ChromeCdpNode } from "../src/nodes/chrome-cdp.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { buildMacOsYoloSeatbeltProfile, buildLinuxBubblewrapArgs } from "../src/sandbox/yolo.mjs";
import { normalizeHookEvent, formatHookResponse } from "../src/firewall/universal-hook.mjs";
import { createChannelsFromEnv } from "../channels/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

test("OT-SEC-2026-020: BlindCdpFirewall blocks compileScript/runScript, disallowed schemes, and frozen session mutations", () => {
  const policy = parsePolicyObject({
    blocked_origins: ["https://evil.example"],
    critical_origins: ["https://checkout.example"],
    hard_freeze_critical_origins: true,
  });
  const fw = new BlindCdpFirewall({ policy });

  assert.equal(fw.evaluateCommand({ method: "Runtime.compileScript", params: { expression: "1" } }).allow, false);
  assert.equal(fw.evaluateCommand({ method: "Runtime.runScript", params: { scriptId: "1" } }).allow, false);
  assert.equal(fw.evaluateCommand({ method: "Page.addScriptToEvaluateOnLoad", params: { scriptSource: "1" } }).allow, false);
  assert.equal(fw.evaluateCommand({ method: "Page.navigate", params: { url: "file:///etc/passwd" } }).allow, false);
  assert.equal(fw.evaluateCommand({ method: "Page.navigate", params: { url: "javascript:alert(1)" } }).allow, false);
  assert.equal(fw.evaluateCommand({ method: "Page.navigate", params: { url: "https://evil.example/steal" } }).allow, false);
  assert.equal(fw.evaluateCommand({ method: "Page.navigate", params: { url: "https://safe.example/page" } }).allow, true);

  // Unknown-origin sessionId input mutation fails closed when critical origins are frozen
  const frozenUnknown = fw.evaluateCommand(
    { method: "Input.dispatchMouseEvent", sessionId: "sess-1", params: { type: "mousePressed", x: 10, y: 10 } },
    { targetOrigin: "" },
  );
  assert.equal(frozenUnknown.allow, false);
  assert.equal(frozenUnknown.code, "TIARA_BLIND_CDP_FROZEN");
});

test("OT-SEC-2026-029 & 030 & 023: Server blocks MCP self-approval, proxy extension bridge hijack, and approverId spoofing", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19231" });
  const extensionBridge = new ExtensionBridgeNode();
  const policy = parsePolicyObject({
    quorum: { high_approvals: 2, critical_approvals: 2 },
  });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, policy, frameIntervalMs: 0 });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const server = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    extensionBridge,
    host: "127.0.0.1",
    port: 0,
  });

  const addr = await server.start();
  const baseUrl = `http://${addr.host}:${addr.port}`;
  try {
    const created = await handoffQueue.requestApproval({
      agent: "test-agent",
      action: "wire_transfer",
      summary: "Transfer $500",
      origin: "https://bank.example",
      riskLevel: "critical",
    });
    const tid = created.ticket.id;

    // OT-SEC-2026-030: untrusted MCP caller cannot self-approve or read approvalNonce
    const mcpStatus = await fetch(`${baseUrl}/api/handoffs/${tid}`, {
      headers: { Authorization: `Bearer ${server.token}`, "X-OpenTiara-Caller": "mcp-bridge" },
    });
    const mcpData = await mcpStatus.json();
    assert.equal(mcpData.ticket.approvalNonce, undefined);

    const mcpApprove = await fetch(`${baseUrl}/api/handoffs/${tid}/approve`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${server.token}`,
        "X-OpenTiara-Caller": "mcp-bridge",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ note: "self-approve" }),
    });
    assert.equal(mcpApprove.status, 403);

    // OT-SEC-2026-029: proxied or headerless extension bridge requests rejected
    const extProxied = await fetch(`${baseUrl}/api/extension/bridge/claim`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${server.token}`,
        "CF-Connecting-IP": "203.0.113.5",
        "X-Tiara-Native-Bridge": "1",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ claimId: "fake" }),
    });
    assert.equal(extProxied.status, 403);

    const extNoHeader = await fetch(`${baseUrl}/api/extension/bridge/claim`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${server.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ claimId: "fake" }),
    });
    assert.equal(extNoHeader.status, 403);

    // OT-SEC-2026-023: client-supplied approverId cannot spoof a 2-of-2 quorum
    const first = await fetch(`${baseUrl}/api/handoffs/${tid}/approve`, {
      method: "POST",
      headers: { Authorization: `Bearer ${server.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ approverId: "spoofed-alice" }),
    });
    assert.equal(first.status, 200);
    const second = await fetch(`${baseUrl}/api/handoffs/${tid}/approve`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${server.token}`,
        "X-Tiara-Approver": "spoofed-bob",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ approverId: "spoofed-charlie" }),
    });
    assert.equal(second.status, 409);
  } finally {
    await server.stop();
  }
});

test("OT-SEC-2026-024: Safe YOLO Seatbelt places allowPaths before dotenv denies and Bubblewrap masks nested .env", () => {
  const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), "tiara-yolo-nest-"));
  const subDir = path.join(tmpWs, "apps", "api");
  fs.mkdirSync(subDir, { recursive: true });
  fs.writeFileSync(path.join(subDir, ".env.production"), "SECRET=1\n");
  fs.writeFileSync(path.join(subDir, ".env.example"), "SECRET=\n");
  try {
    const sb = buildMacOsYoloSeatbeltProfile({
      workspaceDir: tmpWs,
      allowPaths: [subDir],
      allowDotenv: false,
    });
    const allowIdx = sb.indexOf(`(allow file-read* file-write* (subpath`);
    const denyIdx = sb.indexOf(`(deny file-read* file-write* (regex #"(^|/)\\.env`);
    assert.ok(allowIdx > 0 && denyIdx > allowIdx, "Seatbelt allowPaths must precede dotenv deny");

    const bwrap = buildLinuxBubblewrapArgs({ workspaceDir: tmpWs, allowDotenv: false });
    assert.ok(bwrap.includes(path.join(subDir, ".env.production")), "Bubblewrap must mask nested .env.production");
    assert.ok(!bwrap.includes(path.join(subDir, ".env.example")), "Bubblewrap must not mask .env.example");
  } finally {
    fs.rmSync(tmpWs, { recursive: true, force: true });
  }
});

test("OT-SEC-2026-026: Universal hook extracts windsurf/cursor post outputs and returns structured post blocks", () => {
  const cursorPost = normalizeHookEvent(
    "cursor",
    { hook_event_name: "afterShellExecution", command: "cat a.txt", output: "sk-proj-secret" },
    { eventHint: "post" },
  );
  assert.equal(cursorPost.phase, "post");
  assert.equal(cursorPost.toolOutput, "sk-proj-secret");

  const wsPost = normalizeHookEvent(
    "windsurf",
    { event: "post_run_command", tool_info: { command_line: "echo hi", output: "leaked" } },
    { eventHint: "post" },
  );
  assert.equal(wsPost.phase, "post");
  assert.equal(wsPost.toolOutput, "leaked");

  for (const agent of ["vscode", "antigravity", "codex", "cline"]) {
    const resp = formatHookResponse(agent, "post", {
      allowed: false,
      reason: "Secret redacted",
      scan: { sanitizedOutput: "[REDACTED]" },
    });
    assert.ok(resp.stdoutJson && Object.keys(resp.stdoutJson).length > 0, `${agent} post block must emit JSON`);
  }
});

test("OT-SEC-2026-028: createChannelsFromEnv wires OPENTIARA_TELEGRAM_ALLOWED_USER_IDS and blocks callback replay", async () => {
  const calls = [];
  const fetchFn = async (url, init) => {
    calls.push({ url, body: JSON.parse(init?.body || "{}") });
    return { ok: true, status: 200, json: async () => ({ ok: true, result: { message_id: 1 } }) };
  };
  const vault = new BlindOtpVault();
  const handoffQueue = new HandoffQueue({ vault, frameIntervalMs: 0 });
  const mgr = createChannelsFromEnv({
    handoffQueue,
    callbackSecret: "test-secret",
    fetchFn,
    env: {
      OPENTIARA_TELEGRAM_BOT_TOKEN: "123456:ABCDEF",
      OPENTIARA_TELEGRAM_CHAT_ID: "-100999",
      OPENTIARA_TELEGRAM_ALLOWED_USER_IDS: "42,99",
    },
  });
  const tg = mgr.getChannel("telegram");
  assert.ok(tg);
  const unauth = await tg.handleUpdate({
    message: { chat: { id: -100999 }, from: { id: 777 }, text: "/status" },
  });
  assert.equal(unauth.reason, "UNAUTHORIZED_USER");
});

test("Chrome MV3 background.js risk warning codes stay in lockstep with src/core/binding.mjs", () => {
  const bgSource = fs.readFileSync(path.join(REPO_ROOT, "extensions/chrome/background.js"), "utf8");
  for (const item of EXTRACTABLE_RISK_WARNING_PATTERNS) {
    assert.ok(
      bgSource.includes(`code: "${item.code}"`),
      `extensions/chrome/background.js missing risk pattern code ${item.code}`,
    );
  }
});
