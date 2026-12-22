import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import test from "node:test";
import { createImessageOtpProvider, extractMatchTokens } from "../providers/otp-imessage-macos/index.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { evaluateVaultBinding, parsePolicyObject } from "../src/core/policy.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import {
  APPROVE_SIGNING_ALGORITHM,
  buildApprovalSigningPayload,
} from "../src/crypto/device-signing.mjs";
import { BlindCdpFirewall, BlindCdpProxy, ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

test("OT-SEC-2026-001: BlindCdpFirewall blocks sensitive CDP domains, shielded eval bypasses, and /json/new HTTP discovery", async () => {
  const fw = new BlindCdpFirewall();

  for (const method of [
    "DOMStorage.getDOMStorageItems",
    "IndexedDB.requestData",
    "Accessibility.getFullAXTree",
    "DOMSnapshot.captureSnapshot",
    "Page.captureSnapshot",
    "Runtime.getProperties",
    "Network.enable",
    "Storage.getCookies",
    "Target.sendMessageToTarget",
    "HeapProfiler.takeHeapSnapshot",
  ]) {
    assert.equal(fw.evaluateCommand({ id: 1, method }).allow, false, `Expected ${method} blocked`);
  }

  // When shielded, indirect JS property access is blocked while safe document.title passes
  fw.shieldOrigin("https://bank.example.com");
  assert.equal(
    fw.evaluateCommand({ id: 2, method: "Runtime.evaluate", params: { expression: "document.title" } }).allow,
    true,
  );
  assert.equal(
    fw.evaluateCommand({
      id: 3,
      method: "Runtime.evaluate",
      params: { expression: 'window["doc"+"ument"]["coo"+"kie"]' },
    }).allow,
    false,
  );
  assert.equal(
    fw.evaluateCommand({
      id: 4,
      method: "Runtime.callFunctionOn",
      params: { functionDeclaration: "function(){ return this; }" },
    }).allow,
    false,
  );

  // BlindCdpProxy HTTP discovery allows only GET /json/list and GET /json/version
  const upstream = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });
  await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  const upPort = upstream.address().port;
  const proxy = new BlindCdpProxy({ upstreamCdpUrl: `http://127.0.0.1:${upPort}`, port: 0 });
  const addr = await proxy.start();

  try {
    assert.equal((await fetch(`${addr.url}/json/list`)).status, 200);
    assert.equal((await fetch(`${addr.url}/json/version`)).status, 200);
    assert.equal((await fetch(`${addr.url}/json/new`)).status, 403);
    assert.equal((await fetch(`${addr.url}/json/close/123`)).status, 403);
    assert.equal((await fetch(`${addr.url}/json/protocol`)).status, 403);
    assert.equal((await fetch(`${addr.url}/json/list`, { method: "PUT" })).status, 403);
  } finally {
    await proxy.stop();
    upstream.close();
  }
});

test("OT-SEC-2026-002: HHP-APPROVE-V1 binds approvalDigest into ECDSA P-256 verification", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9" });
  const orchestrator = new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode });
  const handoffQueue = new HandoffQueue({ vault, simulatorNode, chromeCdpNode, frameIntervalMs: 0 });
  const server = createTiaraServer({
    orchestrator,
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
    enforceSignedCritical: true,
  });
  const addr = await server.start();
  const base = `http://${addr.host}:${addr.port}`;
  const auth = { Authorization: `Bearer ${server.token}`, "Content-Type": "application/json" };

  try {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const spkiB64 = publicKey.export({ format: "der", type: "spki" }).toString("base64url");
    const reg = await (
      await fetch(`${base}/api/devices/register`, {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          publicKeySpki: spkiB64,
          deviceLabel: "Digest Test Device",
          hardwareBacked: true,
          algorithm: APPROVE_SIGNING_ALGORITHM,
        }),
      })
    ).json();

    const { ticket } = await (
      await fetch(`${base}/api/handoffs`, {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          kind: "approval",
          agent: "test",
          action: "wire_transfer",
          summary: "Wire $200",
          origin: "https://bank.example.com",
          risk_level: "critical",
          bound_params: { amount: "$200.00", recipient: "alice" },
        }),
      })
    ).json();
    assert.ok(ticket.approvalDigest?.startsWith("sha256:"));

    // Signature WITHOUT approvalDigest MUST fail verification
    const legacyPayload = buildApprovalSigningPayload({
      ticketId: ticket.id,
      origin: ticket.origin,
      action: ticket.action,
      riskLevel: ticket.riskLevel,
      approvalNonce: ticket.approvalNonce,
    });
    const legacySig = crypto.sign("sha256", legacyPayload, privateKey).toString("base64url");
    const legacyRes = await fetch(`${base}/api/handoffs/${ticket.id}/approve`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        deviceKeyId: reg.keyId,
        deviceSignature: legacySig,
        signedNonce: ticket.approvalNonce,
      }),
    });
    assert.equal(legacyRes.status, 403);
    assert.equal((await legacyRes.json()).code, "INVALID_DEVICE_SIGNATURE");

    // Signature WITH exact approvalDigest succeeds
    const digestPayload = buildApprovalSigningPayload({
      ticketId: ticket.id,
      origin: ticket.origin,
      action: ticket.action,
      riskLevel: ticket.riskLevel,
      approvalNonce: ticket.approvalNonce,
      approvalDigest: ticket.approvalDigest,
    });
    const digestSig = crypto.sign("sha256", digestPayload, privateKey).toString("base64url");
    const okRes = await fetch(`${base}/api/handoffs/${ticket.id}/approve`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        deviceKeyId: reg.keyId,
        deviceSignature: digestSig,
        signedNonce: ticket.approvalNonce,
      }),
    });
    assert.equal(okRes.status, 200);
  } finally {
    await server.stop();
  }
});

test("OT-SEC-2026-003: vault_ref <-> origin binding policy and safe PAUSED_FOR_HUMAN default for blind_totp", async () => {
  const policy = parsePolicyObject({
    vault_bindings: {
      "keychain:github-totp": ["https://github.com"],
    },
  });

  // Bound vault_ref to wrong origin throws VAULT_ORIGIN_MISMATCH (403)
  assert.throws(
    () =>
      evaluateVaultBinding(policy, {
        vaultRef: "keychain:github-totp",
        origin: "https://evil.example",
      }),
    (err) => err.code === "VAULT_ORIGIN_MISMATCH" && err.statusCode === 403,
  );

  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:9" });
  const queue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    policy,
    secretResolver: async () => ({
      ok: true,
      secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
      provider: "test",
    }),
  });

  // Cross-origin vault_ref rejected before ticket creation
  await assert.rejects(
    () =>
      queue.requestBlindTotp({
        origin: "https://evil.example",
        vaultRef: "keychain:github-totp",
        selector: "#otp",
      }),
    (err) => err.code === "VAULT_ORIGIN_MISMATCH",
  );

  // Unbound vault_ref defaults to PAUSED_FOR_HUMAN (requireApproval omitted)
  const unbound = await queue.requestBlindTotp({
    origin: "https://unlisted.example",
    vaultRef: "keychain:unlisted-totp",
    selector: "#otp",
  });
  assert.equal(unbound.ticket.status, "PAUSED_FOR_HUMAN");
  queue.reject(unbound.ticket.id, { note: "cleanup" });

  // Explicitly policy-bound vault_ref auto-injects when requireApproval omitted
  const bound = await queue.requestBlindTotp({
    origin: "https://github.com",
    vaultRef: "keychain:github-totp",
    selector: "#otp",
  });
  const outcome = await bound.wait();
  assert.equal(outcome.status, "injected");
});

test("OT-SEC-2026-004: iMessage OTP routing ignores untrusted agent service_hint", async () => {
  assert.deepEqual(extractMatchTokens("https://attacker.example", "GitHub Bank 2FA"), ["attacker"]);

  const vault = new BlindOtpVault();
  let deliveredCode = null;
  vault.registerChallenge({
    runId: "attacker-run",
    allowedOrigin: "https://attacker.example",
    targetSelector: "#otp",
    serviceHint: "GitHub 2FA",
    onInject: async ({ code }) => {
      deliveredCode = code;
    },
  });

  const provider = createImessageOtpProvider({
    vault,
    platform: "darwin",
    queryRows: async () => [
      {
        rowId: 99,
        text: "GitHub verification code: 482910",
        sender: "GitHub",
        timestampMs: Date.now() + 100,
      },
    ],
  });

  const res = await provider.pollOnce();
  assert.equal(res.delivered.length, 0, "GitHub OTP must NOT be routed to attacker.example via service_hint");
  assert.equal(deliveredCode, null);
});
