import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import test from "node:test";
import { AuditLog } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { extractNumericAmount, parsePolicyObject } from "../src/core/policy.mjs";
import { SpendingLedger } from "../src/core/spending-ledger.mjs";
import {
  BlindCdpFirewall,
  BlindCdpProxy,
  ChromeCdpNode,
  ExtensionBridgeNode,
  SimulatorNode,
} from "../src/nodes/index.mjs";
import { createTiaraServer } from "../src/tunnel/server.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function encodeTextFrame(text) {
  const payload = Buffer.from(text, "utf8");
  if (payload.length < 126) return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  const header = Buffer.alloc(4);
  header[0] = 0x81;
  header[1] = 126;
  header.writeUInt16BE(payload.length, 2);
  return Buffer.concat([header, payload]);
}

function decodeClientFrame(buf) {
  if (buf.length < 2) return null;
  const opcode = buf[0] & 0x0f;
  const masked = (buf[1] & 0x80) !== 0;
  let len = buf[1] & 0x7f;
  let offset = 2;
  if (len === 126) {
    if (buf.length < 4) return null;
    len = buf.readUInt16BE(2);
    offset = 4;
  }
  const maskOffset = offset;
  const dataOffset = masked ? maskOffset + 4 : maskOffset;
  if (buf.length < dataOffset + len) return null;
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = masked ? buf[dataOffset + i] ^ buf[maskOffset + (i % 4)] : buf[dataOffset + i];
  }
  return { opcode, payload: out, consumed: dataOffset + len };
}

test("v0.6.1 hardening: readDomText rejects input, textarea, contenteditable, and sensitive selectors across all nodes", async () => {
  const cdp = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" });
  const ext = new ExtensionBridgeNode();
  const sim = new SimulatorNode({
    onReadDomTextForTest: async ({ selector }) => ({
      found: true,
      originMismatch: false,
      text: "$10.00",
      selector,
    }),
  });

  const forbiddenSelectors = [
    'input[type="text"]',
    'input[type="tel"]',
    "form > input.code",
    "textarea#notes",
    "select#plan",
    "[contenteditable]",
    "#otp-display",
    ".totp-value",
    "#user-pin",
    ".cvv-box",
    "[autocomplete='one-time-code']",
    "#secret-banner",
  ];

  for (const sel of forbiddenSelectors) {
    await assert.rejects(
      () => cdp.readDomText("ws://127.0.0.1:19229/devtools/page/1", sel, "https://shop.example"),
      (err) => err.code === "FORBIDDEN_DOM_SELECTOR" && err.statusCode === 403,
      `ChromeCdpNode should reject ${sel}`,
    );
    await assert.rejects(
      () => ext.readDomText(1, sel, "https://shop.example"),
      (err) => err.code === "FORBIDDEN_DOM_SELECTOR" && err.statusCode === 403,
      `ExtensionBridgeNode should reject ${sel}`,
    );
    const simRes = await sim.readDomText({ selector: sel, origin: "https://shop.example" });
    assert.equal(simRes.forbidden, true, `SimulatorNode should flag ${sel} as forbidden`);
    assert.equal(simRes.found, false);
  }
});

test("v0.6.1 hardening: ChromeCdpNode.readDomText page script forbids input/masked/hidden/container elements and never reads .value", async () => {
  const seenExpressions = [];
  const server = http.createServer();
  server.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    const accept = crypto.createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const frame = decodeClientFrame(buf);
        if (!frame) break;
        buf = buf.subarray(frame.consumed);
        if (frame.opcode === 0x08) {
          socket.end();
          return;
        }
        if (frame.opcode !== 0x01) continue;
        const msg = JSON.parse(frame.payload.toString("utf8"));
        seenExpressions.push(String(msg.params?.expression || ""));
        socket.write(
          encodeTextFrame(
            JSON.stringify({
              id: msg.id,
              result: {
                result: {
                  value: { found: false, originMismatch: false, forbidden: true, text: "" },
                },
              },
            }),
          ),
        );
      }
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const cdp = new ChromeCdpNode({ cdpUrl: `http://127.0.0.1:${port}` });

  try {
    await assert.rejects(
      () => cdp.readDomText(`ws://127.0.0.1:${port}/devtools/page/1`, "#ambiguous-node", "https://shop.example"),
      (err) => err.code === "FORBIDDEN_DOM_SELECTOR" && err.statusCode === 403,
    );
    assert.equal(seenExpressions.length, 1);
    assert.ok(!seenExpressions[0].includes("el.value"));
    assert.ok(seenExpressions[0].includes("isContentEditable"));
    assert.ok(seenExpressions[0].includes("data-tiara-masked"));
  } finally {
    cdp.close();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("v0.6.1 hardening: verifyApprovedExecution blocks blind-injected selectors, ephemeral secret leakage, unbound substitution, probing, and multi-number decoys", async () => {
  const vault = new BlindOtpVault();
  const auditLog = new AuditLog({ filePath: null });
  const fw = new BlindCdpFirewall();
  const proxy = new BlindCdpProxy({
    upstreamCdpUrl: "http://127.0.0.1:19229",
    port: 0,
    firewall: fw,
  });
  let domText = "482910";
  const sim = new SimulatorNode({
    onReadDomTextForTest: async ({ selector }) => ({
      found: true,
      originMismatch: false,
      text: domText,
      selector,
    }),
  });
  const queue = new HandoffQueue({
    vault,
    simulatorNode: sim,
    chromeCdpNode: new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" }),
    cdpProxy: proxy,
    auditLog,
    frameIntervalMs: 0,
  });

  // 1. Inject a 6-digit blind OTP
  const otpReq = await queue.requestBlindOtp({
    origin: "https://shop.example",
    selector: "#code-field",
  });
  await vault.deliverWebhook({
    runId: otpReq.ticket.id,
    origin: "https://shop.example",
    message: "Your code is 482910",
  });
  await otpReq.wait();
  assert.equal(fw.containsEphemeralSecret("Total 482 910"), true);
  assert.equal(fw.containsEphemeralSecret("Total $25.00"), false);

  // 2. Request & approve a checkout ticket on the same origin
  const req = await queue.requestApproval({
    action: "checkout",
    summary: "Pay $20",
    origin: "https://shop.example",
    boundParams: { amount: 20, dom_total_selector: "#checkout-total" },
  });
  await queue.approve(req.ticket.id);

  // Substituting a different selector than bound_params.dom_total_selector is blocked
  await assert.rejects(
    () =>
      queue.verifyApprovedExecution(req.ticket.id, {
        action: "checkout",
        origin: "https://shop.example",
        params: { amount: 20, dom_total_selector: "#checkout-total" },
        domTotalSelector: "#code-field",
      }),
    (err) => err.code === "FORBIDDEN_DOM_SELECTOR" && err.statusCode === 403,
  );

  // Even when selector matches, if DOM text contains active ephemeral OTP -> blocked with 0 bytes leaked
  let caughtErr = null;
  await assert.rejects(
    () =>
      queue.verifyApprovedExecution(req.ticket.id, {
        action: "checkout",
        origin: "https://shop.example",
        params: { amount: 20, dom_total_selector: "#checkout-total" },
        domTotalSelector: "#checkout-total",
      }),
    (err) => {
      caughtErr = err;
      return err.code === "FORBIDDEN_DOM_SELECTOR" && err.statusCode === 403;
    },
  );
  assert.ok(!String(caughtErr.message).includes("482910"));
  assert.ok(!JSON.stringify(auditLog.list()).includes("482910"));

  // 3. Multi-number decoy string ("Qty 1 — Total $200.00") evaluates max (200), not first number (1)
  assert.equal(extractNumericAmount("Qty 1 — Total $200.00"), 200);
  domText = "Qty 1 — Total $200.00";
  await assert.rejects(
    () =>
      queue.verifyApprovedExecution(req.ticket.id, {
        action: "checkout",
        origin: "https://shop.example",
        params: { amount: 20, dom_total_selector: "#checkout-total" },
        domTotalSelector: "#checkout-total",
      }),
    (err) => err.code === "DOM_TOTAL_DRIFT" && err.details.liveDomAmount === 200,
  );

  // 4. Rate-limit repeated DOM_TOTAL_UNVERIFIABLE probes on a ticket
  const probeReq = await queue.requestApproval({
    action: "checkout",
    summary: "Pay $15",
    origin: "https://shop.example",
    boundParams: { amount: 15 },
  });
  await queue.approve(probeReq.ticket.id);
  sim.setReadDomTextHookForTest(async ({ selector }) => ({
    found: false,
    originMismatch: false,
    text: "",
    selector,
  }));
  for (let i = 0; i < 3; i += 1) {
    await assert.rejects(
      () =>
        queue.verifyApprovedExecution(probeReq.ticket.id, {
          action: "checkout",
          origin: "https://shop.example",
          params: { amount: 15 },
          domTotalSelector: `#probe-${i}`,
        }),
      (err) => err.code === "DOM_TOTAL_UNVERIFIABLE" && err.statusCode === 409,
    );
  }
  await assert.rejects(
    () =>
      queue.verifyApprovedExecution(probeReq.ticket.id, {
        action: "checkout",
        origin: "https://shop.example",
        params: { amount: 15 },
        domTotalSelector: "#probe-3",
      }),
    (err) => err.code === "DOM_RECHECK_LIMIT_EXCEEDED" && err.statusCode === 429,
  );
});

test("v0.6.1 hardening: origin-authoritative merchantId/riskGroup, fingerprint omission demotion & mandatory financial amount", async () => {
  const policy = parsePolicyObject({
    spending_caps: {
      per_action_cap: 500,
      daily_cap: 1000,
      probation_cap: 100,
      probation_min_commits: 1,
      merchant_caps: { "merchant.example.com": 120 },
      risk_group_caps: { cloud: 150 },
      origin_risk_groups: { "merchant.example.com": "cloud" },
    },
  });
  const ledger = new SpendingLedger({ filePath: null, defaultProbationMinCommits: 1 });
  const queue = new HandoffQueue({
    vault: new BlindOtpVault(),
    simulatorNode: new SimulatorNode(),
    chromeCdpNode: new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" }),
    policy,
    spendingLedger: ledger,
    frameIntervalMs: 0,
  });

  // Financial action without positive amount is rejected when spending_caps is enabled
  await assert.rejects(
    () =>
      queue.requestApproval({
        action: "checkout",
        summary: "Zero-amount bypass attempt",
        origin: "https://merchant.example.com",
        boundParams: { merchant_id: "fake-1" },
      }),
    (err) => err.code === "MISSING_BOUND_AMOUNT" && err.statusCode === 400,
  );

  // Rotating boundParams.merchant_id and spoofing risk_group cannot bypass origin-derived caps
  const t1 = await queue.requestApproval({
    action: "purchase",
    summary: "Charge $70",
    origin: "https://merchant.example.com",
    boundParams: {
      amount: 70,
      merchant_id: "spoofed-a",
      merchant_fingerprint: "fp-v1",
      risk_group: "unrestricted-fake",
    },
  });
  assert.equal(t1.ticket.merchantId, "merchant.example.com");
  assert.equal(t1.ticket.riskGroup, "cloud");

  // Second $40 request with different spoofed merchant_id still hits probation_cap (70 + 40 = 110 > 100)
  await assert.rejects(
    () =>
      queue.requestApproval({
        action: "purchase",
        summary: "Charge $40",
        origin: "https://merchant.example.com",
        boundParams: {
          amount: 40,
          merchant_id: "spoofed-b",
          merchant_fingerprint: "fp-v1",
          risk_group: "other-fake",
        },
      }),
    (err) => err.code === "SPENDING_CAP_EXCEEDED" && err.details.capType === "probation_cap",
  );

  // Promote merchant via human-reconciled commit
  await queue.approve(t1.ticket.id);
  await queue.verifyApprovedExecution(t1.ticket.id, {
    action: "purchase",
    origin: "https://merchant.example.com",
    params: t1.ticket.boundParams,
  });
  queue.recordExecutionOutcome(t1.ticket.id, {
    status: "committed",
    reconciledBy: "pocket_tap",
  });
  assert.equal(ledger.getMerchantState("merchant.example.com").tier, "trusted");

  // Omitting merchant_fingerprint on a merchant with a recorded fingerprint triggers demotion + critical
  const omitFp = await queue.requestApproval({
    action: "purchase",
    summary: "Charge $20 without fingerprint",
    origin: "https://merchant.example.com",
    boundParams: { amount: 20 },
  });
  assert.equal(ledger.getMerchantState("merchant.example.com").tier, "probation");
  assert.equal(omitFp.ticket.riskLevel, "critical");
  assert.ok(omitFp.ticket.policyRules.includes("merchant_identity_reverify"));
  queue.killTicket(omitFp.ticket.id);
});

test("v0.6.1 hardening: forbids APPROVED->COMMITTED skip and prevents untrusted MCP/Bearer self-release or probation promotion", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" });
  const spendingLedger = new SpendingLedger({ filePath: null, defaultProbationMinCommits: 1 });
  const policy = parsePolicyObject({
    spending_caps: {
      per_action_cap: 200,
      daily_cap: 500,
      probation_cap: 100,
      probation_min_commits: 1,
    },
  });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    policy,
    spendingLedger,
    frameIntervalMs: 0,
  });
  const server = createTiaraServer({
    orchestrator: new TiaraOrchestrator({ workflows: [], vault, simulatorNode, chromeCdpNode }),
    handoffQueue,
    vault,
    chromeCdpNode,
    host: "127.0.0.1",
    port: 0,
  });
  const addr = await server.start();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const bearerHeaders = {
    Authorization: `Bearer ${server.token}`,
    "Content-Type": "application/json",
  };

  try {
    // 1. APPROVED -> COMMITTED skip without verifyApprovedExecution is rejected (409)
    const skipReq = await handoffQueue.requestApproval({
      action: "purchase",
      summary: "Buy $30",
      origin: "https://vendor.example.com",
      boundParams: { amount: 30 },
    });
    await handoffQueue.approve(skipReq.ticket.id);
    assert.throws(
      () =>
        handoffQueue.recordExecutionOutcome(skipReq.ticket.id, {
          status: "committed",
          reconciledBy: "pocket_tap",
        }),
      (err) => err.code === "INVALID_EXECUTION_TRANSITION" && err.statusCode === 409,
    );

    // 2. Untrusted Bearer/agent reporting FAILED cannot self-release SpendingLedger reservation
    await handoffQueue.verifyApprovedExecution(skipReq.ticket.id, {
      action: "purchase",
      origin: "https://vendor.example.com",
      params: { amount: 30 },
    });
    const failRes = await fetch(`${baseUrl}/api/handoffs/${skipReq.ticket.id}/outcome`, {
      method: "POST",
      headers: bearerHeaders,
      body: JSON.stringify({
        status: "failed",
        reconciledBy: "forged_human",
      }),
    });
    assert.equal(failRes.status, 200);
    const failBody = await failRes.json();
    assert.equal(failBody.executionState, "UNKNOWN_OUTCOME");
    assert.equal(failBody.capReleaseDeferred, true);
    assert.equal(spendingLedger.getRollingSpend().pending, 30);

    // 3. Untrusted Bearer/agent reporting COMMITTED counts spend but does NOT promote probation->trusted
    const promoReq = await handoffQueue.requestApproval({
      action: "purchase",
      summary: "Buy $40",
      origin: "https://promo.example.com",
      boundParams: { amount: 40 },
    });
    await handoffQueue.approve(promoReq.ticket.id);
    await handoffQueue.verifyApprovedExecution(promoReq.ticket.id, {
      action: "purchase",
      origin: "https://promo.example.com",
      params: { amount: 40 },
    });
    const commitRes = await fetch(`${baseUrl}/api/handoffs/${promoReq.ticket.id}/outcome`, {
      method: "POST",
      headers: bearerHeaders,
      body: JSON.stringify({ status: "committed", reconciledBy: "forged_human" }),
    });
    assert.equal(commitRes.status, 200);
    assert.equal(spendingLedger.getRollingSpend().committed, 40);
    assert.equal(spendingLedger.getMerchantState("promo.example.com").tier, "probation");

    // 4. Authenticated human Pocket Inbox cookie session CAN reconcile FAILED -> release cap
    const pairRes = await fetch(`${baseUrl}/auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: server.token }),
    });
    const setCookie = pairRes.headers.get("set-cookie");
    assert.ok(setCookie);
    const cookieHeader = setCookie.split(";")[0];

    const humanFailRes = await fetch(`${baseUrl}/api/handoffs/${skipReq.ticket.id}/outcome`, {
      method: "POST",
      headers: {
        Cookie: cookieHeader,
        Origin: baseUrl,
        "X-Tiara-Csrf": "1",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ status: "failed", summary: "Confirmed charge did not settle" }),
    });
    assert.equal(humanFailRes.status, 200);
    const humanFailBody = await humanFailRes.json();
    assert.equal(humanFailBody.executionState, "FAILED");
    assert.equal(spendingLedger.getRollingSpend().pending, 0);

    // And human cookie reconciliation promotes promo.example.com to trusted
    const humanCommitRes = await fetch(`${baseUrl}/api/handoffs/${promoReq.ticket.id}/outcome`, {
      method: "POST",
      headers: {
        Cookie: cookieHeader,
        Origin: baseUrl,
        "X-Tiara-Csrf": "1",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ status: "committed" }),
    });
    assert.equal(humanCommitRes.status, 200);
    assert.equal(spendingLedger.getMerchantState("promo.example.com").tier, "trusted");
  } finally {
    await server.stop();
  }
});
