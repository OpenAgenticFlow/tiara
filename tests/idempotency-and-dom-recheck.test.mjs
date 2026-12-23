import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import test from "node:test";
import { AuditLog } from "../src/core/audit-log.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { TiaraOrchestrator } from "../src/core/orchestrator.mjs";
import { parsePolicyObject } from "../src/core/policy.mjs";
import { SpendingLedger } from "../src/core/spending-ledger.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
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

test("#71: Post-approval idempotency deduplicates retries, freezes UNKNOWN_OUTCOME, and settles ledger on commit", async () => {
  const auditLog = new AuditLog({ filePath: null });
  const spendingLedger = new SpendingLedger({ filePath: null, defaultProbationMinCommits: 2 });
  const policy = parsePolicyObject({
    spending_caps: { per_action_cap: 100, daily_cap: 500, probation_cap: 100 },
  });
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    auditLog,
    policy,
    spendingLedger,
    frameIntervalMs: 0,
  });

  const created = await handoffQueue.requestApproval({
    action: "checkout",
    summary: "Order #42 ($20)",
    origin: "https://shop.example.com",
    boundParams: { amount: 20, order_id: "42", merchant_id: "shop-42" },
    idempotencyKey: "order-42-attempt-1",
  });
  assert.equal(created.ticket.executionState, "PENDING");
  assert.equal(spendingLedger.getRollingSpend().pending, 20);

  // Conflicting payload with same idempotencyKey -> 409 IDEMPOTENCY_CONFLICT
  await assert.rejects(
    () =>
      handoffQueue.requestApproval({
        action: "checkout",
        summary: "Tampered Order #42 ($99)",
        origin: "https://shop.example.com",
        boundParams: { amount: 99, order_id: "42", merchant_id: "shop-42" },
        idempotencyKey: "order-42-attempt-1",
      }),
    (err) => err.code === "IDEMPOTENCY_CONFLICT" && err.statusCode === 409,
  );

  await handoffQueue.approve(created.ticket.id, { note: "approved on phone" });

  // Retry after network drop before execution starts -> resumes same APPROVED ticket
  const resumed = await handoffQueue.requestApproval({
    action: "checkout",
    summary: "Order #42 ($20)",
    origin: "https://shop.example.com",
    boundParams: { amount: 20, order_id: "42", merchant_id: "shop-42" },
    idempotencyKey: "order-42-attempt-1",
  });
  assert.equal(resumed.deduplicated, true);
  assert.equal(resumed.ticket.id, created.ticket.id);
  assert.equal((await resumed.wait()).decision, "approved");

  // First verify transitions APPROVED -> EXECUTING
  const receipt = await handoffQueue.verifyApprovedExecution(created.ticket.id, {
    action: "checkout",
    origin: "https://shop.example.com",
    params: { amount: 20, order_id: "42", merchant_id: "shop-42" },
    idempotencyKey: "order-42-attempt-1",
  });
  assert.equal(receipt.verified, true);
  assert.equal(receipt.executionState, "EXECUTING");

  // Retry while EXECUTING (simulated timeout) -> freezes in UNKNOWN_OUTCOME (409 RECONCILIATION_REQUIRED)
  await assert.rejects(
    () =>
      handoffQueue.verifyApprovedExecution(created.ticket.id, {
        action: "checkout",
        origin: "https://shop.example.com",
        params: { amount: 20, order_id: "42", merchant_id: "shop-42" },
        idempotencyKey: "order-42-attempt-1",
      }),
    (err) => err.code === "RECONCILIATION_REQUIRED" && err.statusCode === 409,
  );
  assert.equal(handoffQueue.getTicket(created.ticket.id).executionState, "UNKNOWN_OUTCOME");

  // Reconcile outcome as COMMITTED -> settles pending -> committed in SpendingLedger & AuditLog
  const committed = handoffQueue.recordExecutionOutcome(created.ticket.id, {
    status: "committed",
    idempotencyKey: "order-42-attempt-1",
    externalRef: "stripe:pi_abc123",
    summary: "Verified order confirmation",
    reconciledBy: "pocket_tap",
  });
  assert.equal(committed.executionState, "COMMITTED");
  assert.equal(spendingLedger.getRollingSpend().pending, 0);
  assert.equal(spendingLedger.getRollingSpend().committed, 20);

  // Subsequent retries return recorded COMMITTED outcome without double execution
  const dedupVerify = await handoffQueue.verifyApprovedExecution(created.ticket.id, {
    action: "checkout",
    origin: "https://shop.example.com",
    params: { amount: 20, order_id: "42", merchant_id: "shop-42" },
    idempotencyKey: "order-42-attempt-1",
  });
  assert.equal(dedupVerify.deduplicated, true);
  assert.equal(dedupVerify.executionState, "COMMITTED");
  assert.equal(dedupVerify.outcome.externalRef, "stripe:pi_abc123");

  const auditEvents = auditLog.list().map((e) => e.event);
  assert.ok(auditEvents.includes("execution_reconciliation_required"));
  assert.ok(auditEvents.includes("execution_outcome_recorded"));
});

test("#73: Live DOM checkout total re-check blocks drift, demotes merchant & opens critical re-approval ticket", async () => {
  const auditLog = new AuditLog({ filePath: null });
  const spendingLedger = new SpendingLedger({ filePath: null, defaultProbationMinCommits: 1 });
  const policy = parsePolicyObject({
    spending_caps: {
      per_action_cap: 500,
      daily_cap: 1000,
      probation_cap: 500,
      probation_min_commits: 1,
    },
  });
  let liveDomText = "$20.00";
  const simulatorNode = new SimulatorNode({
    onReadDomTextForTest: async ({ selector }) => ({
      found: true,
      originMismatch: false,
      text: liveDomText,
      selector,
    }),
  });
  const handoffQueue = new HandoffQueue({
    vault: new BlindOtpVault(),
    simulatorNode,
    chromeCdpNode: new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" }),
    auditLog,
    policy,
    spendingLedger,
    frameIntervalMs: 0,
  });

  // 1. Matching DOM total ($20.00 == 20) succeeds
  const okReq = await handoffQueue.requestApproval({
    action: "checkout",
    summary: "Cart checkout ($20)",
    origin: "https://store.example.com",
    boundParams: { amount: 20, merchant_id: "store-a" },
  });
  await handoffQueue.approve(okReq.ticket.id);
  const okReceipt = await handoffQueue.verifyApprovedExecution(okReq.ticket.id, {
    action: "checkout",
    origin: "https://store.example.com",
    params: { amount: 20, merchant_id: "store-a" },
    domTotalSelector: "#checkout-total",
  });
  assert.equal(okReceipt.verified, true);
  assert.equal(okReceipt.liveDomAmount, 20);
  handoffQueue.recordExecutionOutcome(okReq.ticket.id, {
    status: "committed",
    reconciledBy: "pocket_tap",
  });
  assert.equal(spendingLedger.getMerchantState("store.example.com").tier, "trusted");

  // 2. Drifted DOM total ($20 -> $200.00) throws 409 DOM_TOTAL_DRIFT, opens fresh critical ticket & demotes merchant
  const driftReq = await handoffQueue.requestApproval({
    action: "checkout",
    summary: "Cart checkout ($20)",
    origin: "https://store.example.com",
    boundParams: { amount: 20, merchant_id: "store-a" },
  });
  await handoffQueue.approve(driftReq.ticket.id);
  liveDomText = "Total: $200.00";

  let caughtDetails = null;
  await assert.rejects(
    () =>
      handoffQueue.verifyApprovedExecution(driftReq.ticket.id, {
        action: "checkout",
        origin: "https://store.example.com",
        params: { amount: 20, merchant_id: "store-a" },
        domTotalSelector: "#checkout-total",
      }),
    (err) => {
      caughtDetails = err.details;
      return err.code === "DOM_TOTAL_DRIFT" && err.statusCode === 409;
    },
  );
  assert.equal(handoffQueue.getTicket(driftReq.ticket.id).executionState, "DRIFT_BLOCKED");
  assert.equal(spendingLedger.getMerchantState("store.example.com").tier, "probation");
  assert.ok(caughtDetails?.reapprovalTicketId);
  const reapproval = handoffQueue.getTicket(caughtDetails.reapprovalTicketId);
  assert.equal(reapproval.status, "PAUSED_FOR_HUMAN");
  assert.equal(reapproval.riskLevel, "critical");
  assert.equal(reapproval.boundParams.amount, 200);
  handoffQueue.killTicket(reapproval.id);

  // 3. Missing selector fails closed without consuming the approval ticket
  const unvReq = await handoffQueue.requestApproval({
    action: "checkout",
    summary: "Cart checkout ($15)",
    origin: "https://store.example.com",
    boundParams: { amount: 15, merchant_id: "store-a" },
  });
  await handoffQueue.approve(unvReq.ticket.id);
  simulatorNode.setReadDomTextHookForTest(async ({ selector }) => ({
    found: false,
    originMismatch: false,
    text: "",
    selector,
  }));
  await assert.rejects(
    () =>
      handoffQueue.verifyApprovedExecution(unvReq.ticket.id, {
        action: "checkout",
        origin: "https://store.example.com",
        params: { amount: 15, merchant_id: "store-a" },
        domTotalSelector: "#missing-total",
      }),
    (err) => err.code === "DOM_TOTAL_UNVERIFIABLE" && err.statusCode === 409,
  );
  assert.equal(handoffQueue.getTicket(unvReq.ticket.id).executionConsumedAt, null);
});

test("#73: ChromeCdpNode.readDomText atomically pins location.origin and refuses password selectors", async () => {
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
        const expr = String(msg.params?.expression || "");
        const hasGuard = expr.includes("location.origin !== expectedOrigin");
        socket.write(
          encodeTextFrame(
            JSON.stringify({
              id: msg.id,
              result: {
                result: {
                  value: {
                    found: hasGuard,
                    originMismatch: !hasGuard,
                    forbidden: false,
                    text: "$42.50",
                  },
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
      () => cdp.readDomText(`ws://127.0.0.1:${port}/devtools/page/1`, 'input[type="password"]', "https://shop.example.com"),
      (err) => err.code === "FORBIDDEN_DOM_SELECTOR" && err.statusCode === 403,
    );
    const res = await cdp.readDomText(
      `ws://127.0.0.1:${port}/devtools/page/1`,
      "#order-total",
      "https://shop.example.com",
    );
    assert.equal(res.found, true);
    assert.equal(res.text, "$42.50");
  } finally {
    cdp.close();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("#71 & #72 HTTP endpoints: POST /api/handoffs/:id/outcome and GET /api/ledger work end-to-end", async () => {
  const vault = new BlindOtpVault();
  const simulatorNode = new SimulatorNode();
  const chromeCdpNode = new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" });
  const spendingLedger = new SpendingLedger({ filePath: null });
  const handoffQueue = new HandoffQueue({
    vault,
    simulatorNode,
    chromeCdpNode,
    policy: parsePolicyObject({ preset: "narrow-money-delete" }),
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
  const headers = {
    Authorization: `Bearer ${server.token}`,
    "Content-Type": "application/json",
  };

  try {
    const createRes = await fetch(`${baseUrl}/api/handoffs`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        kind: "approval",
        action: "purchase",
        summary: "Buy domain ($12)",
        origin: "https://registrar.example.com",
        boundParams: { amount: 12 },
        idempotencyKey: "domain-12",
        wait: false,
      }),
    });
    assert.equal(createRes.status, 201);
    const { ticket } = await createRes.json();

    await handoffQueue.approve(ticket.id);
    const verifyRes = await fetch(`${baseUrl}/api/handoffs/${ticket.id}/verify-execution`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        action: "purchase",
        origin: "https://registrar.example.com",
        params: { amount: 12 },
        idempotencyKey: "domain-12",
      }),
    });
    assert.equal(verifyRes.status, 200);

    const outcomeRes = await fetch(`${baseUrl}/api/handoffs/${ticket.id}/outcome`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        status: "committed",
        idempotencyKey: "domain-12",
        externalRef: "inv-99",
      }),
    });
    assert.equal(outcomeRes.status, 200);
    const outcomeBody = await outcomeRes.json();
    assert.equal(outcomeBody.executionState, "COMMITTED");

    const ledgerRes = await fetch(`${baseUrl}/api/ledger`, { headers });
    assert.equal(ledgerRes.status, 200);
    const ledgerBody = await ledgerRes.json();
    assert.equal(ledgerBody.rolling24h.committed, 12);
    assert.equal(ledgerBody.rolling24h.pending, 0);
  } finally {
    await server.stop();
  }
});
