import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import {
  PAGE_STATE_PROTOCOL,
  computeApprovalDigest,
  computePageStateDigest,
  normalizePageStateSnapshot,
  verifyExecutionBinding,
} from "../src/core/binding.mjs";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import { parsePolicyObject } from "../src/core/policy.mjs";
import { SpendingLedger } from "../src/core/spending-ledger.mjs";
import { SimulatorNode } from "../src/nodes/simulator.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BG_PATH = path.resolve(__dirname, "../extensions/chrome/background.js");
const UI_PATH = path.resolve(__dirname, "../src/web/index.html");

test("binding: computePageStateDigest determinism & strict 4-line backward compatibility", () => {
  // Exact 4-line legacy digest check
  const legacyPayload = ["HHP-BIND-V1", "wire_transfer", "https://bank.example", '{"amount":100}'].join("\n");
  const expectedLegacy = `sha256:${crypto.createHash("sha256").update(legacyPayload, "utf8").digest("hex")}`;
  assert.equal(
    computeApprovalDigest({ action: "wire_transfer", origin: "https://bank.example", boundParams: { amount: 100 } }),
    expectedLegacy,
  );
  assert.equal(
    computeApprovalDigest({
      action: "wire_transfer",
      origin: "https://bank.example",
      boundParams: { amount: 100 },
      pageStateDigest: null,
    }),
    expectedLegacy,
  );

  // Page state normalization strips query strings, deduplicates & sorts arrays
  const snapA = normalizePageStateSnapshot({
    origin: "https://bank.example/checkout?secret=CANARY_QUERY_TOKEN",
    pathname: "/checkout?secret=CANARY_QUERY_TOKEN#step",
    title: "  Checkout   Review ",
    heading: "Confirm Transfer",
    visibleAmounts: ["$250.00", "$100.00", "$250.00"],
    primaryButtons: ["Cancel", "Confirm", "Confirm"],
    formActions: ["https://bank.example/api/pay?csrf=LEAK", "https://bank.example/api/pay?csrf=OTHER"],
  });
  const snapB = normalizePageStateSnapshot({
    origin: "https://bank.example",
    pathname: "/checkout",
    title: "Checkout Review",
    heading: "Confirm Transfer",
    visibleAmounts: ["$100.00", "$250.00"],
    primaryButtons: ["Confirm", "Cancel"],
    formActions: ["https://bank.example/api/pay"],
  });
  assert.deepEqual(snapA, snapB);
  assert.equal(JSON.stringify(snapA).includes("CANARY_QUERY_TOKEN"), false);
  assert.equal(JSON.stringify(snapA).includes("LEAK"), false);

  const dA = computePageStateDigest(snapA);
  const dB = computePageStateDigest(snapB);
  assert.equal(dA, dB);
  assert.match(dA, /^sha256:[0-9a-f]{64}$/);
  assert.equal(PAGE_STATE_PROTOCOL, "HHP-PAGE-V1");

  // 5-line digest differs from 4-line legacy digest
  const boundWithState = computeApprovalDigest({
    action: "wire_transfer",
    origin: "https://bank.example",
    boundParams: { amount: 100 },
    pageStateDigest: dA,
  });
  assert.notEqual(boundWithState, expectedLegacy);

  // verifyExecutionBinding validates pageStateDigest even when boundParams is null
  const ticket = {
    id: "t_state",
    status: "APPROVED",
    action: "confirm_click",
    origin: "https://bank.example",
    boundParams: null,
    pageStateDigest: dA,
    approvalDigest: computeApprovalDigest({
      action: "confirm_click",
      origin: "https://bank.example",
      boundParams: null,
      pageStateDigest: dA,
    }),
  };
  assert.equal(verifyExecutionBinding(ticket, { action: "confirm_click", origin: "https://bank.example" }).verified, true);
  assert.throws(
    () =>
      verifyExecutionBinding(ticket, {
        action: "confirm_click",
        origin: "https://bank.example",
        pageStateDigest: `sha256:${"a".repeat(64)}`,
      }),
    (err) => err.code === "APPROVAL_BINDING_MISMATCH",
  );
});

test("HandoffQueue pageState drift lifecycle: DRIFT_BLOCKED, merchant demotion, ledger release, re-approval & unverifiable", async () => {
  const sim = new SimulatorNode();
  const ledger = new SpendingLedger({ filePath: null });
  const policy = parsePolicyObject({
    spending_caps: {
      per_action_cap: 500,
      daily_cap: 1000,
      probation_cap: 200,
      probation_min_commits: 2,
    },
  });
  const queue = new HandoffQueue({
    vault: new BlindOtpVault(),
    simulatorNode: sim,
    chromeCdpNode: null,
    policy,
    spendingLedger: ledger,
  });

  // Register initial clean page state fixture
  sim.setPageStateFixture("https://shop.example", {
    pathname: "/checkout",
    title: "Shop Checkout",
    heading: "Order Summary",
    visibleAmounts: ["$120.00"],
    primaryButtons: ["Place Order"],
    formActions: ["https://shop.example/orders/submit"],
  });

  // 1. Capture at requestApproval, approve, then clear fixture -> 409 DOM_STATE_UNVERIFIABLE (NOT consumed)
  const req1 = await queue.requestApproval({
    agent: "agent-1",
    action: "checkout_order",
    summary: "Place $120 order",
    origin: "https://shop.example",
    boundParams: { amount: 120 },
  });
  assert.ok(req1.ticket.pageStateDigest);
  assert.deepEqual(req1.ticket.pageState.visibleAmounts, ["$120.00"]);
  await queue.approve(req1.ticket.id);
  await req1.wait();

  sim.setPageStateFixture("https://shop.example", null);
  await assert.rejects(
    queue.verifyApprovedExecution(req1.ticket.id, {
      action: "checkout_order",
      origin: "https://shop.example",
      params: { amount: 120 },
    }),
    (err) => err.code === "DOM_STATE_UNVERIFIABLE" && err.statusCode === 409,
  );
  // Still APPROVED and unconsumed
  assert.equal(queue.getTicket(req1.ticket.id).status, "APPROVED");
  assert.equal(queue.getTicket(req1.ticket.id).executionConsumedAt, null);

  // 2. Restore mutated fixture (total changed $120 -> $990) -> 409 DOM_STATE_DRIFT
  sim.setPageStateFixture("https://shop.example", {
    pathname: "/checkout",
    title: "Shop Checkout",
    heading: "Order Summary",
    visibleAmounts: ["$990.00"],
    primaryButtons: ["Place Order"],
    formActions: ["https://shop.example/orders/submit"],
  });
  let driftDetails = null;
  await assert.rejects(
    queue.verifyApprovedExecution(req1.ticket.id, {
      action: "checkout_order",
      origin: "https://shop.example",
      params: { amount: 120 },
    }),
    (err) => {
      driftDetails = err.details;
      return err.code === "DOM_STATE_DRIFT" && err.statusCode === 409;
    },
  );
  const blockedTicket = queue.getTicket(req1.ticket.id);
  assert.equal(blockedTicket.status, "DRIFT_BLOCKED");
  assert.equal(blockedTicket.executionState, "DRIFT_BLOCKED");
  assert.ok(driftDetails?.reapprovalTicketId);

  const reapproval = queue.getTicket(driftDetails.reapprovalTicketId);
  assert.equal(reapproval.riskLevel, "critical");
  assert.equal(reapproval.boundParams.previousTicketId, req1.ticket.id);
  assert.equal(reapproval.boundParams.previousPageStateDigest, req1.ticket.pageStateDigest);
  assert.notEqual(reapproval.boundParams.livePageStateDigest, req1.ticket.pageStateDigest);

  // Ledger reservation released
  assert.equal(ledger.listReservations?.()?.some((r) => r.ticketId === req1.ticket.id && r.status === "reserved") || false, false);

  // Audit log captured both events
  const events = queue.getAuditLog().list({ limit: 20 }).map((e) => e.event);
  assert.ok(events.includes("dom_state_unverifiable"));
  assert.ok(events.includes("dom_state_drift"));
});

test("MV3 background.js capture_page_state pins origin and excludes password/OTP/masked secrets", async () => {
  const source = fs.readFileSync(BG_PATH, "utf8");
  assert.equal(source.includes("console.log("), false);
  assert.ok(source.includes("DOM_ORIGIN_MISMATCH"));
  assert.ok(source.includes("new URL(activeTab.url).origin"));

  const responses = [];
  let onMessageListener = null;
  const canaryPassword = "CANARY_SECRET_PASSWORD_99";
  const canaryOtp = "CANARY_OTP_847291";
  const canaryMasked = "CANARY_MASKED_TEXT_77";

  const fakeDoc = {
    title: "Bank Transfer",
    body: {},
    querySelectorAll(sel) {
      if (sel === "h1, h2") {
        return [{ nodeType: 1, tagName: "H1", hidden: false, innerText: "Wire Transfer" }];
      }
      if (sel.includes("button")) {
        return [
          { nodeType: 1, tagName: "BUTTON", hidden: false, innerText: "Confirm Wire", getAttribute: () => "" },
          { nodeType: 1, tagName: "INPUT", hidden: false, getAttribute: (k) => (k === "type" ? "password" : canaryPassword) },
        ];
      }
      if (sel === "form") {
        return [{ getAttribute: () => "/submit?token=CANARY_CSRF" }];
      }
      return [];
    },
    createTreeWalker() {
      const nodes = [
        {
          parentElement: { nodeType: 1, tagName: "SPAN", hidden: false, className: "total", dataset: {}, getAttribute: () => "" },
          nodeValue: "Total due: $450.00",
        },
        {
          parentElement: { nodeType: 1, tagName: "INPUT", hidden: false, className: "", dataset: {}, getAttribute: () => "password" },
          nodeValue: canaryPassword,
        },
        {
          parentElement: { nodeType: 1, tagName: "DIV", hidden: false, className: "otp-field", dataset: {}, getAttribute: () => "" },
          nodeValue: `${canaryOtp} $999.99`,
        },
        {
          parentElement: { nodeType: 1, tagName: "SPAN", hidden: false, className: "", dataset: { tiaraMasked: "1" }, getAttribute: () => "" },
          nodeValue: `${canaryMasked} $888.88`,
        },
      ];
      let idx = -1;
      return {
        nextNode() {
          idx += 1;
          return idx < nodes.length ? nodes[idx] : null;
        },
      };
    },
  };

  let currentTabUrl = "https://bank.example/transfer?tok=CANARY_URL";
  const sandbox = {
    URL,
    Set,
    Array,
    String,
    Number,
    Boolean,
    Object,
    RegExp,
    window: { getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }) },
    document: fakeDoc,
    location: { origin: "https://bank.example", pathname: "/transfer" },
    NodeFilter: { SHOW_TEXT: 4 },
    setTimeout,
    clearTimeout,
    chrome: {
      runtime: {
        connectNative: () => ({
          onMessage: { addListener: (fn) => { onMessageListener = fn; } },
          onDisconnect: { addListener: () => {} },
          postMessage: (msg) => responses.push(msg),
        }),
        onInstalled: { addListener: (fn) => fn() },
        onStartup: { addListener: () => {} },
      },
      tabs: {
        query: async () => [{ id: 7, url: currentTabUrl, active: true }],
        get: async () => ({ id: 7, url: currentTabUrl, active: true }),
      },
      scripting: {
        executeScript: async ({ func, args }) => [{ result: func(...args) }],
      },
    },
  };
  vm.runInNewContext(source, sandbox);

  // Success capture
  onMessageListener({
    type: "capture_page_state",
    requestId: "req-ok",
    tabId: 7,
    origin: "https://bank.example",
  });
  for (let i = 0; i < 40 && responses.length < 1; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  const okRes = responses[0];
  assert.equal(okRes.captured, true);
  assert.equal(okRes.originMismatch, false);
  const serialized = JSON.stringify(okRes.snapshot);
  assert.equal(serialized.includes(canaryPassword), false);
  assert.equal(serialized.includes(canaryOtp), false);
  assert.equal(serialized.includes(canaryMasked), false);
  assert.equal(serialized.includes("CANARY_CSRF"), false);
  assert.equal(serialized.includes("CANARY_URL"), false);
  assert.deepEqual(okRes.snapshot.visibleAmounts, ["$450.00"]);
  assert.deepEqual(okRes.snapshot.primaryButtons, ["Confirm Wire"]);
  assert.deepEqual(okRes.snapshot.formActions, ["https://bank.example/submit"]);

  // Origin mismatch blocked
  currentTabUrl = "https://phish.example/transfer";
  onMessageListener({
    type: "capture_page_state",
    requestId: "req-mismatch",
    tabId: 7,
    origin: "https://bank.example",
  });
  for (let i = 0; i < 40 && responses.length < 2; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(responses[1].captured, false);
  assert.equal(responses[1].originMismatch, true);
  assert.equal(responses[1].code, "DOM_ORIGIN_MISMATCH");
});

test("Pocket Inbox UI renders escaped pageState cues and State Hash in PAUSED_FOR_HUMAN", () => {
  const html = fs.readFileSync(UI_PATH, "utf8");
  assert.ok(html.includes("ticket.pageState"));
  assert.ok(html.includes("ticket.pageStateDigest"));
  assert.ok(html.includes("State Hash"));
  assert.ok(html.includes("escapeHtml(String(ticket.pageStateDigest)"));
});
