import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { HandoffQueue } from "../src/core/handoff-queue.mjs";
import {
  POLICY_PRESETS,
  evaluateApprovalPolicy,
  parsePolicyObject,
} from "../src/core/policy.mjs";
import { SpendingLedger } from "../src/core/spending-ledger.mjs";
import { ChromeCdpNode, SimulatorNode } from "../src/nodes/index.mjs";
import { BlindOtpVault } from "../src/vault/index.mjs";

function makeQueue(policy, spendingLedger) {
  return new HandoffQueue({
    vault: new BlindOtpVault(),
    simulatorNode: new SimulatorNode(),
    chromeCdpNode: new ChromeCdpNode({ cdpUrl: "http://127.0.0.1:19229" }),
    policy,
    spendingLedger,
    frameIntervalMs: 0,
  });
}

test("#72: Concurrent pending approvals cannot exceed rolling daily_cap and release frees capacity", async () => {
  const policy = parsePolicyObject({
    spending_caps: {
      per_action_cap: 300,
      daily_cap: 500,
      probation_cap: 500,
      window_hours: 24,
    },
  });
  const ledger = new SpendingLedger({ filePath: null });
  const queue = makeQueue(policy, ledger);

  const t1 = await queue.requestApproval({
    action: "checkout",
    summary: "Order #1 ($200)",
    origin: "https://shop.example.com",
    boundParams: { amount: 200, merchant_id: "shop-a" },
  });
  const t2 = await queue.requestApproval({
    action: "checkout",
    summary: "Order #2 ($200)",
    origin: "https://shop.example.com",
    boundParams: { amount: 200, merchant_id: "shop-a" },
  });
  assert.equal(ledger.getRollingSpend().pending, 400);

  // 3rd concurrent $200 request would reach $600 > daily_cap $500 -> blocked!
  await assert.rejects(
    () =>
      queue.requestApproval({
        action: "checkout",
        summary: "Order #3 ($200)",
        origin: "https://shop.example.com",
        boundParams: { amount: 200, merchant_id: "shop-a" },
      }),
    (err) => err.code === "SPENDING_CAP_EXCEEDED" && err.statusCode === 403 && err.details.capType === "daily_cap",
  );

  // Rejecting t1 frees $200 pending capacity immediately
  queue.reject(t1.ticket.id, { note: "cancel duplicate" });
  assert.equal(ledger.getRollingSpend().pending, 200);

  const t3 = await queue.requestApproval({
    action: "checkout",
    summary: "Order #3 retry ($200)",
    origin: "https://shop.example.com",
    boundParams: { amount: 200, merchant_id: "shop-a" },
  });
  assert.equal(ledger.getRollingSpend().pending, 400);

  queue.killTicket(t2.ticket.id);
  queue.killTicket(t3.ticket.id);
  assert.equal(ledger.getRollingSpend().pending, 0);
});

test("#72: Two-layer merchant & risk-group caps and probation promotion/identity-change demotion", async () => {
  const policy = parsePolicyObject({
    spending_caps: {
      per_action_cap: 500,
      daily_cap: 1000,
      probation_cap: 100,
      probation_min_commits: 2,
      merchant_caps: { "acme-cloud": 250 },
      risk_group_caps: { cloud: 280 },
      origin_merchants: { "acme.example.com": "acme-cloud" },
      origin_risk_groups: {
        "acme.example.com": "cloud",
        "othercloud.example.com": "cloud",
      },
    },
  });
  const ledger = new SpendingLedger({ filePath: null, defaultProbationMinCommits: 2 });
  const queue = makeQueue(policy, ledger);

  // Merchant starts in probation (cap 100) -> $120 blocked
  await assert.rejects(
    () =>
      queue.requestApproval({
        action: "purchase",
        summary: "GPU credits $120",
        origin: "https://acme.example.com",
        boundParams: {
          amount: 120,
          merchant_id: "acme-cloud",
          merchant_fingerprint: "acct-v1",
          risk_group: "cloud",
        },
      }),
    (err) => err.code === "SPENDING_CAP_EXCEEDED" && err.details.capType === "probation_cap",
  );

  // Two $40 commits promote acme-cloud from probation -> trusted
  const c1 = await queue.requestApproval({
    action: "purchase",
    summary: "Top-up 1",
    origin: "https://acme.example.com",
    boundParams: {
      amount: 40,
      merchant_id: "acme-cloud",
      merchant_fingerprint: "acct-v1",
      risk_group: "cloud",
    },
  });
  ledger.commit({ ticketId: c1.ticket.id, probationMinCommits: 2 });
  const c2 = await queue.requestApproval({
    action: "purchase",
    summary: "Top-up 2",
    origin: "https://acme.example.com",
    boundParams: {
      amount: 40,
      merchant_id: "acme-cloud",
      merchant_fingerprint: "acct-v1",
      risk_group: "cloud",
    },
  });
  ledger.commit({ ticketId: c2.ticket.id, probationMinCommits: 2 });
  queue.killTicket(c1.ticket.id);
  queue.killTicket(c2.ticket.id);
  assert.equal(ledger.getMerchantState("acme-cloud").tier, "trusted");

  // Now trusted: $150 succeeds (80 + 150 = 230 <= merchant_cap 250)
  const trustedReq = await queue.requestApproval({
    action: "purchase",
    summary: "GPU credits $150",
    origin: "https://acme.example.com",
    boundParams: {
      amount: 150,
      merchant_id: "acme-cloud",
      merchant_fingerprint: "acct-v1",
      risk_group: "cloud",
    },
  });
  assert.equal(trustedReq.ticket.riskLevel, "high");

  // Exceeding merchant_cap (230 + 30 = 260 > 250) blocked
  await assert.rejects(
    () =>
      queue.requestApproval({
        action: "purchase",
        summary: "Extra $30",
        origin: "https://acme.example.com",
        boundParams: {
          amount: 30,
          merchant_id: "acme-cloud",
          merchant_fingerprint: "acct-v1",
          risk_group: "cloud",
        },
      }),
    (err) => err.code === "SPENDING_CAP_EXCEEDED" && err.details.capType === "merchant_cap:acme-cloud",
  );

  // Layer 2 risk-group cap: another merchant in "cloud" pushes 230 + 60 = 290 > 280 -> blocked
  await assert.rejects(
    () =>
      queue.requestApproval({
        action: "purchase",
        summary: "Other cloud $60",
        origin: "https://othercloud.example.com",
        boundParams: {
          amount: 60,
          merchant_id: "other-cloud",
          merchant_fingerprint: "acct-other",
          risk_group: "cloud",
        },
      }),
    (err) => err.code === "SPENDING_CAP_EXCEEDED" && err.details.capType === "risk_group_cap:cloud",
  );

  // Changing merchant_fingerprint resets tier back to probation & triggers critical re-verification
  queue.killTicket(trustedReq.ticket.id);
  const reverify = await queue.requestApproval({
    action: "purchase",
    summary: "Changed payout acct $15",
    origin: "https://acme.example.com",
    boundParams: {
      amount: 15,
      merchant_id: "acme-cloud",
      merchant_fingerprint: "acct-v2-changed",
      risk_group: "cloud",
    },
  });
  assert.equal(ledger.getMerchantState("acme-cloud").tier, "probation");
  assert.equal(reverify.ticket.riskLevel, "critical");
  assert.ok(reverify.ticket.policyRules.includes("merchant_identity_reverify"));
  queue.killTicket(reverify.ticket.id);
});

test("#72: Presets, cap-increase critical elevation, and ledger.jsonl mode 0600 persistence", () => {
  assert.ok(POLICY_PRESETS["narrow-money-delete"]);
  assert.ok(POLICY_PRESETS["strict-financial"]);

  const strict = parsePolicyObject({ preset: "strict-financial" });
  assert.equal(strict.strict_vault_bindings, true);
  assert.equal(strict.spending_caps.daily_cap, 500);

  const capDecision = evaluateApprovalPolicy(strict, {
    action: "increase_spending_cap",
    origin: "https://billing.example.com",
    riskLevel: "medium",
    boundParams: { new_limit: 5000 },
  });
  assert.equal(capDecision.effectiveRiskLevel, "critical");
  assert.ok(capDecision.matchedRules.includes("cap_increase:elevated_approval_required"));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "opentiara-ledger-"));
  try {
    const ledgerPath = path.join(tmpDir, "ledger.jsonl");
    const l1 = new SpendingLedger({ filePath: ledgerPath, defaultProbationMinCommits: 1 });
    l1.reserve({
      ticketId: "t-persist-1",
      merchantId: "vendor-x",
      merchantFingerprint: "fp-1",
      riskGroup: "saas",
      amount: 42.5,
      origin: "https://vendor.example.com",
    });
    l1.commit({ ticketId: "t-persist-1" });

    const mode = fs.statSync(ledgerPath).mode & 0o777;
    assert.equal(mode, 0o600);

    // Reload into a brand-new instance (simulating Hub restart)
    const l2 = new SpendingLedger({ filePath: ledgerPath });
    assert.equal(l2.getRollingSpend().committed, 42.5);
    assert.equal(l2.getMerchantState("vendor-x").tier, "trusted");
    assert.equal(l2.getMerchantState("vendor-x").fingerprint, "fp-1");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
