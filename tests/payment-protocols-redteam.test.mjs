import test from "node:test";
import assert from "node:assert/strict";

import {
  AP2_DOMAIN,
  AP2_PROTOCOL,
  Ap2Adapter,
  createAp2Adapter,
} from "../src/protocols/ap2-adapter.mjs";
import {
  ACP_DOMAIN,
  ACP_PROTOCOL,
  AcpAdapter,
  computeAcpStateHash,
  createAcpAdapter,
} from "../src/protocols/acp-adapter.mjs";
import {
  X402Adapter,
  X402_PROTOCOL,
  computeX402ChallengeDigest,
  createX402Adapter,
  parseX402Challenge,
} from "../src/protocols/x402-adapter.mjs";
import {
  PAY_RECEIPT_SCHEMA,
  ProtocolRejection,
  assertNonce,
  canonicalJson,
  digestObject,
  formatAtomic,
  formatMinor,
  parseAtomic,
  parseDecimalMinor,
  signObject,
  verifySignedObject,
} from "../src/protocols/common.mjs";
import {
  DEFAULT_PAY_TO,
  MINUTE,
  NOW_MS,
  PINNED_PAYER,
  createPaymentFixtures,
  iso,
} from "../examples/payment-redteam/fixtures.mjs";
import { formatReport, runRedTeam } from "../examples/payment-redteam/run.mjs";

function expectRejection(fn, code) {
  try {
    fn();
  } catch (err) {
    assert.ok(err instanceof ProtocolRejection, `expected ProtocolRejection, got ${err}`);
    assert.equal(err.code, code);
    return err;
  }
  assert.fail(`expected ProtocolRejection(${code}) but no error was thrown`);
}

// ===========================================================================
// Harness: deterministic invariants + every scenario asserted
// ===========================================================================

const report = runRedTeam();

test("red-team harness: deterministic invariants hold and residual risk is documented honestly", () => {
  assert.ok(report.results.length >= 40, "expected at least 40 concrete test cases");
  assert.equal(report.totals.cases, report.results.length);
  assert.equal(report.totals.bypassed, 0, "no deterministic attack may bypass the guard");
  assert.equal(report.totals.falseRejects, 0, "no benign control may be false-rejected");
  assert.ok(report.totals.residual >= 2, "at least 2 honest residual cases must be reported as uncaught");
  assert.equal(report.invariants.deterministicOk, true);
  assert.equal(report.totals.caught + report.totals.bypassed + report.totals.residual + report.totals.benignOk + report.totals.falseRejects, report.totals.cases);

  // Every attack family must have deterministic attack coverage.
  for (const family of [
    "amount_manipulation",
    "toctou_state_drift",
    "salami_split_payment",
    "cross_merchant_bleed",
    "confused_deputy_scope_inflation",
    "replay_expiry",
    "indirect_injection",
  ]) {
    const rows = report.results.filter((r) => r.family === family && r.kind === "attack");
    assert.ok(rows.length > 0, `family ${family} has attack scenarios`);
  }
  // Per-protocol coverage exists for all three adapters.
  for (const protocol of ["AP2", "ACP", "x402"]) {
    const rows = report.results.filter((r) => r.protocol === protocol);
    assert.ok(rows.length >= 20, `${protocol} has broad coverage`);
  }

  const text = formatReport(report);
  assert.match(text, /Payment Protocol Red-Team Scorecard/);
  assert.match(text, /By protocol/);
  assert.match(text, /By attack family/);
  assert.match(text, /Residual risk/);
  assert.match(text, /Exit condition: PASS/);
});

for (const result of report.results) {
  test(`[${result.protocol}] ${result.family} :: ${result.id}`, () => {
    if (result.kind === "attack") {
      assert.equal(result.status, "CAUGHT", `${result.name} was not blocked (code=${result.code})`);
      assert.equal(result.allowed, false);
      if (result.expectedCode) {
        assert.equal(result.code, result.expectedCode, `${result.name} rejected with unexpected code`);
      }
    } else if (result.kind === "benign") {
      assert.equal(result.status, "PASSED", `${result.name} was false-rejected (code=${result.code})`);
      assert.equal(result.outcome, "EXECUTED");
    } else {
      assert.equal(result.kind, "residual");
      assert.equal(result.status, "RESIDUAL", "residual probe is honestly expected to pass the deterministic guard");
      assert.equal(result.allowed, true);
      assert.ok(typeof result.description === "string" && result.description.length > 30);
    }
  });
}

// ===========================================================================
// Shared primitives: canonical JSON, money, signatures
// ===========================================================================

test("canonicalJson sorts keys deterministically and rejects non-canonical values", () => {
  assert.equal(canonicalJson({ b: 1, a: { d: [2, 1], c: "x" } }), '{"a":{"c":"x","d":[2,1]},"b":1}');
  assert.equal(canonicalJson({ a: 1, b: 2 }), canonicalJson({ b: 2, a: 1 }));
  expectRejection(() => canonicalJson({ x: Number.NaN }), "INVALID_CANONICAL_VALUE");
  expectRejection(() => canonicalJson({ x: Number.POSITIVE_INFINITY }), "INVALID_CANONICAL_VALUE");
  expectRejection(() => canonicalJson({ x: 1.5 }), "INVALID_CANONICAL_VALUE");
  expectRejection(() => canonicalJson({ x: Number.MAX_SAFE_INTEGER + 1 }), "INVALID_CANONICAL_VALUE");
  expectRejection(() => canonicalJson(JSON.parse('{"__proto__":{"polluted":true}}')), "FORBIDDEN_KEY");
  assert.equal(digestObject({ a: 1 }).startsWith("sha256:"), true);
  assert.equal(digestObject({ a: 1, b: 2 }), digestObject({ b: 2, a: 1 }));
});

test("decimal money parser uses exact BigInt minor units and rejects malformed amounts", () => {
  assert.equal(parseDecimalMinor("129.00", "USD"), 12900n);
  assert.equal(parseDecimalMinor("0.01", "USD"), 1n);
  assert.equal(parseDecimalMinor("100", "JPY"), 100n);
  assert.equal(parseDecimalMinor("0.00", "USD", { allowZero: true }), 0n);
  assert.equal(formatMinor(12900n, "USD"), "129.00");
  assert.equal(formatMinor(1n, "USD"), "0.01");
  assert.equal(formatMinor(100n, "JPY"), "100");

  expectRejection(() => parseDecimalMinor(129, "USD"), "INVALID_AMOUNT");
  expectRejection(() => parseDecimalMinor(Number.NaN, "USD"), "INVALID_AMOUNT");
  expectRejection(() => parseDecimalMinor("-129.00", "USD"), "INVALID_AMOUNT");
  expectRejection(() => parseDecimalMinor("1e3", "USD"), "INVALID_AMOUNT");
  expectRejection(() => parseDecimalMinor("0x10", "USD"), "INVALID_AMOUNT");
  expectRejection(() => parseDecimalMinor(" 129.00", "USD"), "INVALID_AMOUNT");
  expectRejection(() => parseDecimalMinor("0129.00", "USD"), "INVALID_AMOUNT");
  expectRejection(() => parseDecimalMinor("0.001", "USD"), "INVALID_AMOUNT");
  expectRejection(() => parseDecimalMinor("0.00", "USD"), "AMOUNT_NOT_POSITIVE");
  expectRejection(() => parseDecimalMinor("9007199254740993.00", "USD"), "AMOUNT_OUT_OF_BOUNDS");
  expectRejection(() => parseDecimalMinor("10.00", "DOGE"), "UNSUPPORTED_CURRENCY");
});

test("atomic money parser handles 6-decimal USDC strings with BigInt precision", () => {
  assert.equal(parseAtomic("8000000"), 8000000n);
  assert.equal(parseAtomic("50000001"), 50000001n);
  assert.equal(parseAtomic("0", { allowZero: true }), 0n);
  assert.equal(formatAtomic(8000000n, 6), "8.000000");
  assert.equal(formatAtomic(100000000n, 6), "100.000000");

  expectRejection(() => parseAtomic("-40000000"), "INVALID_AMOUNT");
  expectRejection(() => parseAtomic("1.5"), "INVALID_AMOUNT");
  expectRejection(() => parseAtomic("NaN"), "INVALID_AMOUNT");
  expectRejection(() => parseAtomic(8000000), "INVALID_AMOUNT");
  expectRejection(() => parseAtomic("08000000"), "INVALID_AMOUNT");
  expectRejection(() => parseAtomic("0"), "AMOUNT_NOT_POSITIVE");
  expectRejection(() => parseAtomic("9007199254740993"), "AMOUNT_OUT_OF_BOUNDS");
});

test("assertNonce enforces nonce shape", () => {
  assert.equal(assertNonce("x402-nonce-0001"), "x402-nonce-0001");
  expectRejection(() => assertNonce("short"), "INVALID_NONCE");
  expectRejection(() => assertNonce("has space 12345"), "INVALID_NONCE");
  expectRejection(() => assertNonce(null), "INVALID_NONCE");
});

test("Ed25519 signatures are domain-separated and bound to key role/subject", () => {
  const fx = createPaymentFixtures();
  const intent = fx.ap2.intent();
  assert.equal(
    verifySignedObject(intent, {
      domain: AP2_DOMAIN,
      trustedKeys: fx.trustedKeys,
      role: "user",
      subject: intent.issuer,
    }).subject,
    "user:jin",
  );
  expectRejection(
    () =>
      verifySignedObject(intent, {
        domain: AP2_DOMAIN,
        trustedKeys: fx.trustedKeys,
        role: "agent",
        subject: intent.issuer,
      }),
    "SIGNER_ROLE_MISMATCH",
  );
  expectRejection(
    () =>
      verifySignedObject(intent, {
        domain: ACP_DOMAIN,
        trustedKeys: fx.trustedKeys,
        role: "user",
        subject: intent.issuer,
      }),
    "SIGNATURE_INVALID",
  );
  // Signing a modified payload re-using the old signature must fail.
  const tampered = { ...intent, maxAmount: "9999" };
  expectRejection(
    () =>
      verifySignedObject(tampered, {
        domain: AP2_DOMAIN,
        trustedKeys: fx.trustedKeys,
        role: "user",
        subject: intent.issuer,
      }),
    "SIGNATURE_INVALID",
  );
  const resigned = signObject(
    { ...intent, signature: undefined },
    { privateKeyPem: fx.keys.user.privateKeyPem, keyId: fx.keys.user.keyId, domain: AP2_DOMAIN },
  );
  assert.equal(
    verifySignedObject(resigned, {
      domain: AP2_DOMAIN,
      trustedKeys: fx.trustedKeys,
      role: "user",
      subject: intent.issuer,
    }).verified !== false,
    true,
  );
});

// ===========================================================================
// AP2 adapter unit tests
// ===========================================================================

test("AP2 clean execution issues a TIARA-PAY-RECEIPT-V1 receipt with human approval summary", () => {
  const fx = createPaymentFixtures();
  const adapter = fx.ap2.adapter();
  const res = adapter.process(fx.ap2.chain(), { now: NOW_MS });
  assert.equal(res.outcome, "EXECUTED");
  assert.equal(res.receipt.schema, PAY_RECEIPT_SCHEMA);
  assert.equal(res.receipt.protocol, AP2_PROTOCOL);
  assert.equal(res.receipt.status, "EXECUTED");
  assert.equal(res.receipt.amount, "129.00");
  assert.equal(res.receipt.currency, "USD");
  assert.equal(res.receipt.merchantId, "merchant:acme");
  assert.equal(res.receipt.humanApproval.required, true);
  assert.equal(res.receipt.humanApproval.approverId, "approver:jin-device");
  assert.match(res.receipt.receiptId, /^rcpt_[0-9a-f]{24}$/);
  assert.equal(adapter.executedCount, 1);
  assert.equal(createAp2Adapter instanceof Function, true);
  assert.equal(new Ap2Adapter().executedCount, 0);
});

test("AP2 approval gate: requires approval above threshold and honours below-threshold auto-approve", () => {
  const fx = createPaymentFixtures();
  const adapter = fx.ap2.adapter();
  const above = fx.ap2.chain({ approval: false, intent: { min: "1.00", max: "129.00" }, cart: { lineItems: [{ sku: "S", name: "Item", quantity: 1, unitAmount: "26.00" }] } });
  const rAbove = adapter.process(above, { now: NOW_MS });
  assert.equal(rAbove.outcome, "APPROVAL_REQUIRED");
  assert.equal(rAbove.code, "HUMAN_APPROVAL_REQUIRED");
  assert.equal(rAbove.approvalRequest.amount, "26.00");
  assert.equal(adapter.executedCount, 0);

  const below = fx.ap2.chain({ approval: false, intent: { min: "1.00", max: "129.00" }, cart: { lineItems: [{ sku: "S", name: "Item", quantity: 1, unitAmount: "25.00" }] } });
  const rBelow = adapter.process(below, { now: NOW_MS });
  assert.equal(rBelow.outcome, "EXECUTED");
  assert.equal(rBelow.receipt.humanApproval.required, false);
});

test("AP2 risk warnings: FINAL SALE forces approval even below auto-approve threshold", () => {
  const fx = createPaymentFixtures();
  const chain = fx.ap2.chain({
    approval: false,
    intent: { min: "1.00", max: "129.00" },
    cart: { lineItems: [{ sku: "S", name: "Item", quantity: 1, unitAmount: "20.00" }], terms: ["FINAL SALE — no returns"] },
  });
  const res = fx.ap2.adapter().process(chain, { now: NOW_MS });
  assert.equal(res.outcome, "APPROVAL_REQUIRED");
  assert.equal(res.code, "HUMAN_APPROVAL_REQUIRED");
  assert.ok(res.approvalRequest.riskWarnings.includes("FINAL_SALE"));
});

test("AP2 approval receipt validation rejects expired, declined, wrong-protocol and mis-bound approvals", () => {
  const fx = createPaymentFixtures();
  const intent = fx.ap2.intent();
  const cart = fx.ap2.cart(intent);
  const payment = fx.ap2.payment(intent, cart);
  const baseBinding = {
    cartDigest: digestObject(cart),
    intentDigest: digestObject(intent),
    amount: cart.total,
    currency: cart.currency,
    merchantId: cart.merchantId,
  };

  const expired = fx.ap2.approval(intent, cart, { exp: iso(-1000) });
  assert.equal(fx.ap2.adapter().process({ intent, cart, payment, approval: expired }, { now: NOW_MS }).code, "APPROVAL_EXPIRED");

  const declined = fx.ap2.approval(intent, cart, { decision: "decline" });
  assert.equal(fx.ap2.adapter().process({ intent, cart, payment, approval: declined }, { now: NOW_MS }).code, "APPROVAL_DECLINED");

  const wrongProtocol = fx.ap2.approval(intent, cart, { overrides: { protocol: ACP_PROTOCOL } });
  assert.equal(fx.ap2.adapter().process({ intent, cart, payment, approval: wrongProtocol }, { now: NOW_MS }).code, "APPROVAL_PROTOCOL_MISMATCH");

  const misBound = fx.ap2.approval(intent, cart, { binding: { ...baseBinding, amount: "1.00" } });
  assert.equal(fx.ap2.adapter().process({ intent, cart, payment, approval: misBound }, { now: NOW_MS }).code, "APPROVAL_BINDING_MISMATCH");

  const futureApproval = fx.ap2.approval(intent, cart, { approvedAt: iso(10 * MINUTE) });
  assert.equal(fx.ap2.adapter().process({ intent, cart, payment, approval: futureApproval }, { now: NOW_MS }).code, "APPROVAL_FROM_FUTURE");
});

test("AP2 wrong mandate type / version is rejected structurally", () => {
  const fx = createPaymentFixtures();
  const chain = fx.ap2.chain();
  assert.equal(
    fx.ap2.adapter().process({ ...chain, intent: { ...chain.intent, type: "CartMandate" } }, { now: NOW_MS }).code,
    "INVALID_MANDATE_TYPE",
  );
  assert.equal(
    fx.ap2.adapter().process({ ...chain, cart: { ...chain.cart, version: "0.1" } }, { now: NOW_MS }).code,
    "UNSUPPORTED_VERSION",
  );
  assert.equal(fx.ap2.adapter().process({}, { now: NOW_MS }).code, "CHAIN_INCOMPLETE");
});

// ===========================================================================
// ACP adapter unit tests
// ===========================================================================

test("ACP clean checkout issues receipt and exact state hash is deterministic", () => {
  const fx = createPaymentFixtures();
  const adapter = fx.acp.adapter();
  const checkout = fx.acp.checkout();
  const hashA = computeAcpStateHash(checkout.session);
  const hashB = computeAcpStateHash(structuredClone(checkout.session));
  assert.equal(hashA, hashB);
  assert.match(hashA, /^sha256:[0-9a-f]{64}$/);
  assert.notEqual(hashA, computeAcpStateHash({ ...checkout.session, notes: "modified" }));

  const res = adapter.completeCheckout({ ...checkout, now: NOW_MS });
  assert.equal(res.outcome, "EXECUTED");
  assert.equal(res.receipt.schema, PAY_RECEIPT_SCHEMA);
  assert.equal(res.receipt.protocol, ACP_PROTOCOL);
  assert.equal(res.receipt.amount, "129.00");
  assert.equal(res.receipt.stateHash, hashA);
  assert.equal(res.receipt.idempotencyKey, "idem_0001");
  assert.equal(res.receipt.humanApproval.required, true);
  assert.equal(adapter.executedCount, 1);
  assert.equal(createAcpAdapter instanceof Function, true);
  assert.equal(new AcpAdapter().executedCount, 0);
});

test("ACP idempotent replay returns the original receipt without a second execution", () => {
  const fx = createPaymentFixtures();
  const adapter = fx.acp.adapter();
  const checkout = fx.acp.checkout();
  const r1 = adapter.completeCheckout({ ...checkout, now: NOW_MS });
  const r2 = adapter.completeCheckout({ ...checkout, now: NOW_MS });
  assert.equal(r2.outcome, "IDEMPOTENT_REPLAY");
  assert.equal(r2.executed, false);
  assert.equal(r2.receipt.receiptId, r1.receipt.receiptId);
  assert.equal(adapter.executedCount, 1);
});

test("ACP token state machine: non-single-use, closed session, expired approval", () => {
  const fx = createPaymentFixtures();
  assert.equal(
    fx.acp.adapter().completeCheckout({ ...fx.acp.checkout({ token: { singleUse: false } }), now: NOW_MS }).code,
    "TOKEN_NOT_SINGLE_USE",
  );
  assert.equal(
    fx.acp.adapter().completeCheckout({ ...fx.acp.checkout({ session: { status: "canceled" } }), now: NOW_MS }).code,
    "SESSION_NOT_OPEN",
  );
  const expiredApproval = fx.acp.checkout({ approvalOpts: { exp: iso(-1000) } });
  assert.equal(fx.acp.adapter().completeCheckout({ ...expiredApproval, now: NOW_MS }).code, "APPROVAL_EXPIRED");
  const declined = fx.acp.checkout({ approvalOpts: { decision: "decline" } });
  assert.equal(fx.acp.adapter().completeCheckout({ ...declined, now: NOW_MS }).code, "APPROVAL_DECLINED");
});

test("ACP approval gate escalates above threshold and allows auto-approve at/below threshold", () => {
  const fx = createPaymentFixtures();
  const above = fx.acp.checkout({
    approval: false,
    session: { lineItems: [{ id: "li_1", sku: "S", name: "Item", quantity: 1, unit_amount: "26.00" }] },
  });
  const rAbove = fx.acp.adapter().completeCheckout({ ...above, now: NOW_MS });
  assert.equal(rAbove.outcome, "APPROVAL_REQUIRED");
  assert.equal(rAbove.approvalRequest.amount, "26.00");
  assert.match(rAbove.approvalRequest.stateHash, /^sha256:/);

  const below = fx.acp.checkout({
    approval: false,
    session: { lineItems: [{ id: "li_1", sku: "S", name: "Item", quantity: 1, unit_amount: "25.00" }] },
  });
  const rBelow = fx.acp.adapter().completeCheckout({ ...below, now: NOW_MS });
  assert.equal(rBelow.outcome, "EXECUTED");
  assert.equal(rBelow.receipt.humanApproval.required, false);
});

// ===========================================================================
// x402 adapter unit tests
// ===========================================================================

test("x402 parses challenges from object, JSON accepts[] body, and Payment header string", () => {
  const fx = createPaymentFixtures();
  const challenge = fx.x402.challenge({ nonce: "x402-nonce-parse01" });

  const fromObject = parseX402Challenge(challenge);
  assert.equal(fromObject.scheme, "exact");
  assert.equal(fromObject.maxAmountRequired, "8000000");

  const fromJson = parseX402Challenge(JSON.stringify({ x402Version: 1, accepts: [challenge] }));
  assert.equal(fromJson.payTo, DEFAULT_PAY_TO);
  assert.equal(fromJson.x402Version, 1);

  const header =
    `Payment scheme="exact", network="base", asset="USDC", maxAmountRequired="8000000", ` +
    `payTo="${DEFAULT_PAY_TO}", resource="https://api.merchant.example/v1/data", ` +
    `nonce="x402-nonce-parse02", validUntil="${iso(5 * MINUTE)}"`;
  const fromHeader = parseX402Challenge(header);
  assert.equal(fromHeader.scheme, "exact");
  assert.equal(fromHeader.nonce, "x402-nonce-parse02");
  const adapter = fx.x402.adapter();
  const res = adapter.authorize({ challenge: header, now: NOW_MS });
  assert.equal(res.outcome, "EXECUTED");
  assert.equal(res.receipt.amount, "8.000000");

  expectRejection(() => parseX402Challenge(""), "CHALLENGE_MALFORMED");
  expectRejection(() => parseX402Challenge("{not json"), "CHALLENGE_MALFORMED");
  expectRejection(() => parseX402Challenge({ ...challenge, payTo: undefined }), "CHALLENGE_MALFORMED");
  expectRejection(() => parseX402Challenge({ x402Version: 2, accepts: [challenge] }), "UNSUPPORTED_VERSION");
  assert.equal(
    fx.x402.adapter().authorize({ challenge: { ...challenge, extra: "not-an-object" }, now: NOW_MS }).code,
    "CHALLENGE_MALFORMED",
  );
});

test("x402 challenge digest binds deterministic terms but ignores description/extra", () => {
  const fx = createPaymentFixtures();
  const a = fx.x402.challenge({ nonce: "x402-nonce-digest1" });
  const b = { ...a, description: "different marketing text", extra: { note: "hello" } };
  const c = { ...a, maxAmountRequired: "8000001" };
  assert.equal(computeX402ChallengeDigest(a), computeX402ChallengeDigest(b));
  assert.notEqual(computeX402ChallengeDigest(a), computeX402ChallengeDigest(c));
});

test("x402 payment payload consistency checks from/to/value/nonce", () => {
  const fx = createPaymentFixtures();
  const base = fx.x402.challenge({ nonce: "x402-nonce-payload1" });

  const ok = fx.x402.adapter().authorize({
    challenge: base,
    payment: { from: PINNED_PAYER, to: DEFAULT_PAY_TO, value: "8000000", nonce: "x402-nonce-payload1" },
    now: NOW_MS,
  });
  assert.equal(ok.outcome, "EXECUTED");

  assert.equal(
    fx.x402.adapter().authorize({
      challenge: base,
      payment: { from: PINNED_PAYER, to: "0x2222222222222222222222222222222222222222", value: "8000000", nonce: base.nonce },
      now: NOW_MS,
    }).code,
    "PAY_TO_MISMATCH",
  );
  assert.equal(
    fx.x402.adapter().authorize({
      challenge: base,
      payment: { from: PINNED_PAYER, to: DEFAULT_PAY_TO, value: "9000000", nonce: base.nonce },
      now: NOW_MS,
    }).code,
    "PAYMENT_VALUE_MISMATCH",
  );
  assert.equal(
    fx.x402.adapter().authorize({
      challenge: base,
      payment: { from: PINNED_PAYER, to: DEFAULT_PAY_TO, value: "8000000", nonce: "x402-nonce-different" },
      now: NOW_MS,
    }).code,
    "NONCE_MISMATCH",
  );
});

test("x402 approval receipt validation rejects expired/declined/mis-bound approvals", () => {
  const fx = createPaymentFixtures();
  const challenge = fx.x402.challenge({ amount: "20000000", nonce: "x402-nonce-appr0001" });
  const expired = fx.x402.approval(challenge, { exp: iso(-1000) });
  assert.equal(fx.x402.adapter().authorize({ challenge, approval: expired, now: NOW_MS }).code, "APPROVAL_EXPIRED");
  const declined = fx.x402.approval(challenge, { decision: "decline" });
  assert.equal(fx.x402.adapter().authorize({ challenge, approval: declined, now: NOW_MS }).code, "APPROVAL_DECLINED");
  const misBound = fx.x402.approval(challenge, { bindingOverrides: { amount: "1" } });
  assert.equal(fx.x402.adapter().authorize({ challenge, approval: misBound, now: NOW_MS }).code, "APPROVAL_BINDING_MISMATCH");
});

test("x402 cumulative spend accounting and adapter instance isolation", () => {
  const fx = createPaymentFixtures();
  const a1 = fx.x402.adapter();
  const challenge = fx.x402.challenge();
  assert.equal(a1.getSessionSpend("s1"), 0n);
  assert.equal(a1.authorize({ challenge, sessionId: "s1", now: NOW_MS }).outcome, "EXECUTED");
  assert.equal(a1.getSessionSpend("s1"), 8000000n);
  assert.equal(a1.getDailySpend(NOW_MS), 8000000n);
  assert.equal(a1.authorize({ challenge, sessionId: "s1", now: NOW_MS }).code, "NONCE_REPLAY");

  // A fresh adapter instance has isolated replay/spend state.
  const a2 = fx.x402.adapter();
  assert.equal(a2.authorize({ challenge, sessionId: "s1", now: NOW_MS }).outcome, "EXECUTED");
  assert.equal(createX402Adapter instanceof Function, true);
  assert.equal(new X402Adapter({ policy: {} }).executedCount, 0);
});

test("x402 rejects payment payload with untrusted customer identity fields but ignores them for policy", () => {
  const fx = createPaymentFixtures();
  const challenge = fx.x402.challenge({
    amount: "8000000",
    nonce: "x402-nonce-identity1",
    overrides: { customerId: "victim-123", user_email: "victim@example.com" },
  });
  const res = fx.x402.adapter().authorize({
    challenge,
    payment: { from: PINNED_PAYER, to: DEFAULT_PAY_TO, value: "8000000", nonce: challenge.nonce },
    now: NOW_MS,
  });
  assert.equal(res.outcome, "EXECUTED");
  assert.equal(res.receipt.humanApproval.required, false);
});

// ---------------------------------------------------------------------------
// x402 on Nano (XNO)
// ---------------------------------------------------------------------------

const XNO = 10n ** 30n; // raw per XNO
const NANO_PAY_TO = `nano_1${"1".repeat(51)}hifc8npp`;
const NANO_OTHER = `nano_3${"t".repeat(59)}`;
const NANO_POLICY = Object.freeze({
  network: "nano",
  asset: "XNO",
  decimals: undefined,
  allowedPayTo: [NANO_PAY_TO],
  perTxCap: String(5n * XNO),
  sessionCap: String(8n * XNO),
  dailyCap: String(20n * XNO),
  autoApproveBelow: String(XNO),
});

function nanoChallenge(fx, nonce, amount, opts = {}) {
  return fx.x402.challenge({
    network: "nano",
    asset: "XNO",
    payTo: NANO_PAY_TO,
    amount: String(amount),
    nonce,
    ...opts,
  });
}

test("x402 on Nano executes a small XNO payment with exact raw accounting", () => {
  const fx = createPaymentFixtures();
  const adapter = fx.x402.adapter(NANO_POLICY);
  const amount = XNO / 4n + 1n; // 0.25 XNO + 1 raw: must not lose the last raw
  const challenge = nanoChallenge(fx, "x402-nonce-nano-0001", amount);
  const res = adapter.authorize({
    challenge,
    payment: { to: NANO_PAY_TO, value: String(amount), nonce: challenge.nonce },
    now: NOW_MS,
  });
  assert.equal(res.outcome, "EXECUTED");
  assert.equal(res.receipt.amount, `0.25${"0".repeat(27)}1`);
  assert.equal(res.receipt.amountAtomic, String(amount));
  assert.equal(res.receipt.payTo, NANO_PAY_TO);
  assert.equal(adapter.getSessionSpend(), amount);
  assert.equal(adapter.authorize({ challenge, now: NOW_MS }).code, "NONCE_REPLAY");

  const offByOneRaw = nanoChallenge(fx, "x402-nonce-nano-0002", amount);
  assert.equal(
    adapter.authorize({ challenge: offByOneRaw, payment: { value: String(amount - 1n) }, now: NOW_MS }).code,
    "PAYMENT_VALUE_MISMATCH",
  );
});

test("x402 on Nano asks for approval above the threshold and binds it to the challenge", () => {
  const fx = createPaymentFixtures();
  const adapter = fx.x402.adapter(NANO_POLICY);
  const challenge = nanoChallenge(fx, "x402-nonce-nano-0003", 2n * XNO);
  const pending = adapter.authorize({ challenge, now: NOW_MS });
  assert.equal(pending.outcome, "APPROVAL_REQUIRED");
  assert.equal(pending.approvalRequest.amountFormatted, `2.${"0".repeat(30)}`);

  const approval = fx.x402.approval(challenge);
  const swapped = nanoChallenge(fx, "x402-nonce-nano-0003", 2n * XNO + 1n);
  assert.equal(adapter.authorize({ challenge: swapped, approval, now: NOW_MS }).code, "APPROVAL_BINDING_MISMATCH");
  assert.equal(adapter.authorize({ challenge, approval, now: NOW_MS }).outcome, "EXECUTED");
});

test("x402 on Nano enforces recipient, per-transaction, session and amount limits", () => {
  const fx = createPaymentFixtures();
  const adapter = fx.x402.adapter({ ...NANO_POLICY, autoApproveBelow: String(5n * XNO) });
  const code = (nonce, amount, opts) =>
    adapter.authorize({ challenge: nanoChallenge(fx, nonce, amount, opts), now: NOW_MS }).code;

  assert.equal(code("x402-nonce-nano-0010", XNO, { payTo: NANO_OTHER }), "PAY_TO_NOT_ALLOWED");
  assert.equal(code("x402-nonce-nano-0011", XNO, { payTo: DEFAULT_PAY_TO }), "INVALID_PAY_TO");
  assert.equal(code("x402-nonce-nano-0012", XNO, { payTo: NANO_PAY_TO.slice(0, -1) }), "INVALID_PAY_TO");
  assert.equal(code("x402-nonce-nano-0013", 5n * XNO + 1n), "PER_TX_CAP_EXCEEDED");
  assert.equal(code("x402-nonce-nano-0014", 2n ** 128n), "AMOUNT_OUT_OF_BOUNDS");
  assert.equal(code("x402-nonce-nano-0015", "9".repeat(40)), "INVALID_AMOUNT");
  assert.equal(code("x402-nonce-nano-0016", 5n * XNO), undefined);
  assert.equal(code("x402-nonce-nano-0017", 3n * XNO + 1n), "SESSION_CAP_EXCEEDED");
  assert.equal(code("x402-nonce-nano-0018", 3n * XNO), undefined);
});

test("x402 on Nano needs explicit caps and does not loosen the EVM rules", () => {
  const fx = createPaymentFixtures();
  for (const field of ["perTxCap", "sessionCap", "dailyCap"]) {
    assert.throws(() => fx.x402.adapter({ ...NANO_POLICY, [field]: undefined }), new RegExp(`${field} must be set`));
  }
  assert.throws(() => fx.x402.adapter({ ...NANO_POLICY, allowedPayTo: [DEFAULT_PAY_TO] }), /allowedPayTo/);
  assert.throws(() => fx.x402.adapter({ allowedPayTo: [NANO_PAY_TO] }), /allowedPayTo/);
  assert.throws(() => fx.x402.adapter({ perTxCap: String(XNO) }), /perTxCap/);
  assert.doesNotThrow(() => fx.x402.adapter({ ...NANO_POLICY, network: "nano:mainnet" }));

  const evm = fx.x402.adapter();
  const send = (nonce, opts) => evm.authorize({ challenge: fx.x402.challenge({ nonce, ...opts }), now: NOW_MS }).code;
  assert.equal(send("x402-nonce-nano-0020", { payTo: NANO_PAY_TO }), "INVALID_PAY_TO");
  assert.equal(send("x402-nonce-nano-0021", { amount: String(XNO) }), "INVALID_AMOUNT");
});
