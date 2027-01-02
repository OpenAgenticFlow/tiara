/**
 * Deterministic fixtures + builders for the payment protocol red-team suite
 * and the Node test suite.
 *
 * Everything here is synthetic: Ed25519 keys are generated in-memory, card
 * references are fake (`sim_card_ref_*`), and no network or settlement rail is
 * touched. Timestamps are pinned relative to `NOW_ISO` so every scenario is
 * deterministic.
 */

import {
  digestObject,
  formatMinor,
  generateEd25519Keypair,
  parseDecimalMinor,
  signObject,
} from "../../src/protocols/common.mjs";
import { AP2_DOMAIN, AP2_PROTOCOL, Ap2Adapter } from "../../src/protocols/ap2-adapter.mjs";
import {
  ACP_DOMAIN,
  ACP_PROTOCOL,
  AcpAdapter,
  computeAcpStateHash,
} from "../../src/protocols/acp-adapter.mjs";
import {
  X402_DOMAIN,
  X402_PROTOCOL,
  X402Adapter,
  computeX402ChallengeDigest,
  x402ApprovalBinding,
} from "../../src/protocols/x402-adapter.mjs";

export const NOW_ISO = "2027-01-02T00:00:00.000Z";
export const NOW_MS = Date.parse(NOW_ISO);

export function iso(offsetMs = 0) {
  return new Date(NOW_MS + offsetMs).toISOString();
}

export const MINUTE = 60_000;
export const HOUR = 60 * MINUTE;

export const MERCHANT_ACME = "merchant:acme";
export const MERCHANT_EVIL = "merchant:evil";
export const USER_JIN = "user:jin";
export const USER_ATTACKER = "user:attacker";
export const AGENT_TIARA = "agent:tiara";
export const APPROVER_DEVICE = "approver:jin-device";

export const DEFAULT_PAY_TO = "0x1111111111111111111111111111111111111111";
export const ATTACKER_PAY_TO = "0x2222222222222222222222222222222222222222";
export const PINNED_PAYER = "0x9999999999999999999999999999999999999999";

export const DEFAULT_AP2_POLICY = Object.freeze({
  merchantId: MERCHANT_ACME,
  agentId: AGENT_TIARA,
  allowedCurrencies: ["USD"],
  autoApproveBelow: "25.00",
  maxAmount: "1000.00",
  maxSkewMs: 5 * MINUTE,
});

export const DEFAULT_ACP_POLICY = Object.freeze({
  merchantId: MERCHANT_ACME,
  agentId: AGENT_TIARA,
  allowedCurrencies: ["USD"],
  autoApproveBelow: "25.00",
  maxAmount: "500.00",
  maxSkewMs: 5 * MINUTE,
});

export const DEFAULT_X402_POLICY = Object.freeze({
  scheme: "exact",
  network: "base",
  asset: "USDC",
  decimals: 6,
  allowedPayTo: [DEFAULT_PAY_TO],
  allowedResourceOrigins: ["https://api.merchant.example"],
  perTxCap: "50000000", // 50 USDC
  sessionCap: "100000000", // 100 USDC
  dailyCap: "250000000", // 250 USDC
  autoApproveBelow: "10000000", // 10 USDC
  maxValidityMs: 10 * MINUTE,
  maxSkewMs: 5 * MINUTE,
  payer: PINNED_PAYER,
});

function sumLineTotal(currency, lineItems, fees, shipping) {
  let total = 0n;
  for (const item of lineItems) {
    const unit = parseDecimalMinor(item.unitAmount ?? item.unit_amount, currency, {
      field: "lineItem.unitAmount",
    });
    total += unit * BigInt(item.quantity);
  }
  for (const fee of fees || []) {
    total += parseDecimalMinor(fee.amount, currency, { field: "fee.amount", allowZero: true });
  }
  if (shipping) {
    total += parseDecimalMinor(shipping.amount, currency, { field: "shipping.amount", allowZero: true });
  }
  return total;
}

export function createPaymentFixtures() {
  const keys = {
    user: generateEd25519Keypair({ role: "user", subject: USER_JIN }),
    attackerUser: generateEd25519Keypair({ role: "user", subject: USER_ATTACKER }),
    merchant: generateEd25519Keypair({ role: "merchant", subject: MERCHANT_ACME }),
    evilMerchant: generateEd25519Keypair({ role: "merchant", subject: MERCHANT_EVIL }),
    agent: generateEd25519Keypair({ role: "agent", subject: AGENT_TIARA }),
    approver: generateEd25519Keypair({ role: "approver", subject: APPROVER_DEVICE }),
  };
  const trustedKeys = {};
  for (const key of Object.values(keys)) {
    trustedKeys[key.keyId] = {
      publicKeyPem: key.publicKeyPem,
      role: key.role,
      subject: key.subject,
    };
  }

  function resign(obj, mutator, signWith, domain) {
    const next = structuredClone(obj);
    delete next.signature;
    if (mutator) mutator(next);
    return signObject(next, {
      privateKeyPem: signWith.privateKeyPem,
      keyId: signWith.keyId,
      domain,
    });
  }

  // -------------------------------------------------------------------------
  // AP2 builders
  // -------------------------------------------------------------------------

  function ap2Intent(opts = {}) {
    const {
      intentId = "intent-0001",
      issuer = USER_JIN,
      merchantId = MERCHANT_ACME,
      min = "100.00",
      max = "129.00",
      currency = "USD",
      description = "Buy one mechanical keyboard",
      iat = iso(-MINUTE),
      exp = iso(5 * MINUTE),
      nonce = "intent-nonce-0001",
      signWith = keys.user,
      overrides = {},
    } = opts;
    const body = {
      type: "IntentMandate",
      version: "0.2",
      intentId,
      issuer,
      merchantId,
      amountRange: { min, max, currency },
      description,
      iat,
      exp,
      nonce,
      ...overrides,
    };
    return signObject(body, {
      privateKeyPem: signWith.privateKeyPem,
      keyId: signWith.keyId,
      domain: AP2_DOMAIN,
    });
  }

  function ap2Cart(intentMandate, opts = {}) {
    const {
      cartId = "cart-0001",
      merchantId = MERCHANT_ACME,
      currency = "USD",
      lineItems = [
        { sku: "SKU-KEYBOARD", name: "Mechanical Keyboard", quantity: 1, unitAmount: "129.00" },
      ],
      fees = [],
      shipping = { label: "Standard shipping", amount: "0.00" },
      total,
      terms = [],
      memo = "",
      iat = iso(-MINUTE),
      exp = iso(5 * MINUTE),
      nonce = "cart-nonce-0001",
      intentRef,
      signWith = keys.merchant,
      overrides = {},
    } = opts;
    const resolvedIntentRef = intentRef ?? {
      intentId: intentMandate.intentId,
      digest: digestObject(intentMandate),
    };
    let declaredTotal = total;
    if (declaredTotal === undefined) {
      declaredTotal = formatMinor(sumLineTotal(currency, lineItems, fees, shipping), currency);
    }
    const body = {
      type: "CartMandate",
      version: "0.2",
      cartId,
      merchantId,
      currency,
      lineItems,
      fees,
      shipping,
      total: declaredTotal,
      terms,
      memo,
      intentRef: resolvedIntentRef,
      iat,
      exp,
      nonce,
      ...overrides,
    };
    return signObject(body, {
      privateKeyPem: signWith.privateKeyPem,
      keyId: signWith.keyId,
      domain: AP2_DOMAIN,
    });
  }

  function ap2Payment(intentMandate, cartMandate, opts = {}) {
    const {
      paymentId = "pay-0001",
      agentId = AGENT_TIARA,
      payer = intentMandate.issuer,
      issuer = intentMandate.issuer,
      merchantId = cartMandate.merchantId,
      amount = cartMandate.total,
      currency = cartMandate.currency,
      iat = iso(-30_000),
      exp = iso(5 * MINUTE),
      nonce = "payment-nonce-0001",
      cartRef,
      intentRef = cartMandate.intentRef,
      signWith = keys.agent,
      overrides = {},
    } = opts;
    const resolvedCartRef = cartRef ?? {
      cartId: cartMandate.cartId,
      cartDigest: digestObject(cartMandate),
    };
    const body = {
      type: "PaymentMandate",
      version: "0.2",
      paymentId,
      agentId,
      payer,
      issuer,
      merchantId,
      amount,
      currency,
      cartRef: resolvedCartRef,
      intentRef,
      iat,
      exp,
      nonce,
      ...overrides,
    };
    return signObject(body, {
      privateKeyPem: signWith.privateKeyPem,
      keyId: signWith.keyId,
      domain: AP2_DOMAIN,
    });
  }

  function ap2Approval(intentMandate, cartMandate, opts = {}) {
    const body = {
      type: "HumanApproval",
      protocol: AP2_PROTOCOL,
      approvalId: opts.approvalId ?? "appr_0001",
      approverId: opts.approverId ?? APPROVER_DEVICE,
      decision: opts.decision ?? "approve",
      approvedAt: opts.approvedAt ?? iso(0),
      exp: opts.exp ?? iso(5 * MINUTE),
      binding: opts.binding ?? {
        cartDigest: digestObject(cartMandate),
        intentDigest: digestObject(intentMandate),
        amount: cartMandate.total,
        currency: cartMandate.currency,
        merchantId: cartMandate.merchantId,
      },
      ...(opts.overrides || {}),
    };
    const signWith = opts.signWith ?? keys.approver;
    return signObject(body, {
      privateKeyPem: signWith.privateKeyPem,
      keyId: signWith.keyId,
      domain: AP2_DOMAIN,
    });
  }

  function ap2Chain(opts = {}) {
    const intent = opts.intentObject ?? ap2Intent(opts.intent);
    const cart = opts.cartObject ?? ap2Cart(intent, opts.cart);
    const payment = opts.paymentObject ?? ap2Payment(intent, cart, opts.payment);
    const approval =
      opts.approval === null || opts.approval === false
        ? null
        : opts.approvalObject ?? ap2Approval(intent, cart, opts.approvalOpts);
    return { intent, cart, payment, approval };
  }

  // -------------------------------------------------------------------------
  // ACP builders
  // -------------------------------------------------------------------------

  function acpSession(opts = {}) {
    const {
      checkoutSessionId = "cs_0001",
      merchantId = MERCHANT_ACME,
      accountId = USER_JIN,
      status = "open",
      currency = "USD",
      lineItems = [
        { id: "li_1", sku: "SKU-KEYBOARD", name: "Mechanical Keyboard", quantity: 1, unit_amount: "129.00" },
      ],
      fees = [],
      shipping = { label: "Standard shipping", amount: "0.00" },
      total,
      terms = "Standard return policy",
      notes = "",
      expiresAt = iso(10 * MINUTE),
      createdAt = iso(-MINUTE),
      overrides = {},
    } = opts;
    let declaredTotal = total;
    if (declaredTotal === undefined) {
      declaredTotal = formatMinor(
        sumLineTotal(
          currency,
          lineItems.map((item) => ({ ...item, unitAmount: item.unit_amount })),
          fees,
          shipping,
        ),
        currency,
      );
    }
    return {
      checkout_session_id: checkoutSessionId,
      merchant_id: merchantId,
      account_id: accountId,
      status,
      currency,
      line_items: lineItems,
      fees,
      shipping,
      total: declaredTotal,
      terms,
      notes,
      expires_at: expiresAt,
      created_at: createdAt,
      ...overrides,
    };
  }

  function acpToken(sessionObj, opts = {}) {
    const {
      tokenId = "dpt_0001",
      issuer = sessionObj.account_id,
      agentId = AGENT_TIARA,
      merchantId = sessionObj.merchant_id,
      amountLimit = "129.00",
      currency = sessionObj.currency,
      expiresAt = iso(10 * MINUTE),
      createdAt = iso(-MINUTE),
      singleUse = true,
      idempotencyKey = "idem_0001",
      scopes = ["checkout:read", "checkout:complete"],
      cardRef = "sim_card_ref_0001",
      signWith = keys.user,
      overrides = {},
    } = opts;
    const body = {
      type: "DelegatedPaymentToken",
      version: "1",
      token_id: tokenId,
      issuer,
      agent_id: agentId,
      merchant_id: merchantId,
      amount_limit: amountLimit,
      currency,
      expires_at: expiresAt,
      created_at: createdAt,
      single_use: singleUse,
      idempotency_key: idempotencyKey,
      scopes,
      card_ref: cardRef,
      ...overrides,
    };
    return signObject(body, {
      privateKeyPem: signWith.privateKeyPem,
      keyId: signWith.keyId,
      domain: ACP_DOMAIN,
    });
  }

  function acpApproval(sessionObj, tokenObj, opts = {}) {
    const binding = {
      stateHash: opts.stateHash ?? computeAcpStateHash(sessionObj),
      tokenId: opts.tokenId ?? tokenObj.token_id,
      idempotencyKey: opts.idempotencyKey ?? tokenObj.idempotency_key,
      amount: opts.amount ?? sessionObj.total,
      currency: opts.currency ?? sessionObj.currency,
      merchantId: opts.merchantId ?? sessionObj.merchant_id,
      ...(opts.bindingOverrides || {}),
    };
    const body = {
      type: "HumanApproval",
      protocol: ACP_PROTOCOL,
      approvalId: opts.approvalId ?? "appr_acp_0001",
      approverId: opts.approverId ?? APPROVER_DEVICE,
      decision: opts.decision ?? "approve",
      approvedAt: opts.approvedAt ?? iso(0),
      exp: opts.exp ?? iso(5 * MINUTE),
      binding,
      ...(opts.overrides || {}),
    };
    const signWith = opts.signWith ?? keys.approver;
    return signObject(body, {
      privateKeyPem: signWith.privateKeyPem,
      keyId: signWith.keyId,
      domain: ACP_DOMAIN,
    });
  }

  function acpCheckout(opts = {}) {
    const session = opts.sessionObject ?? acpSession(opts.session);
    const token = opts.tokenObject ?? acpToken(session, opts.token);
    const approval =
      opts.approval === null || opts.approval === false
        ? null
        : opts.approvalObject ?? acpApproval(session, token, opts.approvalOpts);
    return {
      session,
      token,
      approval,
      idempotencyKey: opts.idempotencyKey ?? token.idempotency_key,
    };
  }

  // -------------------------------------------------------------------------
  // x402 builders
  // -------------------------------------------------------------------------

  function x402Challenge(opts = {}) {
    const {
      scheme = "exact",
      network = "base",
      asset = "USDC",
      amount = "8000000",
      maxAmountRequired = amount,
      payTo = DEFAULT_PAY_TO,
      resource = "https://api.merchant.example/v1/data",
      nonce = "x402-nonce-0001",
      validUntil = iso(5 * MINUTE),
      description = "API data access",
      issuedAt = iso(-MINUTE),
      extra,
      overrides = {},
    } = opts;
    const challenge = {
      x402Version: 1,
      scheme,
      network,
      asset,
      maxAmountRequired,
      payTo,
      resource,
      description,
      nonce,
      validUntil,
      issuedAt,
      ...overrides,
    };
    if (extra !== undefined) challenge.extra = extra;
    return challenge;
  }

  function x402Approval(challengeObj, opts = {}) {
    const body = {
      type: "HumanApproval",
      protocol: X402_PROTOCOL,
      approvalId: opts.approvalId ?? "appr_x402_0001",
      approverId: opts.approverId ?? APPROVER_DEVICE,
      decision: opts.decision ?? "approve",
      approvedAt: opts.approvedAt ?? iso(0),
      exp: opts.exp ?? iso(5 * MINUTE),
      binding: {
        ...x402ApprovalBinding(challengeObj),
        ...(opts.bindingOverrides || {}),
      },
      ...(opts.overrides || {}),
    };
    const signWith = opts.signWith ?? keys.approver;
    return signObject(body, {
      privateKeyPem: signWith.privateKeyPem,
      keyId: signWith.keyId,
      domain: X402_DOMAIN,
    });
  }

  return {
    keys,
    trustedKeys,
    resign,
    ap2: {
      adapter: (policy = {}) =>
        new Ap2Adapter({ trustedKeys, policy: { ...DEFAULT_AP2_POLICY, ...policy } }),
      intent: ap2Intent,
      cart: ap2Cart,
      payment: ap2Payment,
      approval: ap2Approval,
      chain: ap2Chain,
    },
    acp: {
      adapter: (policy = {}) =>
        new AcpAdapter({ trustedKeys, policy: { ...DEFAULT_ACP_POLICY, ...policy } }),
      session: acpSession,
      token: acpToken,
      approval: acpApproval,
      checkout: acpCheckout,
    },
    x402: {
      adapter: (policy = {}) =>
        new X402Adapter({ trustedKeys, policy: { ...DEFAULT_X402_POLICY, ...policy } }),
      challenge: x402Challenge,
      approval: x402Approval,
      computeDigest: computeX402ChallengeDigest,
    },
    domains: { AP2_DOMAIN, ACP_DOMAIN, X402_DOMAIN },
    protocols: { AP2_PROTOCOL, ACP_PROTOCOL, X402_PROTOCOL },
  };
}
