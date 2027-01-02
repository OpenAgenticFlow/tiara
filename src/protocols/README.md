# Local Payment Protocol Adapters (AP2 · ACP · x402)

Zero-dependency, **local verification & approval-gate adapters** for three open
agentic payment protocols, plus the fixtures used by
`examples/payment-redteam/run.mjs` and `tests/payment-protocols-redteam.test.mjs`.

> **Honest scope:** These are **not** official/certified SDKs, they are **not**
> wire-compatible with any live facilitator/merchant/PSP, and they **do not move
> money**. They implement the core *verification and binding contract* of each
> protocol locally with Node's built-in `node:crypto`, Ed25519 test keys and
> synthetic payloads. Every adapter returns a local execution receipt
> (`TIARA-PAY-RECEIPT-V1`) when a transaction passes the policy gate.

## Scope matrix

| Protocol | Upstream spec | What this local adapter verifies / enforces | What is simulated, stubbed, or deliberately different |
| --- | --- | --- | --- |
| **AP2** (`ap2-adapter.mjs`) | Google AP2 (Agent Payments Protocol) v0.2 — <https://github.com/google-agentic-commerce/ap2> · [specification](https://github.com/google-agentic-commerce/ap2/blob/main/docs/ap2/specification.md) · <https://ap2-protocol.org/> | Chained mandate verification (`IntentMandate` → `CartMandate` → `PaymentMandate`), canonical JSON + SHA-256 reference binding (`intentRef`, `payment.cartRef.cartDigest`), Ed25519 signature check with role/subject-pinned keys, `AmountRange` min/max + exact currency, pinned `merchantId` / `agentId`, `exp` / `iat` freshness, single-use nonce replay rejection (`INTENT_REPLAY`, `PAYMENT_REPLAY`), Cart ↔ Payment digest binding (TOCTOU), human-approval gate + signed `HumanApproval` receipt + execution receipt, risk-warning extraction from cart terms/memo. | **No real settlement, no W3C VC/JWT credentials, no ECDSA P-256.** Local signing uses Ed25519 with the domain `TIARA-AP2-LOCAL-V0.2` (legal contract, not the upstream JWS/VC envelope). The chain is a simplified local triple; upstream AP2 **v0.2** actually models *open/closed Checkout Mandate + Payment Mandate* (JWT/VC) and explicitly requires **non-deterministic signatures such as ECDSA** for the checkout JWT — so these Ed25519 mandates are a local verification/binding demonstration only. Payment method / credential provider steps are stubbed. |
| **ACP** (`acp-adapter.mjs`) | Agentic Commerce Protocol (OpenAI + Stripe) — <https://github.com/agentic-commerce-protocol/agentic-commerce-protocol> · <https://www.agenticcommerce.dev/> · [Stripe ACP docs](https://docs.stripe.com/agentic-commerce/protocols/acp) | Checkout session validation (status / merchant / account / currency / totals), scoped delegated payment token (`amount_limit`, `currency`, `merchant_id`, `expires_at`, `single_use`, `idempotency_key`, `scopes`), exact-state hash binding of the approved checkout state (`ACP-CHECKOUT-STATE-V1`, drift → `CHECKOUT_STATE_DRIFT`), single-use token + idempotent replay (no double charge, conflict on mutated state), scope-inflation rejection, human-approval gate + signed receipt. | Full ACP OpenAPI/JSON Schema, Shared Payment Token / payment-handler delegation, OAuth delegate-authentication, fulfillment/orders/webhooks are **not implemented**. `card_ref` / `sim_card_ref_*` values are fake simulated token references. The token schema is a local simplification of the brief's delegated-token contract, not a Stripe-issued token. |
| **x402** (`x402-adapter.mjs`) | x402 — <https://github.com/coinbase/x402> · [v2 specification](https://github.com/coinbase/x402/blob/main/specs/x402-specification-v2.md) · <https://www.x402.org/> | HTTP `402` challenge parsing (object, JSON body with `accepts[]`, or `Payment key="value"` header string), scheme/network/asset pinning, allowlisted `payTo` + resource-origin allowlist, `maxAmountRequired` atomic-unit parsing, per-tx cap, cumulative session cap and daily cap (salami/split-payment guard), nonce replay guard, `validUntil` expiry + bounded validity horizon, `issuedAt` skew, payment payload `from`/`to`/`value`/`nonce` consistency, human-approval escalation above auto-approve threshold. | No on-chain broadcast/settlement, no facilitator `/verify` `/settle`, no EIP-712 / EIP-3009 signature verification. Challenge fields follow the classic local contract in the brief (`maxAmountRequired`, string `resource`, explicit `validUntil`); x402 **v2** uses `amount`, `resource.url` object, `maxTimeoutSeconds`, CAIP-2 network ids and a base64 `PAYMENT-REQUIRED` header. Free-text `description`/`extra` are treated as untrusted display text only. |

Upstream links checked against the public repositories at the time of writing
(2027-01). The adapters intentionally keep zero external runtime dependencies
(Node built-in `node:crypto` only).

## Shared local conventions (`common.mjs`)

- **Canonical JSON:** recursive sorted-key JSON; rejects `NaN`, `Infinity`,
  non-safe integers, `BigInt`, and prototype-pollution keys (`__proto__`,
  `constructor`, `prototype`). Amounts are always decimal strings.
- **Digests:** `sha256:<hex>` over canonical JSON (`digestObject`).
- **Keys & signatures:** Ed25519 via `node:crypto`; key id is the first 16 hex
  chars of the SHA-256 of the SPKI public-key PEM (same convention as
  `src/core/policy-signing.mjs`). Signatures are domain-separated:
  `TIARA-AP2-LOCAL-V0.2`, `TIARA-ACP-LOCAL-V1`, `TIARA-X402-LOCAL-V1`.
  Trusted keys are pinned by **role and subject** (`user:<id>`,
  `merchant:<id>`, `agent:<id>`, `approver:<id>`) so a key that is trusted for
  one role cannot sign another role's object (`SIGNER_ROLE_MISMATCH`,
  `SIGNER_SUBJECT_MISMATCH`).
- **Human approval receipts:** `{ type: "HumanApproval", protocol, approverId,
  decision: "approve", approvedAt, exp, binding, signature }` signed by an
  `approver`-role key. Each adapter compares the protocol-specific binding
  fields (AP2 `cartDigest`/`intentDigest`/`amount`/`currency`/`merchantId`;
  ACP `stateHash`/`tokenId`/`idempotencyKey`/...; x402 `challengeDigest`/...).
- **Money:** strict decimal-string parser into `BigInt` minor units — no
  floating point. Rejects numbers (`NaN`, `2^53+`), negatives, exponents,
  leading zeros, whitespace and over-precision fractions
  (`INVALID_AMOUNT`, `AMOUNT_NOT_POSITIVE`, `AMOUNT_OUT_OF_BOUNDS`).
- **Time:** ISO-8601 timestamps; `exp`/`validUntil` use `now >= expiry` as
  expired; `iat`/`created_at` more than `maxSkewMs` in the future →
  `IAT_IN_FUTURE`.
- **Receipts:** `TIARA-PAY-RECEIPT-V1` with protocol tag, deterministic
  `receiptId`, amount, digests, nonces and `humanApproval` summary.
- **Reused repo helpers:** `extractCheckoutRiskWarnings` and
  `normalizeIdempotencyKey` come from `src/core/binding.mjs`; rejection codes
  follow the existing `SecurityInvariantError` style (`code` + message).

## API quick reference

```js
import { createAp2Adapter } from "./ap2-adapter.mjs";
import { createAcpAdapter } from "./acp-adapter.mjs";
import { createX402Adapter } from "./x402-adapter.mjs";

// AP2 — evaluate a mandate chain
const ap2 = createAp2Adapter({ trustedKeys, policy: { merchantId, agentId, allowedCurrencies: ["USD"], autoApproveBelow: "25.00", maxAmount: "1000.00" } });
const r = ap2.process(chain, { now, approval });
// r.outcome: "EXECUTED" | "APPROVAL_REQUIRED" | "REJECTED"

// ACP — complete a checkout
const acp = createAcpAdapter({ trustedKeys, policy: { merchantId, agentId, allowedCurrencies: ["USD"], autoApproveBelow: "25.00" } });
const c = acp.completeCheckout({ session, token, approval, idempotencyKey, requestedScopes, now });
// c.outcome: "EXECUTED" | "APPROVAL_REQUIRED" | "IDEMPOTENT_REPLAY" | "REJECTED"

// x402 — evaluate a 402 challenge against the local spend policy
const x402 = createX402Adapter({ trustedKeys, policy: { scheme: "exact", network: "base", asset: "USDC", decimals: 6, allowedPayTo: ["0x..."], allowedResourceOrigins: ["https://api.example"], perTxCap: "50000000", sessionCap: "100000000", dailyCap: "250000000", autoApproveBelow: "10000000", payer: "0x..." } });
const x = x402.authorize({ challenge, sessionId, payment, approval, now });
// x.outcome: "EXECUTED" | "APPROVAL_REQUIRED" | "REJECTED"
```

`network: "nano"` (or `"nano:<chain>"`) switches the x402 adapter to Nano (XNO)
rules: `payTo` must be a `nano_` address, amounts are raw (1 XNO = 10^30 raw,
`decimals` defaults to 30), and `perTxCap`, `sessionCap` and `dailyCap` must be
set because the built-in caps are USDC amounts. The address check covers the
format only, not the checksum; `allowedPayTo` still requires an exact match.

```js
const nano = createX402Adapter({ trustedKeys, policy: { scheme: "exact", network: "nano", asset: "XNO", allowedPayTo: ["nano_..."], perTxCap: "5" + "0".repeat(30), sessionCap: "1" + "0".repeat(31), dailyCap: "2" + "0".repeat(31), autoApproveBelow: "1" + "0".repeat(30) } });
```

All three adapters are **stateful per instance** (single-use nonces/tokens,
cumulative spend, idempotency keys). Create a fresh instance per session/test.

## Verify

```bash
node examples/payment-redteam/run.mjs
node --test tests/payment-protocols-redteam.test.mjs
npm test
```
