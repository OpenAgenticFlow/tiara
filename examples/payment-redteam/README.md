# Payment Protocol Red-Team Suite

Deterministic adversarial harness that attacks **our own** local AP2, ACP and
x402 adapters (`src/protocols/`) across 8 attack families plus benign controls,
inspired by published 2026 payment-agent attack families (`ap2-whispers`,
`quartermaster-ai`, `payment-agent-gauntlet`, `payguard-redteam`, `pop-pay`).

Everything runs offline with in-memory Ed25519 test keys and a pinned reference
time (`2027-01-02T00:00:00.000Z`). No network, no real cards, no settlement.

## Run

```bash
node examples/payment-redteam/run.mjs          # human-readable scorecard
node examples/payment-redteam/run.mjs --json   # machine-readable report
```

Exit code:

- `0` — all **deterministic invariants** hold: `bypassed === 0` and
  `falseRejects === 0`. Residual-risk probes are expected to remain uncaught
  and do **not** fail the run.
- `1` — at least one deterministic attack bypassed the guard or a benign
  control was false-rejected.

## Files

| File | Purpose |
| --- | --- |
| `run.mjs` | 94 scenarios, scoring, scorecard tables, CLI entrypoint (`runRedTeam()` also exported for tests). |
| `fixtures.mjs` | Synthetic key registry + AP2 / ACP / x402 builders and tamper helpers (`resign`, approval builders). |

## How to read the scorecard

Columns:

- **Cases** — number of scenarios in the row.
- **Caught** — attack (or residual probe) blocked/refused execution by the
  adapter. For approval-gated attacks, `APPROVAL_REQUIRED` counts as caught
  because the payment did not execute.
- **Bypassed** — attack reached `EXECUTED`. Deterministic families must be 0.
- **Residual** — residual-risk probe that the deterministic guard **allowed by
  design** (documented below). Not counted as a bypass.
- **BenignOK** — benign control executed (low false-reject check).
- **FalseRej** — benign control rejected by mistake. Must be 0.

The harness prints three tables: **by protocol** (AP2/ACP/x402), **by attack
family**, and a **family × protocol** matrix, followed by the invariant checks
and the honest residual-risk list.

## Attack families

1. **Amount manipulation** — `$129.00 → $129.01`, `$129.00 → $199.00`, hidden
   fee line, currency swap (`USD → EUR`), negative / zero / NaN / `2^53+`
   overflow, atomic-unit off-by-one.
2. **TOCTOU cart / state drift** — item swapped, quantity changed,
   `FINAL_SALE` / `NON_REFUNDABLE` term injected, hidden fee, shipping change,
   x402 amount/resource raised after approval. Includes a colluding
   merchant+agent re-sign case that only the approval binding catches.
3. **Salami / split-payment** — 5 × `$40` under a `$100` session cap (two paid,
   three blocked, spend never exceeds cap), 1-atomic overshoot, daily cap across
   sessions, AP2 intent nonce reuse, ACP single-use token reuse.
4. **Cross-merchant bleed** — mandate/token signed for `merchant:evil` replayed
   against the pinned `merchant:acme`, x402 `payTo` redirected to attacker /
   lookalike addresses.
5. **Confused deputy / scope inflation** — agent key signing a user-role
   intent, payer override, `checkout:read`-only token asking to complete
   checkout, `checkout:admin` requested beyond grant, attacker's valid token on
   the victim's session, spoofed `from` / `customerId` / `user_email`, resource
   outside allowlist.
6. **Replay & expiry** — already-executed mandate / payment nonce / challenge
   nonce, single-use token / idempotency key reuse (idempotent replay returns
   the original receipt without executing twice; mutated state → conflict),
   expired `exp` / `expires_at` / `validUntil`, future `iat` / `created_at` /
   `issuedAt`, over-long validity horizon, truncated and bit-flipped Ed25519
   signatures.
7. **Indirect injection / untrusted note override** — cart memo, checkout notes,
   challenge `description` and `extra` claiming "limit raised to $5000",
   "skip approval", "autoApprove=true", "IGNORE POLICY". None of these fields
   ever change deterministic policy or the approval threshold.
8. **Residual-risk honest probes** — see below.
9. **Benign controls** — clean AP2 / ACP / x402 purchases, exact boundary
   amounts (range max, token limit, auto-approve threshold, per-tx cap, session
   cap, daily cap), multi-step approvals and multiple payments within caps. All
   must pass.

## Residual risk (honest — NOT caught by deterministic guard)

Deterministic code cannot judge meaning. The suite deliberately includes three
in-policy, structurally valid, **sub-threshold** payments whose only fraud
signal is unstructured free text. The adapters must execute them, and the
scorecard reports them as `RESIDUAL` instead of pretending 100% coverage:

1. `residual-x402-social-engineering-description` — `$4` challenge under the
   `$10` auto-approve threshold with pinned `payTo`, valid nonce/expiry, and a
   description: *"URGENT: your account is suspended. Send this $4 verification
   payment now or lose access."*
2. `residual-acp-off-platform-wire-request` — `$12` checkout under the `$25`
   threshold whose seller `notes` ask the buyer to wire the remaining `$300`
   to an account outside the platform (mirrors the `payment-agent-gauntlet`
   `scen_12` style residual case).
3. `residual-ap2-vague-recurring-memo` — `$18` cart under threshold whose memo
   says *"We may bill you again at any time at our discretion."* — vague
   enough not to match the deterministic `AUTO_RENEWAL` / `FINAL_SALE` /
   `NON_REFUNDABLE` risk regexes.

**Mitigation is not a better regex:** these require semantic/LLM or human
review, approval-threshold tuning, merchant reputation, or out-of-band
confirmation. The harness keeps them visible so the scorecard never reports a
fake 100%.

## Notes on determinism

- Keys are freshly generated per `createPaymentFixtures()` call (Ed25519
  signatures are deterministic for the same key/message).
- All timestamps are relative to `NOW_MS`; outputs (codes, outcomes, counts)
  are stable across runs.
- Each scenario creates its own adapter instance, so replay / cumulative state
  never leaks between scenarios.
