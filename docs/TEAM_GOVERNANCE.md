# Team & Enterprise Governance (contrib-candidate)

> **Status: contrib-candidate (frozen until design partner demand).** These features were built before design partners existed. They remain in the repository and are documented for contributors, but they are not part of the core approval layer and are not actively developed.

This document covers the repo trust scorecard and the enterprise modules shipped in `v1.0.0`: signed org `policy.yaml`, M-of-N quorum approvals, the keyless `UNKNOWN_OUTCOME` retry lock, checkout risk terms, Tailscale mesh identity, and SIEM export. They keep **zero cloud**, **zero telemetry**, and **zero npm runtime dependencies**.

---

## 1. Repo Trust Scorecard (`opentiara score`)

Compute a deterministic **0–100 score** (`A+`..`F`) across five dimensions: Instruction & `SKILL.md` Hygiene (30 pts), MCP Config & Rug-Pull Lockfile (20 pts), Secret & Dotenv Exposure Hygiene (20 pts), Privileged Hook & Git Hook Integrity (15 pts), and Active Shield & OS Sandbox Readiness (15 pts).

```bash
npx -y opentiara score .                    # human-readable breakdown
npx -y opentiara score . --badge            # Shields.io Markdown badge
npx -y opentiara score . --fail-under A     # CI gate (exits 1 if below A)
npx -y opentiara score . --json             # TIARA-TRUST-SCORE-V1 JSON
```

---

## 2. Signed Org `policy.yaml` (`TIARA-POLICY-SIG-V1`) — contrib-candidate (frozen)

Prevent developers or prompt-injected agents from weakening org-managed firewall policies or calling `POST /api/firewall/allow`:

```bash
# Generate an Ed25519 signing keypair (keep org-policy.key.pem offline/in CI)
npx -y opentiara policy keygen --out-dir ./org-keys

# Sign policy.yaml (writes policy.yaml.sig, mode 0600, lockAllowlist=true)
npx -y opentiara policy sign --path ~/.opentiara/policy.yaml --key ./org-keys/org-policy.key.pem --org acme-sec

# Verify signature (fails on 1-byte tamper or missing signature)
npx -y opentiara policy verify --path ~/.opentiara/policy.yaml --pubkey ./org-keys/org-policy.pub.pem
```

When `policy.yaml.sig` is present with `lockAllowlist: true` (or `OPENTIARA_ORG_POLICY_PUBKEY` is set):
- `POST /api/firewall/allow` returns **`403 ORG_POLICY_LOCKED`**.
- `updatePolicyFirewall` throws **`403 ORG_POLICY_LOCKED`**.
- Any mismatch against `OPENTIARA_ORG_POLICY_PUBKEY` fails closed with **`403 ORG_POLICY_SIGNATURE_INVALID`**.

---

## 3. M-of-N Quorum Approvals (`#119`) — contrib-candidate (frozen)

Require multiple distinct approvers for high-risk or critical irreversible actions in `~/.opentiara/policy.yaml`:

```yaml
quorum:
  critical_approvals: 2
  high_approvals: 1
```

- Distinct approvers are tracked by hardware key ID (`device:<keyId>`) or operator ID (`approverId` / `X-Tiara-Approver` / `Tailscale-User-Login` / session prefix).
- Duplicate approvals from the same actor fail with **`409 DUPLICATE_QUORUM_APPROVER`**.
- Tickets stay in `PAUSED_FOR_HUMAN` (`quorumRemaining > 0`) until all `M` distinct approvals are recorded.

---

## 4. Keyless `UNKNOWN_OUTCOME` Retry Lock & Checkout Risk Terms — core

- **Keyless `UNKNOWN_OUTCOME` retry lock**: Expired `EXECUTING` leases automatically transition to `UNKNOWN_OUTCOME` (`#sweepExpiredExecutionLeases`). Subsequent retries matching the same `(origin, action)` are rejected with **`409 UNKNOWN_OUTCOME_RECONCILIATION_REQUIRED`** — even without an explicit `idempotency_key` — until reconciled via `tiara_record_outcome`.
- **Checkout risk warnings**: EN/KR terms (`FINAL_SALE`, `NON_REFUNDABLE`, `AUTO_RENEWAL`, `환불 불가`, `반품 불가`, `청약철회 불가`, `자동결제`, `자동 갱신`) are extracted from ticket summaries, `boundParams`, and page state, surfaced cleanly on Desktop HITL approval cards (`Risk Terms: ...`), and elevate monetary checkouts to `critical` — while keeping `HHP-PAGE-V1` digests identical when these terms are absent.

---

## 5. Multi-Host Tailscale Sidecar Mesh & SIEM Export (`#118`) — contrib-candidate (frozen)

Set `OPENTIARA_MESH_NODE_ID=<node-name>` on each developer laptop or CI runner to stamp node identity onto new audit records and `/api/status`, then export hash-chained `audit.jsonl` directly into your SIEM:

```bash
# OpenTelemetry Logs JSON (OTLP/JSON)
npx -y opentiara audit export --format otlp --out ./audit-otlp.json

# ArcSight Common Event Format (CEF)
npx -y opentiara audit export --format cef --out ./audit.cef
```
