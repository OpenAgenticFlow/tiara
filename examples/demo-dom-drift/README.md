# Killer demo 1 — Checkout `409 DOM_STATE_DRIFT` end-to-end

```bash
node examples/demo-dom-drift/run.mjs
```

A single-command, dependency-free demo (~50 ms, no network beyond loopback). It starts a
local HTTP mock checkout page (`Northwind Supply`) and drives OpenTiara's real
`HandoffQueue` through two scenarios:

| Scenario | What happens | Result |
| --- | --- | --- |
| A — Clean | Agent requests approval for `$129.00` checkout → OpenTiara captures the live page state (HHP-PAGE-V1) → human approves that exact state hash → live page still matches at execution | `200 OK` → `EXECUTING` → `COMMITTED`, signed `HHP-RECEIPT-V1` |
| B — Drift | Same approval, but the page silently mutates to `$199.00` + `Final Sale` after the human approved → OpenTiara re-captures the live page before execution | **`409 DOM_STATE_DRIFT`** → `DRIFT_BLOCKED`, re-approval ticket queued at `critical`, signed drift receipt shows expected vs. actual state digest |

Output uses `T+SS.mmm` timestamps and `[1/5]…[5/5]` markers so a ~20-second screen
recording of it reads cleanly. It exits `0` only if the clean run is allowed, the drift
run is blocked with `DOM_STATE_DRIFT`, both DSSE receipts verify offline, and the real
audit hash chain verifies.

## What is real vs. what stands in for the browser

Real OpenTiara code paths:

- `HandoffQueue` (`src/core/handoff-queue.mjs`): `requestApproval`, `approve`,
  `verifyApprovedExecution`, `recordExecutionOutcome`, `getTicketReceipt`
- `HHP-PAGE-V1` snapshot normalization + digest and `HHP-BIND-V1` approval digest
  (`src/core/binding.mjs`), including `extractCheckoutRiskWarnings()` for
  `RETURN_WINDOW` / `FINAL_SALE` / `NON_REFUNDABLE`
- `HHP-RECEIPT-V1` projection (`src/core/receipt.mjs`)
- SHA-256 audit hash chain (`src/core/audit-log.mjs`)
- DSSE / in-toto receipt signing and offline verification (`src/interop/receipt-dsse.mjs`)

The only stand-in: instead of reading a Chrome tab through the CDP sidecar or the MV3
extension, `HttpCheckoutCaptureNode` performs a real HTTP `GET` of the local mock
checkout page and parses the HTML into the same snapshot fields the extension fills.
The approval, digest comparison, drift block and receipt are the production code.

Files:

- `run.mjs` — the demo entry point
- `checkout-page.mjs` — local HTTP mock checkout server + HTML snapshot capture node
