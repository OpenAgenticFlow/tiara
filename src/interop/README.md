# `src/interop/` — protocol & tooling interop adapters

Zero-runtime-dependency ESM modules (Node >= 22) built on Node's `node:crypto` and
OpenTiara's existing primitives (`inspectAgentAction`, `inspectToolOutput`,
`HHP-RECEIPT-V1`, `SecurityInvariantError`). None of these are wired into existing
CLI/docs in this PR; they are the reusable interop layer plus runnable examples under
`examples/`.

| File | Purpose |
| --- | --- |
| `jcs.mjs` | RFC 8785 JSON Canonicalization Scheme + SHA-256 helpers (`sha256:<hex>` digests) |
| `action-normalizer.mjs` | Normalizes shell / git / SQL / cloud commands into `{ actor, kind, operation, target, reversibility, riskTerms, summary, stateHash }`; outcome-aware reversibility; state-bound approvals (`createActionApproval`, `verifyActionBinding` → `409 ACTION_STATE_DRIFT`) |
| `agent-hooks-adapter.mjs` | [Agent Hooks v0.8](https://responsibleai.github.io/agent-hooks/spec/0.8/) interceptor: `HooksRequest` → `HooksResponse`; `pre_tool_call` ← `inspectAgentAction`, `post_tool_call` ← `inspectToolOutput` (transform), §9 approval seam resolver validation, §10.2 `jcs-sha256` `context_identity` |
| `receipt-dsse.mjs` | DSSE envelope + in-toto Statement v1 exporter/signer/offline verifier for `HHP-RECEIPT-V1` (Ed25519); optional `ap2MandateRef` mapping stub |

Mapping honesty notes:

- Agent Hooks v0.8 has **no `ask` decision**; OpenTiara's "requires approval" maps to a
  *liftable deny* (`deny` + `approval: {}`). `{ legacyAsk: true }` exists only for
  pre-0.8 hosts.
- The adapter is an interceptor, not a certified host (no CTK, host declaration loader,
  composition profiles, or §10.3 record sink).
- `receipt-dsse.mjs` supports Ed25519 only; the predicate type URI is a label, not a
  hosted schema; `ap2MandateRef` is a reference-only field and makes no AP2 claim.
- `action-normalizer.mjs` is a heuristic outcome model, not a POSIX shell parser: it
  tokenizes quotes/redirections/ANSI-C quoting, splits chained commands (`;`, `&&`,`||`, `|`, `&`)
  and subshells, unwraps command substitutions (`$(...)`, backticks), wrappers (`sudo`, `env`,
  `xargs`, `sh -c`, `eval`, `find -exec`), and classifies common programs; anything it cannot
  classify is returned with `reversibility: "unknown"` (and therefore requires approval)
  instead of being guessed as safe. Approvals bind `cwd` and the full argv in `stateHash` and
  support an optional `expiresAt`. It never executes a command.

Samples and wiring docs: [`examples/interop-sandbox/`](../../examples/interop-sandbox/README.md).
Demos: [`examples/demo-dom-drift/`](../../examples/demo-dom-drift/README.md),
[`examples/demo-action-binding/`](../../examples/demo-action-binding/README.md),
[`examples/bypass-probe/`](../../examples/bypass-probe/README.md).
