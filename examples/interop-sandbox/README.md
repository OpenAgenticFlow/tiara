# OpenTiara interop sandbox — approvals & receipts alongside OS sandboxes, MCP proxies and Agent Hooks hosts

OpenTiara does not replace an OS sandbox or an MCP server. It owns the **human approval
seam** and the **state-bound receipt**, and plugs into the tools that already enforce
filesystem / network isolation or execute agent tools.

| Layer | Owns | OpenTiara role |
| --- | --- | --- |
| OS sandbox (`bubblewrap`, macOS Seatbelt) | kernel isolation: what the process can read/write/reach | runs inside or beside it; gates human approval and emits the receipt |
| Third-party sandboxes (`OpenShell`, `nono`, …) | tool-level isolation policy | delegate "should a human approve this?" to OpenTiara (wiring pattern below) |
| MCP proxy (`opentiara proxy` / `opentiara lock`) | wires an upstream MCP server through OpenTiara | native: tools/call inspection, output DLP, fail-closed approval, tool pinning |
| Agent Hooks v0.8 host | lifecycle interception (`pre_tool_call`, `post_tool_call`, …) | `src/interop/agent-hooks-adapter.mjs` maps requests to OpenTiara verdicts |
| Receipt consumers (in-toto / DSSE verifiers) | offline verification | `src/interop/receipt-dsse.mjs` exports `HHP-RECEIPT-V1` as a DSSE envelope |

Run the samples:

```bash
node examples/interop-sandbox/agent-hooks-sample.mjs
node examples/interop-sandbox/dsse-sample.mjs
```

---

## 1. Agent Hooks v0.8 host (any framework)

Contract: [Agent Hooks Specification v0.8](https://responsibleai.github.io/agent-hooks/spec/0.8/)
(wire string `agent-hooks/0.8`). The adapter implements the interceptor side:
`HooksRequest` → `HooksResponse` (`verdict.decision`: `allow` | `deny` | `transform`).

> v0.8 has **no `ask` decision**. OpenTiara's "needs human approval" is the v0.8
> *liftable deny*: `{ "decision": "deny", "approval": {} }`. A host with no approval
> resolver enforces it as a deny; registering a resolver lets a human lift it.
> `{ legacyAsk: true }` emits the old pre-0.8 `ask` shape only for legacy hosts.

```js
import { createHooksHandler } from "./src/interop/agent-hooks-adapter.mjs";

const opentiara = createHooksHandler({
  agent: "my-host",
  cwd: process.cwd(),
  // Optional approval seam (§9): return a resolution echoing context_identity.
  approvalResolver: async (approvalRequest) => {
    const ok = await askHumanOnPhone(approvalRequest); // Pocket Inbox, sandbox UI, ...
    return ok
      ? { outcome: "approve", context_identity: approvalRequest.context_identity,
          verdict: { decision: "allow", reason: "human-approved" } }
      : { outcome: "reject", context_identity: approvalRequest.context_identity,
          verdict: { decision: "deny", reason: "human-rejected" } };
  },
});

const response = await opentiara(hooksRequest); // HooksResponse JSON
```

Mapping (see the file header for the full table):

- `pre_tool_call` → real `inspectAgentAction()`:
  - `block` → `deny` with `reason: "opentiara:<ruleId>"` (e.g. `opentiara:SF-001`)
  - `require_approval` → liftable `deny` + `approval: {}`
  - `allow` → `allow`
- `post_tool_call` → real `inspectToolOutput()`: when output DLP / prompt-injection
  quarantine modified the result → `transform` with `transform.value = sanitizedOutput`
- `agent_startup`, `input`, `pre_model_call`, `post_model_call`, `output`,
  `agent_shutdown` → no OpenTiara control primitive; envelope validated, `allow`
  returned unchanged with an `extensions.opentiara` note (`applied: false`).

Not implemented by this adapter (honest limits): the §7.7 host declaration loader,
multi-interceptor composition profiles, the §10.3 interception record sink, and the
conformance test kit — the embedding host owns those. The adapter is an interceptor,
not a certified host.

## 2. `bubblewrap` (Linux) and macOS Seatbelt

OpenTiara already ships its own kernel-sandbox wrapper: `opentiara yolo` builds a
macOS `sandbox-exec` Seatbelt SBPL profile or a `bwrap` (bubblewrap) invocation in
`src/sandbox/yolo.mjs` (see `buildMacOsYoloSeatbeltProfile()` and the `bubblewrap`
branch). It runs the agent inside that sandbox and keeps OpenTiara's approval gate
in front of actions that leave it.

When you run your own `bwrap` / `sandbox-exec` command instead, keep the same
division of labour — the sandbox enforces filesystem/network isolation, OpenTiara
decides approvals and produces the receipt. Illustrative pattern (the sandbox flags
are your own; verify them against the tool's docs):

```
# pseudo-config — the sandbox command is yours
sandbox:
  exec: bwrap --unshare-all --ro-bind / / --bind "$PWD" "$PWD" --chdir "$PWD" -- <agent-cmd>
  pre_tool_call_hook: node ./my-host-bridge.mjs   # calls OpenTiara adapter (section 1)
```

There is no separate "bubblewrap adapter" beyond `opentiara yolo` in this PR; this
section documents the wiring pattern, not a shipped integration.

## 3. `OpenShell`, `nono`, and other external sandboxes

No official OpenTiara adapter for OpenShell or nono is shipped in this PR. Both are
external projects with their own launch/hook APIs; check their documentation for the
exact hook names. The integration shape is the same as section 1:

1. Let the sandbox decide what the process may touch (its job).
2. Before executing a tool that can leave the sandbox (push, publish, pay, delete a
   remote resource), call the OpenTiara adapter / local Hub and act on its verdict:
   - `allow` → run
   - `deny` (plain) → refuse, surface `verdict.message` to the model
   - `deny` + `approval` → ask the human through your approval seam; only lift on an
     `approve` resolution that echoes `context_identity`
   - `transform` (`post_tool_call`) → replace `tool_result.value` with the sanitized value
3. Keep the returned `HooksResponse` / receipt with the sandbox's own audit log.

For actions OpenTiara cannot classify, `src/interop/action-normalizer.mjs` gives a
human-readable outcome summary, `reversibility`, semantic `riskTerms` and a
`stateHash` — pass that summary to the approver instead of raw command keywords.

## 4. MCP proxy — native OpenTiara path

`opentiara proxy` wraps an upstream MCP server's stdio and inspects every `tools/call`:

```json
{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": [
        "-y", "opentiara", "proxy", "--server-name", "files", "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"
      ]
    }
  }
}
```

- Firewall rules deny or require approval on tool arguments (fail-closed if the Hub
  is unreachable: `TIARA_PROXY_HUB_UNAVAILABLE`).
- Tool outputs go through `inspectToolOutput()` (secret DLP + prompt-injection quarantine).
- `opentiara lock` pins each MCP server's tool list hashes (`mcp-lock.json`); use
  `opentiara lock list|approve|reset` to review changes.

## 5. DSSE / in-toto receipt verification

`src/interop/receipt-dsse.mjs` wraps an OpenTiara `HHP-RECEIPT-V1` projection into an
in-toto Statement v1 (`https://in-toto.io/Statement/v1`) and signs it as a DSSE envelope
(Ed25519, PAE per the DSSE spec):

```js
import {
  generateReceiptSigningKeypair,
  signReceiptDsse,
  verifyDsseReceipt,
} from "./src/interop/receipt-dsse.mjs";

const key = generateReceiptSigningKeypair(); // { algorithm, keyId, publicKeyPem, privateKeyPem }
const envelope = signReceiptDsse(receipt, {
  privateKeyPem: key.privateKeyPem,
  ap2MandateRef: null, // optional reference stub (see limits below)
});
const result = verifyDsseReceipt(envelope, { publicKeyPem: key.publicKeyPem, keyId: key.keyId });
// result.valid === true && result.subjectDigestValid === true
```

Offline verification command for a saved envelope and public key:

```bash
node --input-type=module -e '
import fs from "node:fs";
import { verifyDsseReceipt } from "./src/interop/receipt-dsse.mjs";
const envelope = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const publicKeyPem = fs.readFileSync(process.argv[2], "utf8");
const r = verifyDsseReceipt(envelope, { publicKeyPem });
console.info(JSON.stringify({ valid: r.valid, code: r.code, signerKeyId: r.signerKeyId, subjectDigestValid: r.subjectDigestValid }, null, 2));
process.exit(r.valid ? 0 : 1);
' receipt.dsse.json receipt-key.pub.pem
```

`verifyDsseReceipt()` checks the envelope shape, the Ed25519 signature over the PAE
bytes, the in-toto Statement v1 shape, and that `subject[0].digest.sha256` still matches
the JCS SHA-256 of `predicate.receipt`. Tampered payloads fail with
`SIGNATURE_INVALID`; a receipt body swapped inside a validly signed statement fails
with `SUBJECT_DIGEST_MISMATCH`.

Honest limits of this exporter:

- **Ed25519 only** (matches `src/core/policy-signing.mjs` PEM + `keyId =
  sha256(publicKeyPem).slice(0,16)`). OpenTiara's companion-device *approval*
  attestations use ECDSA P-256 (`src/crypto/device-signing.mjs`); they are not
  convertible to a DSSE receipt here.
- `predicateType` (`https://opentiara.dev/attestation/hhp-receipt/v1`) is an
  identifier/label, not a hosted schema.
- `predicate.ap2MandateRef` is an **optional reference stub** for correlating with a
  Google Agent Payments Protocol (AP2) mandate id. OpenTiara does not implement,
  create, or certify AP2 mandates and claims no AP2 conformance.
- The envelope proves integrity and signer identity of the receipt bytes; it is not a
  hardware attestation, and key custody is the caller's responsibility.
