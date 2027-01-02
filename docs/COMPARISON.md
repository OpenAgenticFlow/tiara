# How OpenTiara Compares (2027)

**OpenTiara is an open-source Trusted Surface — the human approval layer between
an AI agent and an irreversible action.** Its line is: *Clear approvals for AI
agents.* Ask only when an action cannot be undone, show the real outcome and
risk terms instead of a raw command, bind the approval to the exact state you
approved, re-check it before execution, and leave a signed, tamper-evident
receipt.

It is **not** an OS sandbox, **not** a secret vault, and **not** an MCP scanner.
Those layers are already well served; OpenTiara is built to sit beside them.

> Star counts below were read from the GitHub API on 2027-01-01 and are a
> snapshot, not a ranking. The local regex/hook layer is a fast tripwire, not a
> security boundary — simple variants bypass it.

---

## The gap OpenTiara targets

| Layer | Established projects (2027-01-01) | OpenTiara's position |
| :--- | :--- | :--- |
| **OS sandbox / isolation** | OpenShell (22.9k), `anthropics/sandbox-runtime` (8.8k), `nono` (5.7k), bubblewrap, Seatbelt, Docker, separate OS user | Integrate, do not compete. Sandboxes limit where code runs; they do not decide whether this payment, send, or delete is the one the user meant. |
| **Destructive-command / firewall hooks** | `destructive_command_guard` (6.5k), `pipelock` (1.1k) | Same honest regex limits. OpenTiara keeps its hooks as a cheap tripwire and puts the value in outcome-first approval, state binding, and receipts. |
| **Secret vaults / secret proxies** | OneCLI (3.8k), Infisical agent-vault (2.7k), 1Password | Work alongside. OpenTiara's blind handoff uses a local vault and never returns the secret to the model; it is not a vault replacement. |
| **MCP scanning / gateways** | `agentgateway` (7.2k), `snyk/agent-scan` (3.4k), toolhive (2.4k), cisco mcp-scanner (1.2k) | Work alongside. `opentiara proxy` adds action policy and approval on top of MCP transports. |
| **Phone approval** | Claude Code Remote Control (built in, Claude only), HumanLayer (13.1k, coding workspace) | Agent-agnostic approval surface with binding and receipts; Claude-only or workspace-only tools leave other agents open. |
| **Approval binding + evidence** | Early projects only, e.g. `asqav-sdk` (618), `obsigna` (23) | The least crowded spot. OpenTiara ships `HHP-PAGE-V1` (`409 DOM_STATE_DRIFT`), `TIARA-STATE-V1` (`409 ACTION_STATE_DRIFT`), signed approvals, and offline-verifiable DSSE/in-toto receipts. |
| **Cross-agent policy / hooks** | No established project found | 9 agent adapters + `Agent Hooks v0.8` interceptor (`opentiara hook agent-hooks`, [docs/compatibility.md](compatibility.md)). |
| **Open guard-bypass benchmark** | No public corpus found | Public honest probe (`opentiara benchmark`, `examples/bypass-probe/probe.mjs`) reports 0 false positives, caught variants, kernel-only bypasses, and Node vs native Rust cold-start latency. |

---

## Capability comparison

| Dimension | Manual hooks / containers | Claude Code `/rc` | 1Password + Browserbase | **OpenTiara** |
| :--- | :--- | :--- | :--- | :--- |
| **Primary role** | Ad-hoc regexes or heavy VM sandboxes | Remote terminal/session control (Claude only) | Commercial vault inside a hosted cloud browser | **Approval layer with outcome preview, bound approval, re-check, receipts** |
| **Outcome-first approval** | Raw command text | Terminal prompts | Vendor flow | **Outcome, amount, target, and risk terms (final sale, non-refundable, auto-renewal) on the card** |
| **Approval bound to state** | None | Session transcript | Vendor logs | **`HHP-PAGE-V1` page snapshot + `approvalDigest`; re-check before execution → `409 DOM_STATE_DRIFT`** |
| **Signed approval & receipt** | None | Session transcript | Vendor audit logs | **`HHP-APPROVE-V1` device signature, `HHP-RECEIPT-V1` in a SHA-256 hash-chained `audit.jsonl`** |
| **Local tripwire (regex hooks)** | Ad-hoc regexes | Prompt only | None for local CLI | **9 agent adapters, normalization, `SKILL.md:line` attribution. Bypassable — not a security boundary** |
| **MCP `tools/list` poisoning** | None | None | None | **`opentiara proxy` blocks poisoned tool descriptions before the model sees them; `opentiara lock` pins schemas** |
| **Output DLP** | None | None | None | **Redacts common key/token patterns in hook and MCP output (pattern-based, not exhaustive)** |
| **Blind 2FA / fill / takeover** | Manual at desk | Manual at desk | Hosted browser, paid | **Local Chrome handoff; secrets are injected into the page, not returned to the model** |
| **Hosting & privacy** | Local | Anthropic cloud relay | Cloud browser, vendor lock-in | **Apache-2.0 · local-first · no telemetry · zero npm runtime deps (`dependencies: {}`)** |

> **Rule of thumb:** keep an OS sandbox for isolation, a vault or secret proxy
> for credentials, and an MCP gateway/scanner for supply chain. Put **OpenTiara**
> in front of irreversible actions so the user sees the outcome, approves the
> exact state, and gets a receipt.

---

## What is core vs. experimental vs. frozen

| Area | Status |
| :--- | :--- |
| Approval gate, `HHP-PAGE-V1` (`409 DOM_STATE_DRIFT`), `TIARA-STATE-V1` (`409 ACTION_STATE_DRIFT`), `HHP-APPROVE-V1`, DSSE/in-toto `HHP-RECEIPT-V1`, local audit chain | **Core** |
| Desktop surface (Console, Pocket Inbox v3, native dialogs, macOS menu bar), optional phone Pocket Inbox | **Core** |
| MCP proxy, `opentiara lock`, MCP elicitation bridging, `Agent Hooks v0.8` interceptor (`opentiara/interop`) | **Core** |
| Blind OTP / TOTP / fill, live takeover, local Keychain path | **Core** |
| Local tripwire hooks (native `tiara-rs` + Node fallback), output DLP, Privacy Receipt, `opentiara scan`/`score`/`benchmark` | **Core, best-effort** |
| Payment protocol adapters (`opentiara/protocols`: AP2, ACP, x402); Telegram, Slack, Discord, ntfy channels; extra vault adapters; PWA tunnel | **Experimental** |
| M-of-N quorum, SIEM export, signed org policy | **contrib-candidate (frozen until design partner demand)** |

---

## Supported engines and transports

- **Lifecycle hooks (9 coding agents):** Claude Code, Antigravity, OpenAI Codex
  CLI, Gemini CLI, Cursor, Windsurf, GitHub Copilot / VS Code, Cline, OpenClaw.
  Hook paths, events, wire contracts and gaps are listed in
  [docs/compatibility.md](compatibility.md).
- **MCP (any client):** `opentiara mcp` (stdio) or authenticated Streamable HTTP
  `POST /mcp` for Docker/VM/remote workflows.
- **Browser agents:** `browser-use` and Playwright MCP through the loopback
  Blind CDP proxy (`--cdp-proxy-port 9223`) and `opentiara proxy`.
- **Non-MCP callers:** `POST /api/handoffs` and SSE `GET /api/events`, plus the
  Python SDK (`sdk/python/`).

Protocol details: [`spec/HHP-1.0.md`](../spec/HHP-1.0.md). `HHP-*` are protocol
headers and envelopes used by OpenTiara, not a separate product name.

---

## Complementary financial guardrails: capped virtual cards + blind fill

OpenTiara's local `SpendingLedger` scope is frozen as a defense-in-depth
guardrail. Local software cannot replace **issuer-enforced** spend controls — if
an agent runs on a compromised machine or hits a deceptive merchant, the hard
ceiling should live at your card issuer.

1. **Issue a single-merchant, capped virtual card** (for example via Stripe
   Issuing, Privacy.com, or your bank's virtual card API) with strict
   per-transaction and monthly limits.
2. **Store the card number / CVC in your local vault** (macOS Keychain or a
   supported vault adapter) — not in prompts, `.env` files, or agent memory.
3. **Pin the vault reference to the exact merchant origin** in
   `~/.opentiara/policy.yaml`:
   ```yaml
   critical_origins:
     - "https://checkout.merchant.example"
   hard_freeze_critical_origins: true
   strict_vault_bindings: true
   vault_bindings:
     "op://Agents/MerchantCard/number":
       - "https://checkout.merchant.example"
   ```
4. **Inject blindly and verify drift before submit:** the agent calls
   `tiara_request_blind_fill`; OpenTiara captures a non-secret `HHP-PAGE-V1`
   snapshot (`visibleAmounts`, `primaryButtons`, `formActions`) and pauses in
   `PAUSED_FOR_HUMAN`. After approval, `verifyApprovedExecution` blocks with
   `409 DOM_STATE_DRIFT` if checkout text or amounts changed. The issuer enforces
   the hard dollar ceiling regardless.

---

## iOS 2FA recipe: prefer `tiara_request_blind_totp` over SMS

On iOS, automatic background SMS forwarding needs iOS Shortcuts automations,
and SMS codes are slower and exposed to SIM-swap risk. When a site supports an
authenticator app (RFC 6238 TOTP), prefer `tiara_request_blind_totp`:

1. Store the TOTP seed (or a `vault_ref`) in your local vault.
2. Call `tiara_request_blind_totp` — OpenTiara generates the current 6-digit
   RFC 6238 code locally in RAM, pins `location.origin`, injects it directly into
   the masked OTP field (with optional `auto_submit`), and wipes the code.
3. Reserve **SMS Blind OTP** for services that refuse TOTP, and **live takeover**
   (`tiara_request_takeover`) for Passkeys, Cloudflare Turnstile, CAPTCHAs, and
   bank app-push prompts.
