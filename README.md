<p align="center">
  <img src="docs/assets/openveto-icon.svg" width="88" align="absmiddle" alt="OpenVeto">
</p>

<h1 align="center">OpenVeto</h1>

<p align="center">
  <strong>Clear approvals for AI agents.</strong><br>
  An open-source trusted surface between AI agents and the actions you cannot take back.
</p>

<p align="center">
  <a href="https://github.com/OpenAgenticFlow/openveto/releases"><img src="https://img.shields.io/github/v/release/OpenAgenticFlow/openveto?style=flat-square&amp;label=release" alt="Latest release"></a>
  <a href="https://github.com/OpenAgenticFlow/openveto/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/OpenAgenticFlow/openveto/ci.yml?style=flat-square&amp;label=CI" alt="CI"></a>
  <a href="https://www.npmjs.com/package/openveto"><img src="https://img.shields.io/npm/v/openveto?style=flat-square&amp;label=npm" alt="npm"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2563EB?style=flat-square" alt="License: Apache-2.0"></a>
</p>

<p align="center">
  <a href="#install-with-your-ai-agent">Install</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#what-is-in-the-box">Features</a> ·
  <a href="#honest-limits">Limits</a> ·
  <a href="#where-openveto-fits">Where it fits</a> ·
  <a href="#roadmap-2027">Roadmap</a>
</p>

---

## The problem

Agents now run shells and your logged-in browser. An approval dialog that shows
`rm -rf build` or `POST /checkout` asks you to judge the command, not the outcome.
Research on approval prompts (a 40,000-round game study published in 2026) found
people missed about 1 in 3 threats and approved familiar-looking commands the most.
Sandboxes do not fix this: they limit where code runs, not whether this payment,
send, or delete is the one you meant.

**OpenVeto asks only when an action is irreversible (0 popups on reversible dev
work), shows the real outcome and risk terms, binds your approval to the exact
state you approved, re-checks that state right before execution (`409
DOM_STATE_DRIFT` / `409 ACTION_STATE_DRIFT`), and leaves an offline-verifiable
DSSE/in-toto signed receipt.**

<a id="how-it-works"></a>
## How it works

```text
outcome / risk preview  →  bound approval  →  re-check before execution  →  signed DSSE receipt
```

1. **Outcome and risk terms.** Reversible dev work (`rm -rf node_modules dist`,
   local docs) runs with 0 popups. For irreversible actions, the approval card
   shows what will happen, the amount and target, and live terms such as final
   sale, non-refundable, or auto-renewal — bound to a non-secret `HHP-PAGE-V1`
   page snapshot or `TIARA-STATE-V1` action/file/git state digest.
2. **Bound approval.** Approving creates a single-use `approvalDigest` tied to
   the ticket, target, and normalized parameters. Phone approvals can be signed
   with a paired-device key (`HHP-APPROVE-V1`, ECDSA P-256).
3. **Re-verify, then execute.** Right before the action runs,
   `verifyApprovedExecution` / `verifyActionBinding` compares the approved state
   with the live state. If a checkout total or term mutates (`$129 → $199 Final
   Sale`) or a script/file/git HEAD changes on disk after you approved, execution
   hard-stops with **`409 DOM_STATE_DRIFT`** or **`409 ACTION_STATE_DRIFT`**.
4. **Signed receipt.** Every decision and drift block is sealed as a receipt
   (`HHP-RECEIPT-V1`) in a local SHA-256 hash-chained audit log
   (`openveto audit verify`) and exports as an offline-verifiable Ed25519
   DSSE/in-toto envelope (`openveto audit export --format dsse`).

> `HHP-*` and `TIARA-STATE-V1` are protocol headers and envelopes used inside
> OpenVeto — not a separate product.

---

<a id="install-with-your-ai-agent"></a>
## Install with Your AI Agent

Paste this into Claude Code, Codex, Cursor, or any agent that can read a URL:

```text
Read https://raw.githubusercontent.com/OpenAgenticFlow/openveto/main/docs/AGENT_SETUP.md and set up OpenVeto here, following it exactly: check my OS and agents, run `setup --dry-run`, ask once, then `setup --yes --demo`, `openveto doctor`, `openveto shield status`, `openveto open`.
```

**No URL fetch?** `npx -y openveto scan` → `setup --dry-run` → ask → `setup --yes --demo` → `openveto doctor` → `openveto shield status` → `openveto open` ([playbook](docs/AGENT_SETUP.md)). Global CLI: `npm i -g openveto` or `brew install OpenAgenticFlow/tap/openveto`.

<table align="center">
<tr>
<td align="center"><a href="docs/install/claude-code.md"><img src="docs/assets/agents/claude-code.svg" width="22" height="22" align="absmiddle" alt=""><br><sub><b>Claude Code</b></sub></a></td>
<td align="center"><a href="docs/install/antigravity.md"><img src="docs/assets/agents/antigravity.svg" width="22" height="22" align="absmiddle" alt=""><br><sub><b>Antigravity</b></sub></a></td>
<td align="center"><a href="docs/install/codex.md"><img src="docs/assets/agents/codex.svg" width="22" height="22" align="absmiddle" alt=""><br><sub><b>Codex</b></sub></a></td>
<td align="center"><a href="docs/install/gemini-cli.md"><img src="docs/assets/agents/gemini-cli.svg" width="22" height="22" align="absmiddle" alt=""><br><sub><b>Gemini CLI</b></sub></a></td>
<td align="center"><a href="docs/install/cursor.md"><img src="docs/assets/agents/cursor.svg" width="22" height="22" align="absmiddle" alt=""><br><sub><b>Cursor</b></sub></a></td>
<td align="center"><a href="docs/install/windsurf.md"><img src="docs/assets/agents/windsurf.svg" width="22" height="22" align="absmiddle" alt=""><br><sub><b>Windsurf</b></sub></a></td>
<td align="center"><a href="docs/install/github-copilot.md"><img src="docs/assets/agents/github-copilot.svg" width="22" height="22" align="absmiddle" alt=""><br><sub><b>Copilot</b></sub></a></td>
<td align="center"><a href="docs/install/cline.md"><img src="docs/assets/agents/cline.svg" width="22" height="22" align="absmiddle" alt=""><br><sub><b>Cline</b></sub></a></td>
<td align="center"><a href="docs/install/openclaw.md"><img src="docs/assets/agents/openclaw.svg" width="22" height="22" align="absmiddle" alt=""><br><sub><b>OpenClaw</b></sub></a></td>
</tr>
</table>

Each logo opens its dedicated install page; or use the <a href="docs/install.html">single-page installer</a>.
Per-agent hook events, gaps, and the current `Agent Hooks v0.8` alignment are in
[docs/compatibility.md](docs/compatibility.md).

---

<a id="try-it-in-15-seconds"></a>
## Try It in 15 Seconds

Node 22+, no clone, no `node_modules`:

```bash
npx -y openveto demo real-pay     # x402 HTTP 402 wallet swap + DOM drift -> 409 VETO + DSSE receipt
npx -y openveto demo drift        # $129 -> $199 Final Sale 409 DOM_STATE_DRIFT + disk TOCTOU + DSSE receipts
npx -y openveto demo onboarding   # 1 synthetic tripwire block + 1 dummy approval
npx -y openveto benchmark         # honest bypass probe (0 FP) + Node vs <10ms native veto-rs hook latency
npx -y openveto setup --yes       # arm detected agents + local Hub + OS shield
npx -y openveto open              # local Console (auto-signed-in)
npx -y openveto menubar           # optional native macOS menu bar shield
```

Both demos are synthetic and safe. `openveto setup`, `openveto doctor`,
`openveto shield status`, and `openveto open` are the same commands the playbook runs.

**1-click MCP install:** [<img src="https://img.shields.io/badge/Cursor-Install%20MCP-111827?style=flat-square" alt="Install in Cursor">](cursor://anysphere.cursor-deeplink/mcp/install?name=openveto&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIm9wZW52ZXRvIiwibWNwIiwiLS1hdXRvLWNvbm5lY3QiXX0=) [<img src="https://img.shields.io/badge/VS%20Code-Install%20MCP-007ACC?style=flat-square" alt="Install in VS Code">](https://insiders.vscode.dev/redirect/mcp/install?name=openveto&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22openveto%22%2C%22mcp%22%2C%22--auto-connect%22%5D%7D)
· **Claude Code**: `claude mcp add openveto -- npx -y openveto mcp --auto-connect`
· **OpenClaw**: `openclaw mcp add openveto -- npx -y openveto mcp --auto-connect`

Also on PyPI (`openveto`), crates.io (`veto-rs` + 4 crates), Homebrew `OpenAgenticFlow/tap`, and the MCP Registry ([`server.json`](server.json)).

<p align="center">
  <img src="docs/assets/openveto-hero.png" alt="OpenVeto v1.1: 01 Agent Execution (0 popups on safe work) -> 02 Outcome Approval ($129.00, 30-day returns, HHP-APPROVE-V1 P-256) -> 03 Pre-Execution Re-Check (409 DOM_STATE_DRIFT veto on $199 Final Sale + Ed25519 DSSE Receipt)" width="100%"><br>
  <sub><strong>v1.1.0 Outcome Approval &amp; Drift Veto:</strong> Safe dev work runs with 0 popups; human approves <code>$129.00 · 30-day returns</code>; if live state mutates to <code>$199.00 · FINAL SALE</code> before execution, OpenVeto hard-vetoes with <code>409 DOM_STATE_DRIFT</code> and seals an Ed25519 DSSE/in-toto receipt. Reproduce locally: <code>npx -y openveto demo drift</code>.</sub>
</p>

---

<a id="what-is-in-the-box"></a>
## What is in the box

| Area | What it does today | Status |
| :--- | :--- | :--- |
| **Approval gate + TOCTOU state binding** | Pauses irreversible actions in `PAUSED_FOR_HUMAN`; `HHP-PAGE-V1` browser snapshots (`409 DOM_STATE_DRIFT`), `TIARA-STATE-V1` shell/git/SQL/cloud/file state binding (`409 ACTION_STATE_DRIFT`), `HHP-APPROVE-V1` device signatures, DSSE/in-toto receipts (`openveto audit export --format dsse`) | **Core** |
| **Desktop & mobile approval surface** | Local Console (`openveto open`), Pocket Inbox Approval Card v3, native macOS/Windows/Linux dialogs, macOS menu bar (`openveto menubar`) | **Core** |
| **MCP proxy + tool lock + Agent Hooks v0.8** | `openveto proxy` wraps MCP servers & blocks poisoned `tools/list`, `openveto lock` pins schemas, `openveto hook agent-hooks` & `openveto/interop` implement the `agent-hooks/0.8` interceptor contract | **Core** |
| **Blind auth handoff** | Blind OTP/TOTP/fill and short live takeover inject into the page without returning the secret to the model; local Keychain provider | **Core** (other vault adapters: experimental) |
| **Local tripwire hooks (Rust + Node)** | Outcome-aware rules across 9 coding agents (0 false positives on reversible dev work); automatically prefers native `veto-rs hook` (`<10ms` cold start) when installed, with zero-dep Node fallback | **Core, best-effort** — not a security boundary |
| **Output DLP + Privacy Receipt** | Redacts common key/token patterns in hook and MCP output; local observe-only receipt of personal data the agent read or shared | **Core** |
| **Payment protocol adapters (AP2 / ACP / x402)** | `openveto/protocols` experimental mandate/cart/challenge verification and receipt helpers | **Experimental** |
| **Telegram / Slack / Discord / ntfy alerts, extra vaults, PWA tunnel** | Optional notification channels, 1Password/Bitwarden/KeePassXC/pass/Secret Service/WinCred adapters, remote PWA access | **Experimental** |
| **M-of-N quorum, SIEM export, signed org policy** | Enterprise governance built before design partners | **contrib-candidate (frozen until design partner demand)** |

Full detail: [docs/COMPARISON.md](docs/COMPARISON.md) · [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) · [docs/CLOAK_AND_YOLO.md](docs/CLOAK_AND_YOLO.md) · [spec/HHP-1.0.md](spec/HHP-1.0.md) · [docs/TEAM_GOVERNANCE.md](docs/TEAM_GOVERNANCE.md).

---

<a id="honest-limits"></a>
## Honest limits

- **The local regex/hook layer is a fast tripwire, not a firewall.** Even though
  v1.1.0 eliminates false positives on reversible dev commands (`0 FP`) and
  catches globs, `tar`/`cp`, `git push +main`, `git clean -fdx`, `TRUNCATE`, and
  `aws s3 rb`, dynamic script code (`python3 -c 'chr(...)'`) and opaque compiled
  binaries still require an OS sandbox. Run `npx -y openveto benchmark` to see
  live results on your machine.
- **Native Rust vs Node hook latency.** When `veto-rs` is installed, `setup`
  and `shield` automatically wire the native binary (`~5–9 ms` cold start,
  including loopback Hub escalation). Without `veto-rs`, the zero-dep Node.js
  hook runs in `~44–170 ms` cold start.
- **What OpenVeto is not:** an OS sandbox, a secret vault, or an MCP scanner.
  Use it alongside those layers (see below).
- **Approval only helps if you actually look.** Gate irreversible actions, keep
  reversible work automatic, and keep the gate narrow to avoid approval fatigue.

---

<a id="where-openveto-fits"></a>
## Where OpenVeto fits

OpenVeto is the **approval and evidence layer**. Pair it with the layers that
already solve isolation, secrets, and MCP supply chain:

| Layer | Existing tools | How OpenVeto relates |
| :--- | :--- | :--- |
| **OS sandbox / isolation** | OpenShell, `anthropics/sandbox-runtime`, `nono`, bubblewrap, Seatbelt, Docker, separate OS user | Not a replacement. OpenVeto's `openveto yolo` wraps Seatbelt/Bubblewrap as a convenience, but real isolation belongs to the sandbox |
| **Secret vault / secret proxy** | OneCLI, Infisical agent-vault, 1Password | Works alongside. Blind handoff uses a local vault; it does not replace one |
| **MCP scanner / gateway** | `agentgateway`, `snyk/agent-scan`, toolhive, cisco mcp-scanner | Works alongside. `openveto proxy` adds action policy and approval |
| **Destructive command hooks** | destructive_command_guard, pipelock | Same honest regex caveat; OpenVeto adds outcome-first approvals, binding, and receipts |

Full comparison, including early receipt projects and phone-approval tools:
[docs/COMPARISON.md](docs/COMPARISON.md).

More docs: [FAQ](docs/FAQ.md) · [Security architecture](docs/SECURITY_ARCHITECTURE.md) · [What leaves your machine](docs/WHAT_LEAVES_YOUR_MACHINE.md) · [Privacy Receipt](docs/PRIVACY_RECEIPT.md) · [Security Gauntlet](docs/SECURITY_GAUNTLET.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md).

---

<a id="roadmap-2027"></a>
## Roadmap (2027)

1. **Outcome-first approvals and execution-time state binding (shipped in v1.1.0).**
   Browser `409 DOM_STATE_DRIFT` and shell/git/cloud/SQL/file `409 ACTION_STATE_DRIFT`
   (`TIARA-STATE-V1`) ship today; next: live Kubernetes/cloud dry-run diff previews.
2. **Cross-agent policy and hook conformance (v0.8 interceptor shipped in v1.1.0).**
   `openveto hook agent-hooks` and `openveto/interop` implement the `Agent Hooks v0.8`
   interceptor contract across all 9 agents ([docs/compatibility.md](docs/compatibility.md));
   next: full host CTK certification.
3. **Standard-aligned receipts and open bypass benchmark (shipped in v1.1.0).**
   Ed25519 DSSE / in-toto receipt export & verification (`openveto audit export --format dsse`),
   experimental AP2/ACP/x402 adapters (`openveto/protocols`), and public `openveto benchmark`
   corpus ship today.

Status: `v1.1.0` · Apache-2.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)) · [Milestones](https://github.com/OpenAgenticFlow/openveto/milestones) · [Security advisories](https://github.com/OpenAgenticFlow/openveto/security/advisories/new)
