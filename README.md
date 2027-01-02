<p align="center">
  <img src="docs/assets/opentiara-icon.png" width="88" align="absmiddle" alt="OpenTiara">
</p>

<h1 align="center">OpenTiara</h1>

<p align="center">
  <strong>Clear approvals for AI agents.</strong><br>
  An open-source trusted surface between AI agents and the actions you cannot take back.
</p>

<p align="center">
  <a href="https://github.com/OpenAgenticFlow/tiara/releases"><img src="https://img.shields.io/github/v/release/OpenAgenticFlow/tiara?style=flat-square&amp;label=release" alt="Latest release"></a>
  <a href="https://github.com/OpenAgenticFlow/tiara/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/OpenAgenticFlow/tiara/ci.yml?style=flat-square&amp;label=CI" alt="CI"></a>
  <a href="https://www.npmjs.com/package/opentiara"><img src="https://img.shields.io/npm/v/opentiara?style=flat-square&amp;label=npm" alt="npm"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2563EB?style=flat-square" alt="License: Apache-2.0"></a>
</p>

<p align="center">
  <a href="#install-with-your-ai-agent">Install</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#what-is-in-the-box">Features</a> ·
  <a href="#honest-limits">Limits</a> ·
  <a href="#where-opentiara-fits">Where it fits</a> ·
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

**OpenTiara asks only when an action is irreversible (0 popups on reversible dev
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
   (`opentiara audit verify`) and exports as an offline-verifiable Ed25519
   DSSE/in-toto envelope (`opentiara audit export --format dsse`).

> `HHP-*` and `TIARA-STATE-V1` are protocol headers and envelopes used inside
> OpenTiara — not a separate product.

---

<a id="install-with-your-ai-agent"></a>
## Install with Your AI Agent

Paste this into Claude Code, Codex, Cursor, or any agent that can read a URL:

```text
Read https://raw.githubusercontent.com/OpenAgenticFlow/tiara/main/docs/AGENT_SETUP.md and set up OpenTiara here, following it exactly: check my OS and agents, run `setup --dry-run`, ask once, then `setup --yes --demo`, `opentiara doctor`, `opentiara shield status`, `opentiara open`.
```

**No URL fetch?** `npx -y opentiara scan` → `setup --dry-run` → ask → `setup --yes --demo` → `opentiara doctor` → `opentiara shield status` → `opentiara open` ([playbook](docs/AGENT_SETUP.md)). Global CLI: `npm i -g opentiara` or `brew install OpenAgenticFlow/tap/opentiara`.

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
npx -y opentiara demo drift        # $129 -> $199 Final Sale 409 DOM_STATE_DRIFT + disk TOCTOU + DSSE receipts
npx -y opentiara demo onboarding   # 1 synthetic tripwire block + 1 dummy approval
npx -y opentiara benchmark         # honest bypass probe (0 FP) + Node vs <10ms native tiara-rs hook latency
npx -y opentiara setup --yes       # arm detected agents + local Hub + OS shield
npx -y opentiara open              # local Console (auto-signed-in)
npx -y opentiara menubar           # optional native macOS menu bar shield
```

Both demos are synthetic and safe. `opentiara setup`, `opentiara doctor`,
`opentiara shield status`, and `opentiara open` are the same commands the playbook runs.

**1-click MCP install:** [<img src="https://img.shields.io/badge/Cursor-Install%20MCP-111827?style=flat-square" alt="Install in Cursor">](cursor://anysphere.cursor-deeplink/mcp/install?name=opentiara&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIm9wZW50aWFyYSIsIm1jcCIsIi0tYXV0by1jb25uZWN0Il19) [<img src="https://img.shields.io/badge/VS%20Code-Install%20MCP-007ACC?style=flat-square" alt="Install in VS Code">](https://insiders.vscode.dev/redirect/mcp/install?name=opentiara&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22opentiara%22%2C%22mcp%22%2C%22--auto-connect%22%5D%7D)
· **Claude Code**: `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect`
· **OpenClaw**: `openclaw mcp add opentiara -- npx -y opentiara mcp --auto-connect`

Also on PyPI (`opentiara`), crates.io (`tiara-rs` + 4 crates), Homebrew `OpenAgenticFlow/tap`, and the MCP Registry ([`server.json`](server.json)).

<p align="center">
  <img src="docs/assets/opentiara-hero-v110.gif" alt="OpenTiara v1.1 demo: $129 checkout approved on Android Pocket Inbox mutates to $199 Final Sale and is blocked with 409 DOM_STATE_DRIFT" width="100%"><br>
  <sub><strong>v1.1.0 Live Demo (Desktop Browser + Android Pocket Inbox v3):</strong> Human approves <code>$129.00 · 30-day returns</code>; page mutates to <code>$199.00 · FINAL SALE</code> before click; OpenTiara hard-stops execution with <code>409 DOM_STATE_DRIFT</code> and signs a DSSE/in-toto receipt. Reproduce locally: <code>npx -y opentiara demo drift</code>.</sub>
</p>

---

<a id="what-is-in-the-box"></a>
## What is in the box

| Area | What it does today | Status |
| :--- | :--- | :--- |
| **Approval gate + TOCTOU state binding** | Pauses irreversible actions in `PAUSED_FOR_HUMAN`; `HHP-PAGE-V1` browser snapshots (`409 DOM_STATE_DRIFT`), `TIARA-STATE-V1` shell/git/SQL/cloud/file state binding (`409 ACTION_STATE_DRIFT`), `HHP-APPROVE-V1` device signatures, DSSE/in-toto receipts (`opentiara audit export --format dsse`) | **Core** |
| **Desktop & mobile approval surface** | Local Console (`opentiara open`), Pocket Inbox Approval Card v3, native macOS/Windows/Linux dialogs, macOS menu bar (`opentiara menubar`) | **Core** |
| **MCP proxy + tool lock + Agent Hooks v0.8** | `opentiara proxy` wraps MCP servers & blocks poisoned `tools/list`, `opentiara lock` pins schemas, `opentiara hook agent-hooks` & `opentiara/interop` implement the `agent-hooks/0.8` interceptor contract | **Core** |
| **Blind auth handoff** | Blind OTP/TOTP/fill and short live takeover inject into the page without returning the secret to the model; local Keychain provider | **Core** (other vault adapters: experimental) |
| **Local tripwire hooks (Rust + Node)** | Outcome-aware rules across 9 coding agents (0 false positives on reversible dev work); automatically prefers native `tiara-rs hook` (`<10ms` cold start) when installed, with zero-dep Node fallback | **Core, best-effort** — not a security boundary |
| **Output DLP + Privacy Receipt** | Redacts common key/token patterns in hook and MCP output; local observe-only receipt of personal data the agent read or shared | **Core** |
| **Payment protocol adapters (AP2 / ACP / x402)** | `opentiara/protocols` experimental mandate/cart/challenge verification and receipt helpers | **Experimental** |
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
  binaries still require an OS sandbox. Run `npx -y opentiara benchmark` to see
  live results on your machine.
- **Native Rust vs Node hook latency.** When `tiara-rs` is installed, `setup`
  and `shield` automatically wire the native binary (`~5–9 ms` cold start,
  including loopback Hub escalation). Without `tiara-rs`, the zero-dep Node.js
  hook runs in `~44–170 ms` cold start.
- **What OpenTiara is not:** an OS sandbox, a secret vault, or an MCP scanner.
  Use it alongside those layers (see below).
- **Approval only helps if you actually look.** Gate irreversible actions, keep
  reversible work automatic, and keep the gate narrow to avoid approval fatigue.

---

<a id="where-opentiara-fits"></a>
## Where OpenTiara fits

OpenTiara is the **approval and evidence layer**. Pair it with the layers that
already solve isolation, secrets, and MCP supply chain:

| Layer | Existing tools | How OpenTiara relates |
| :--- | :--- | :--- |
| **OS sandbox / isolation** | OpenShell, `anthropics/sandbox-runtime`, `nono`, bubblewrap, Seatbelt, Docker, separate OS user | Not a replacement. OpenTiara's `opentiara yolo` wraps Seatbelt/Bubblewrap as a convenience, but real isolation belongs to the sandbox |
| **Secret vault / secret proxy** | OneCLI, Infisical agent-vault, 1Password | Works alongside. Blind handoff uses a local vault; it does not replace one |
| **MCP scanner / gateway** | `agentgateway`, `snyk/agent-scan`, toolhive, cisco mcp-scanner | Works alongside. `opentiara proxy` adds action policy and approval |
| **Destructive command hooks** | destructive_command_guard, pipelock | Same honest regex caveat; OpenTiara adds outcome-first approvals, binding, and receipts |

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
   `opentiara hook agent-hooks` and `opentiara/interop` implement the `Agent Hooks v0.8`
   interceptor contract across all 9 agents ([docs/compatibility.md](docs/compatibility.md));
   next: full host CTK certification.
3. **Standard-aligned receipts and open bypass benchmark (shipped in v1.1.0).**
   Ed25519 DSSE / in-toto receipt export & verification (`opentiara audit export --format dsse`),
   experimental AP2/ACP/x402 adapters (`opentiara/protocols`), and public `opentiara benchmark`
   corpus ship today.

Status: `v1.1.0` · Apache-2.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)) · [Milestones](https://github.com/OpenAgenticFlow/tiara/milestones) · [Security advisories](https://github.com/OpenAgenticFlow/tiara/security/advisories/new)
