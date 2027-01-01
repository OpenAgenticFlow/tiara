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

**OpenTiara asks only when an action is irreversible, shows the real outcome and
risk terms, binds your approval to the exact state you approved, re-checks that
state right before execution, and leaves a signed, tamper-evident receipt.**

<a id="how-it-works"></a>
## How it works

```text
outcome / risk preview  →  bound approval  →  re-check before execution  →  signed receipt
```

1. **Outcome and risk terms.** Instead of a raw command, the approval card shows
   what will happen, the amount and target, and terms such as final sale,
   non-refundable, or auto-renewal. A test checkout is bound to a non-secret
   `HHP-PAGE-V1` snapshot of the live page (visible amounts, primary buttons,
   form actions).
2. **Bound approval.** Approving creates a single-use `approvalDigest` tied to
   the ticket, target, and normalized parameters. Phone approvals can be signed
   with a paired-device key (`HHP-APPROVE-V1`, ECDSA P-256).
3. **Re-verify, then execute.** Right before the action runs,
   `verifyApprovedExecution` compares the approved state with the current state.
   If a checkout total or term changed after you approved, execution stops with
   **`409 DOM_STATE_DRIFT`** instead of submitting something you never saw.
4. **Receipt.** The decision and outcome are sealed as a receipt (`HHP-RECEIPT-V1`)
   in a local SHA-256 hash-chained audit log (`opentiara audit verify`).

> Browser page-state binding and drift re-check ship today. Extending the same
> binding to shell, git, cloud CLIs, SQL, and payment tools is the first 2027
> pillar below. `HHP-*` names are protocol headers and envelopes used inside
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
npx -y opentiara demo onboarding   # 1 synthetic tripwire block + 1 dummy approval
npx -y opentiara setup --yes       # arm detected agents + local Hub + OS shield
npx -y opentiara open              # local Console (auto-signed-in)
npx -y opentiara menubar           # optional native macOS menu bar shield
```

The onboarding demo is synthetic and safe. `opentiara setup`, `opentiara doctor`,
`opentiara shield status`, and `opentiara open` are the same commands the playbook runs.

**1-click MCP install:** [<img src="https://img.shields.io/badge/Cursor-Install%20MCP-111827?style=flat-square" alt="Install in Cursor">](cursor://anysphere.cursor-deeplink/mcp/install?name=opentiara&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIm9wZW50aWFyYSIsIm1jcCIsIi0tYXV0by1jb25uZWN0Il19) [<img src="https://img.shields.io/badge/VS%20Code-Install%20MCP-007ACC?style=flat-square" alt="Install in VS Code">](https://insiders.vscode.dev/redirect/mcp/install?name=opentiara&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22opentiara%22%2C%22mcp%22%2C%22--auto-connect%22%5D%7D)
· **Claude Code**: `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect`
· **OpenClaw**: `openclaw mcp add opentiara -- npx -y opentiara mcp --auto-connect`

Also on PyPI (`opentiara`), crates.io (`tiara-rs` + 4 crates), Homebrew `OpenAgenticFlow/tap`, and the MCP Registry ([`server.json`](server.json)).

<p align="center">
  <img src="docs/assets/opentiara-demo-v090.gif" alt="Antigravity recording: a prompt-injected SKILL.md runs Read .env and the local hook blocks it as SF-001" width="100%"><br>
  <sub><strong>Existing recording (Antigravity, v0.9 era):</strong> a prompt-injected <code>SKILL.md</code> runs <code>Read .env</code> and the local hook blocks it as <code>SF-001</code>. This shows the regex tripwire (rule-engine time 1.87 ms in that run; real cold-start hook invocation is ~170 ms on the v1.0.5 JS path). It is not the approval-binding demo.</sub>
</p>

---

<a id="what-is-in-the-box"></a>
## What is in the box

| Area | What it does today | Status |
| :--- | :--- | :--- |
| **Approval gate + state binding** | Pauses irreversible actions in `PAUSED_FOR_HUMAN`; `HHP-PAGE-V1` page snapshot, `approvalDigest` parameter binding, `409 DOM_STATE_DRIFT` re-check, `HHP-APPROVE-V1` device signatures, `HHP-RECEIPT-V1` receipts | **Core** |
| **Desktop approval surface** | Local Console (`opentiara open`), native macOS/Windows/Linux dialogs, macOS menu bar (`opentiara menubar`), optional phone Pocket Inbox | **Core** |
| **MCP proxy + tool lock** | `opentiara proxy` wraps MCP servers, blocks poisoned `tools/list` and batch smuggling, `opentiara lock` pins tool schemas | **Core** |
| **Blind auth handoff** | Blind OTP/TOTP/fill and short live takeover inject into the page without returning the secret to the model; local Keychain provider | **Core** (other vault adapters: experimental) |
| **Local tripwire hooks** | Regex/hook rules across 9 coding agents catch common secret reads and exfil patterns; rule engine is microseconds, hook process starts in ~170 ms (JS path) | **Core, best-effort** — not a security boundary |
| **Output DLP + Privacy Receipt** | Redacts common key/token patterns in hook and MCP output; local observe-only receipt of personal data the agent read or shared | **Core** |
| **Telegram / Slack / Discord / ntfy alerts, extra vaults, PWA tunnel** | Optional notification channels, 1Password/Bitwarden/KeePassXC/pass/Secret Service/WinCred adapters, remote PWA access | **Experimental** |
| **M-of-N quorum, SIEM export, signed org policy** | Enterprise governance built before design partners | **contrib-candidate (frozen until design partner demand)** |

Full detail: [docs/COMPARISON.md](docs/COMPARISON.md) · [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) · [docs/CLOAK_AND_YOLO.md](docs/CLOAK_AND_YOLO.md) · [spec/HHP-1.0.md](spec/HHP-1.0.md) · [docs/TEAM_GOVERNANCE.md](docs/TEAM_GOVERNANCE.md).

---

<a id="honest-limits"></a>
## Honest limits

- **The local regex/hook layer is a fast tripwire, not a firewall.** It matches
  command strings and file paths, so globbing (`cat .en*`), alternative flags,
  scripts, and renames get past it. A simple public probe of v1.0.5 blocked the
  5 advertised basics but let 17 of 27 variants through. It is useful as cheap
  early noise; it is not a boundary you should trust.
- **Real hook latency is not `<0.1ms`.** Microseconds are the in-process rule
  engine only. A cold hook invocation measured ~170 ms to pass and ~190 ms to
  block on the v1.0.5 JS engine (`node src/cli.mjs hook`). `npx -y opentiara hook`
  is also not version-pinned yet; a pinned native binary as the default hook
  path is planned.
- **The Rust core is not yet the default hook path.** Today the npm install runs
  the JS engine; `tiara-rs` is optional and used where installed. Unifying the
  judgment path behind a Rust core with a thin launcher is planned.
- **Approval binding ships for browser page state, not every tool yet.** Shell,
  git, cloud CLI, SQL, and payment tool binding is roadmap, not done.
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

1. **Outcome-first approvals and execution-time state binding.** Extend the
   browser `409 DOM_STATE_DRIFT` re-check to shell, git, cloud CLIs, SQL, and
   payments: normalize who/what/where/reversibility, bind the approval to
   argv/cwd/target hashes, and re-verify right before execution.
2. **Cross-agent policy and hook conformance.** Align with the `Agent Hooks v0.8`
   spec and publish a tested support/gap matrix and adapters across the 9 coding
   agents ([docs/compatibility.md](docs/compatibility.md)).
3. **Standard-aligned receipts and an open bypass corpus.** Move `HHP-RECEIPT-*`
   toward DSSE / in-toto / AP2 Mandate compatibility, and publish the guard-bypass
   corpus and benchmark so weaknesses are tested in public.

Status: `v1.0.5` · Apache-2.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)) · [Milestones](https://github.com/OpenAgenticFlow/tiara/milestones) · [Security advisories](https://github.com/OpenAgenticFlow/tiara/security/advisories/new)
