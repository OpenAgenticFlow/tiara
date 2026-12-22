# OpenTiara — The Open-Source Human Sidecar (MCP) for AI Agents

<p align="center">
  <a href="#quickstart"><img src="https://img.shields.io/badge/version-v0.4.0%20%C2%B7%20MCP%20%2B%20tiara--rs-0EA5E9?style=flat-square" alt="Version: v0.4.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2563EB?style=flat-square" alt="License: Apache-2.0"></a>
  <a href="spec/HHP-1.0.md"><img src="https://img.shields.io/badge/protocol-HHP%20v1.0%20%2B%20MCP-8B5CF6?style=flat-square" alt="Protocol: HHP v1.0 + MCP"></a>
  <a href="docs/WHAT_LEAVES_YOUR_MACHINE.md"><img src="https://img.shields.io/badge/security-zero--dep%20%7C%200%20B%20to%20LLM%20%7C%20zero%20telemetry-059669?style=flat-square" alt="Zero-Dep | 0 B to LLM | Zero Telemetry"></a>
</p>

**AI handles 90%. Your phone handles the last 10%.**

OpenTiara is a zero-dependency, local-first **Human Sidecar & MCP server ([`HHP v1.0`](spec/HHP-1.0.md))** that wakes your phone browser *only* when your agent hits a **Passkey, Cloudflare Turnstile, App-Push / SMS 2FA, or irreversible checkout/delete** — with **0 secret bytes to LLMs**, **zero cloud**, and **zero telemetry**.

<p align="center">
  <a href="docs/assets/opentiara-demo-15s.mp4">
    <img src="docs/assets/opentiara-demo.webp" alt="OpenTiara Live Sidecar Demo — AI pauses at 2FA/Takeover, phone resolves with 0 B secret to LLM" width="100%">
  </a>
</p>

<p align="center">
  <em>Watch: <a href="docs/assets/opentiara-demo-15s.mp4"><strong>15s Launch Cut (1080p 16:9)</strong></a> · <a href="docs/assets/opentiara-demo-9x16.mp4">14.6s Mobile Cut (9:16)</a> · <a href="docs/assets/opentiara-demo.mp4">21s Full Walkthrough</a> (<a href="docs/LAUNCH_DEMO.md">demo kit</a>)</em>
</p>

---

## Quickstart

Zero `git clone`, zero `node_modules`, zero mobile app install (Node.js 22+):

```bash
# 1. 30-second guided setup: auto-connects Claude Code / Cursor, prints QR & runs 10s phone test
npx -y opentiara

# Or run the local 2FA + Passkey/Turnstile + Takeover sandbox directly (auto-launches Chrome)
npx -y opentiara harness --launch-chrome

# Or attach directly to Claude Code in 1 line (or browser-use / Playwright MCP)
claude mcp add opentiara -- npx -y opentiara mcp --auto-connect
```

**1-Click IDE & Plugin Install:**
[<img src="https://img.shields.io/badge/Cursor-Install%20MCP-111827?style=flat-square" alt="Install in Cursor">](cursor://anysphere.cursor-deeplink/mcp/install?name=opentiara&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIm9wZW50aWFyYSIsIm1jcCIsIi0tYXV0by1jb25uZWN0Il19)
[<img src="https://img.shields.io/badge/VS%20Code-Install%20MCP-007ACC?style=flat-square" alt="Install in VS Code">](https://insiders.vscode.dev/redirect/mcp/install?name=opentiara&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22opentiara%22%2C%22mcp%22%2C%22--auto-connect%22%5D%7D)
· **Claude Code Plugin**: `/plugin marketplace add openkeep/opentiara` → `/plugin install opentiara@openkeep`
· **MCP Registry**: [`io.github.openkeep/opentiara`](server.json)

---

## Built for Real-World Web Blockers (Passkeys · Turnstile · App-Push)

Modern sites rarely stop at a 6-digit SMS code. OpenTiara solves the blockers that break headless agents:

- **Passkeys, Cloudflare Turnstile & App-Push (간편인증)** — Reuse your logged-in **isolated local Chrome session** (`--launch-chrome` / `--auto-connect`) and clear human gates in **5 seconds** via scoped **Live Touch Takeover** (`tiara_request_takeover`) from your phone browser. Cookies and Passkey assertions never leave your machine ([`workflows/passkey-turnstile-takeover.yaml`](workflows/passkey-turnstile-takeover.yaml)).
- **Zero-Knowledge Blind Vault & SMS OTP** — Inject local credentials (`macOS Keychain`, `Bitwarden`, `1Password`, `Linux Secret Service`, `Windows CredMan`) and origin-pinned OTPs directly into Chrome DOM with **0 plaintext bytes** in LLM prompts, MCP `stdout`, or SSE logs.
- **Hardcoded `PAUSED_FOR_HUMAN` Brake** — Irreversible actions (`pay`, `transfer`, `checkout`, `delete`, `send_email`, `confirm_booking`, `grant_oauth`) freeze automatically until you tap **Approve** on your phone.

---

## 3 Core Agent Integrations

| Agent | Transport | Setup |
| :--- | :--- | :--- |
| **Claude Code** | MCP `stdio` + fail-closed `PreToolUse` Hook | `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect` · [`integrations/claude-code/`](integrations/claude-code/README.md) |
| **`browser-use` (Python)** | Zero-dep Python 3 client + Blind CDP Proxy (`--cdp-proxy-port 9223`) | [`integrations/browser-use/`](integrations/browser-use/README.md) |
| **Playwright MCP** | Side-by-side MCP sharing isolated local Chrome CDP | [`integrations/playwright-mcp/`](integrations/playwright-mcp/README.md) |

Also compatible with **Cursor, Windsurf, OpenClaw, Freefall, DeskDive, Docker/VM agents (`POST /mcp`), and Ollama** — see [`integrations/README.md`](integrations/README.md) and [`docs/COMPARISON.md`](docs/COMPARISON.md).

---

## Zero-Install Mobile Onboarding

You do **not** need to install an app to start:

| Tier | Channel | Setup | Best For |
| :---: | :--- | :--- | :--- |
| **1 (Default)** | **Phone Browser PWA + Lock-Screen Push** | Scan QR → tap **Enable Lock-Screen Push** (VAPID Web Push) | **Zero app install** — lock-screen wakeup, 5s Live Touch Takeover, 1-tap `PAUSED_FOR_HUMAN` approvals |
| **2 (Optional)** | **`ntfy` / Telegram** | Set `OPENTIARA_NTFY_TOPIC` or `OPENTIARA_TELEGRAM_BOT_TOKEN` | Lock-screen push alerts + HMAC-signed remote Approve/Reject |
| **3 (Power User)** | **Android APK / iOS Shortcuts & SwiftUI** | Optional [`mobile/android/`](mobile/android/) or [`mobile/ios/`](mobile/ios/) | Background Blind-OTP relay, Dynamic Island Live Activities & hardware-signed approvals |

Full setup guide: [`docs/MOBILE_ONBOARDING.md`](docs/MOBILE_ONBOARDING.md).

---

## Zero-Friction Chrome CDP & Diagnostics

Never manually restart your main Chrome with debugging flags again:

```bash
# Auto-launch an isolated loopback Chrome profile (~/.opentiara-chrome-profile)
npx -y opentiara start --launch-chrome

# Or attach to Chrome 136+ chrome://inspect/#remote-debugging via DevToolsActivePort
npx -y opentiara start --auto-connect

# Diagnose Node, Chrome binary, CDP tabs, active Hub & 5G tunnels in 1 command
npx -y opentiara doctor
```

---

## Live Sidecar Studio & Deep Dives

<p align="center">
  <img src="docs/assets/opentiara-desktop-studio.png" alt="OpenTiara Split-Brain Live Sidecar Studio — AI Agent MCP Wire (0 B to LLM), MacBook Chrome Viewport, and Pocket Inbox PAUSED_FOR_HUMAN" width="100%">
</p>

- **Normative Protocol Spec**: [`spec/HHP-1.0.md`](spec/HHP-1.0.md) & [`spec/hhp-1.0.schema.json`](spec/hhp-1.0.schema.json) (`npm run conformance` verifies Node.js & Rust `tiara-rs`)
- **Security Architecture & Pure-Rust `tiara-rs`**: [`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md) (`tiara-e2e-v1`, `tiara-cdp-proxy`, `HHP-APPROVE-V1`, `< 100 LOC` `tiara-guard`, Homebrew & `cargo add tiara-guard`)
- **Comparison & Full Compatible Engine List**: [`docs/COMPARISON.md`](docs/COMPARISON.md)
- **Privacy Guarantee**: [`docs/WHAT_LEAVES_YOUR_MACHINE.md`](docs/WHAT_LEAVES_YOUR_MACHINE.md) & [`SECURITY.md`](SECURITY.md)

---

## Roadmap, Contributing & License

- **Milestones**: `v0.1`–`v0.4` *Shipped* · **`v0.5`** *Active* ([GitHub Milestones](https://github.com/openkeep/opentiara/milestones))
- **Contribute**: Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and grab a [`good first issue`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
- **License**: **Apache-2.0** ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)) · Report security issues privately via [GitHub Security Advisories](https://github.com/openkeep/opentiara/security/advisories/new)
