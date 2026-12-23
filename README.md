<p align="center">
  <img src="docs/assets/opentiara-icon.png" width="84" alt="OpenTiara">
</p>

<h1 align="center">OpenTiara</h1>

<p align="center">
  <strong>The Open-Source Human Sidecar (MCP) for AI Agents</strong><br>
  <em>AI handles 90%. Your phone handles the last 10%.</em>
</p>

<p align="center">
  <a href="#quickstart"><img src="https://img.shields.io/badge/version-v0.6.0%20%C2%B7%20MCP%20%2B%20tiara--rs-141413?style=flat-square" alt="Version: v0.6.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2563EB?style=flat-square" alt="License: Apache-2.0"></a>
  <a href="spec/HHP-1.0.md"><img src="https://img.shields.io/badge/protocol-HHP%20v1.0%20%2B%20MCP-D97706?style=flat-square" alt="Protocol: HHP v1.0 + MCP"></a>
  <a href="docs/WHAT_LEAVES_YOUR_MACHINE.md"><img src="https://img.shields.io/badge/privacy-0%20B%20to%20LLM%20%7C%20zero%20telemetry-15803D?style=flat-square" alt="0 B to LLM | Zero Telemetry"></a>
  <a href="mobile/android/README.md"><img src="https://img.shields.io/badge/Android%20APK-3.4%20MB%20Compose-15803D?style=flat-square" alt="Android Companion 3.4 MB"></a>
  <a href="https://mcpservers.org/servers/openkeep/opentiara"><img src="https://mcpservers.org/badge.svg" alt="Listed on mcpservers.org"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> · <a href="#mobile-companion--zero-install-pwa">Mobile App</a> · <a href="#built-for-real-world-web-blockers">Web Blockers</a> · <a href="#3-core-agent-integrations">Integrations</a> · <a href="#live-sidecar-studio--security">Security</a>
</p>

OpenTiara is a zero-dependency, local-first **Human Sidecar & MCP server ([`HHP v1.0`](spec/HHP-1.0.md))** that wakes your phone *only* when an AI agent hits a **Passkey, Cloudflare Turnstile, App-Push / SMS 2FA, or irreversible checkout/delete** — with **0 secret bytes to LLMs**, **zero cloud**, and **zero telemetry**.

<p align="center">
  <img src="docs/assets/opentiara-story-demo.gif" alt="OpenTiara story: AI agent runs on your MacBook at home, pauses at 2FA on the commute, you approve from your phone in 5s with 0 B to the LLM" width="720">
  <sub><strong>Real App Walkthrough (0 B to LLM · P-256)</strong></sub><br>
  <img src="docs/assets/opentiara-launch-motion.gif" alt="OpenTiara real desktop and Android UI: approval pauses, phone signs with P-256, agent resumes, 0 B to the LLM" width="720">
</p>

<p align="center">
  <em>Watch: <a href="docs/assets/opentiara-demo-15s.mp4"><strong>15s Launch Cut (1080p 16:9)</strong></a> · <a href="docs/assets/opentiara-demo-9x16.mp4">14.6s Mobile Cut (9:16)</a> · <a href="docs/assets/opentiara-demo.mp4">21s Full Walkthrough</a> (<a href="docs/LAUNCH_DEMO.md">demo kit</a>)</em>
</p>

---

## Quickstart

Zero `git clone`, zero `node_modules`, zero mobile app install required (Node.js 22+):

```bash
# 1. 30s guided setup (auto-wires 9 agents incl. Claude Code, Antigravity & Cursor, prints QR & 10s test)
npx -y opentiara

# Or install via Homebrew Tap (Node CLI + Rust tiara-rs)
brew tap openkeep/tap && brew install opentiara

# Or attach to Claude Code & run the canary zero-leak self-check
claude mcp add opentiara -- npx -y opentiara mcp --auto-connect
npx -y opentiara doctor --leak-check
```

**1-Click IDE & Plugin Install:**
[<img src="https://img.shields.io/badge/Cursor-Install%20MCP-111827?style=flat-square" alt="Install in Cursor">](cursor://anysphere.cursor-deeplink/mcp/install?name=opentiara&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIm9wZW50aWFyYSIsIm1jcCIsIi0tYXV0by1jb25uZWN0Il19)
[<img src="https://img.shields.io/badge/VS%20Code-Install%20MCP-007ACC?style=flat-square" alt="Install in VS Code">](https://insiders.vscode.dev/redirect/mcp/install?name=opentiara&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22opentiara%22%2C%22mcp%22%2C%22--auto-connect%22%5D%7D)
· **Homebrew**: `brew install openkeep/tap/opentiara`
· **Claude Code Plugin**: `/plugin marketplace add openkeep/opentiara` → `/plugin install opentiara@openkeep`
· **MCP Registry**: [`io.github.openkeep/opentiara`](server.json)

---

## Mobile Companion & Zero-Install PWA

Start in **under 30 seconds** with your phone browser, or install the redesigned **3.4 MB Jetpack Compose Android Companion** for background Blind-OTP relay and StrongBox hardware signing:

<table>
  <tr>
    <td width="25%" align="center">
      <img src="docs/assets/android-companion-welcome.png" alt="OpenTiara Android — Welcome Onboarding & Interactive Demo" width="100%"><br>
      <sub><strong>Welcome & Offline Demo</strong><br>Try approvals & 2FA without a PC</sub>
    </td>
    <td width="25%" align="center">
      <img src="docs/assets/android-companion-home-idle.png" alt="OpenTiara Android — Calm Home & Live Chrome Preview Card" width="100%"><br>
      <sub><strong>Live Chrome Preview</strong><br>1-tap browser mirror on Home</sub>
    </td>
    <td width="25%" align="center">
      <img src="docs/assets/android-companion-approval.png" alt="OpenTiara Android — 1-Tap Hardware ECDSA P-256 Approval Card" width="100%"><br>
      <sub><strong>1-Tap Approval Gate</strong><br>StrongBox P-256 · 0 B to LLM</sub>
    </td>
    <td width="25%" align="center">
      <img src="docs/assets/android-companion-pair-shield.png" alt="OpenTiara Android — Shield Vault with Hardware Key & Blind 2FA" width="100%"><br>
      <sub><strong>Shield & Vault Controls</strong><br>Keystore P-256, Blind 2FA & Biometrics</sub>
    </td>
  </tr>
</table>

| Tier | Channel | Setup | Best For |
| :---: | :--- | :--- | :--- |
| **1 (Default)** | **iPhone Safari & Android Chrome PWA** | Scan QR → tap **Enable Lock-Screen Push** (zero-dep VAPID) | **Zero app install** — works on **iPhone (iOS 16.4+)** & Android: lock-screen push, 5s Tap/Drag Takeover, 1-tap `PAUSED_FOR_HUMAN` |
| **2 (Optional)** | **`ntfy` / Telegram / Slack / Discord** | Set `OPENTIARA_NTFY_TOPIC`, Telegram, Slack, or Discord env vars | Instant push alerts + signed remote Approve/Reject |
| **3 (Native)** | **Android Companion APK / iOS** | [`mobile/android/`](mobile/android/README.md) (3.4 MB Compose) or [`mobile/ios/`](mobile/ios/) | Background SMS/Notification Blind-OTP, Interactive Demo, Biometrics & Dynamic Island |

Full guide: [`docs/MOBILE_ONBOARDING.md`](docs/MOBILE_ONBOARDING.md).

---

## Built for Real-World Web Blockers

Modern sites rarely stop at a 6-digit SMS code. OpenTiara handles the gates that break headless browser agents:

- **Passkeys, Turnstile & Drag/Swipe Live Takeover** — Reuse your isolated local Chrome (`--launch-chrome` / `--auto-connect`) or the zero-CDP **Chrome MV3 Extension** ([`extensions/chrome/`](extensions/chrome/README.md), `opentiara extension manifest`) to clear human gates in **5s** via phone tap/drag (`tiara_request_takeover`, `/frame`) with cookies kept local ([`workflows/passkey-turnstile-takeover.yaml`](workflows/passkey-turnstile-takeover.yaml)).
- **Zero-Knowledge Blind Vault, TOTP & 2FA** — Inject local credentials (`macOS Keychain`, `Bitwarden`, `1Password`, `Linux Secret Service`, `Windows CredMan`), RFC 6238 Blind TOTP, and origin-pinned SMS OTPs straight into Chrome DOM with **0 plaintext bytes** to LLMs.
- **Hardcoded `PAUSED_FOR_HUMAN`, Policy Engine & Audit Chain** — Freeze irreversible actions (`HHP-APPROVE-V1`), enforce declarative [`policy.yaml`](src/core/policy.mjs) rules (`opentiara policy check` — origin blocks, amount-based `critical` elevation, channel escalation), verify exact `approvalDigest` (`tiara_verify_execution`), and audit tamper-evident SHA-256 logs (`opentiara audit verify`).

---

## 3 Core Agent Integrations

| Agent | Transport | Setup |
| :--- | :--- | :--- |
| **Claude Code** | MCP `stdio` + fail-closed `PreToolUse` Hook | `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect` · [`integrations/claude-code/`](integrations/claude-code/README.md) |
| **`browser-use` (Python)** | Zero-dep Python 3 client + Blind CDP Proxy (`--cdp-proxy-port 9223`) | [`integrations/browser-use/`](integrations/browser-use/README.md) |
| **Playwright MCP** | Side-by-side MCP sharing isolated local Chrome CDP | [`integrations/playwright-mcp/`](integrations/playwright-mcp/README.md) |

Also auto-wires **Antigravity, Cursor, VS Code, Windsurf, Codex CLI, Gemini CLI, Docker/VM (`POST /mcp`) & Ollama** (`opentiara connect --all`) — see [`integrations/README.md`](integrations/README.md) and [`docs/COMPARISON.md`](docs/COMPARISON.md).

---

## Live Sidecar Studio & Security

<p align="center">
  <img src="docs/assets/opentiara-desktop-studio.png" alt="OpenTiara Split-Brain Live Sidecar Studio — AI Agent MCP Wire (0 B to LLM), Chrome Viewport, and Pocket Inbox" width="100%">
</p>

- **Normative Protocol Spec**: [`spec/HHP-1.0.md`](spec/HHP-1.0.md) & [`spec/hhp-1.0.schema.json`](spec/hhp-1.0.schema.json) (`npm run conformance` verifies Node.js & Rust `tiara-rs`)
- **Security Architecture & Pure-Rust `tiara-rs`**: [`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md) (`tiara-e2e-v1`, `tiara-cdp-proxy`, `HHP-APPROVE-V1`, `< 100 LOC` `tiara-guard`, Homebrew & `cargo add tiara-guard`)
- **Privacy & Trust FAQ**: [`docs/FAQ.md`](docs/FAQ.md) (Prompt-Injection boundary, iPhone/Android matrix, canary test-order guide), [`docs/WHAT_LEAVES_YOUR_MACHINE.md`](docs/WHAT_LEAVES_YOUR_MACHINE.md) & [`SECURITY.md`](SECURITY.md)

---

## Roadmap, Contributing & License

- **Milestones**: `v0.1`–`v0.5` *Shipped* · **`v0.6`** *Active* ([GitHub Milestones](https://github.com/openkeep/opentiara/milestones))
- **Contribute**: Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and pick a [`good first issue`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
- **License**: **Apache-2.0** ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)) · Report security issues privately via [GitHub Security Advisories](https://github.com/openkeep/opentiara/security/advisories/new)
