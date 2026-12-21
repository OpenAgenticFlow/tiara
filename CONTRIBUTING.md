# Contributing to OpenTiara

Thank you for helping build the open-source **Human Sidecar & MCP (`HHP v0.1`)** for Computer-Use and Coding Agents!

OpenTiara keeps its core daemon **compact and zero-dependency (`dependencies: {}`)** so anyone can audit the security boundary in minutes and ship a focused pull request in under an hour.

---

## 3 Extension Tracks (Best Places to Start)

| Track | Folder | Examples | Typical PR Size |
| :--- | :--- | :--- | :---: |
| **Track A · Secret & OTP Providers** | `providers/` | macOS `chat.db` scoped OTP reader, iOS Shortcuts recipe, Bitwarden CLI (`bw`), 1Password CLI (`op`), Gmail IMAP 2FA extractor | 50–150 LOC |
| **Track B · Mobile Alert Channels** | `channels/` | Telegram inline Approve/Reject bot, `ntfy` push, Discord bot, Pushover/Gotify, Slack Block Kit | 60–150 LOC |
| **Track C · External Agent Integrations** | `integrations/` | `Claude Code` PreToolUse hook, `browser-use` Python middleware, `Freefall` / `DeskDive` MCP guides, `OpenClaw` skill, `Playwright MCP`, `Kern Browser` | 40–120 LOC |
| **Mobile Companions** | `mobile/android/`, `mobile/ios/` | Thin Kotlin Android 15/16 `RECEIVE_SMS` Blind-OTP APK; future SwiftUI Live Activities companion | Focused module |

---

## Local Development & Verification

Requirements: **Node.js 22+** (zero `npm install` needed).

```bash
git clone https://github.com/opencrown/opentiara.git
cd opentiara

# Run all unit, security invariant, MCP zero-leak, and E2E tests
npm test

# Validate workflows/*.yaml against SECURITY.md invariants
npm run validate

# Optional: launch local 2FA + Takeover + Checkout sandbox on 127.0.0.1:7743
npm run harness
```

---

## Mandatory Security Checklist (Every PR)

Before opening a pull request, confirm your changes preserve all five P0 invariants in [`SECURITY.md`](SECURITY.md):

- [ ] **Zero external runtime dependencies** added to root `package.json` (`"dependencies": {}`).
- [ ] **Zero plaintext secret leakage:** OTPs, passwords, and raw SMS messages never appear in MCP `stdout`, `stderr`, HTTP responses, SSE events, timeline entries, or disk logs.
- [ ] **Zero public port exposure:** Control plane binds strictly to loopback (`127.0.0.1` / `localhost` / `::1`) or Tailscale CGNAT (`100.64.0.0/10`); Chrome CDP stays loopback-only.
- [ ] **Non-overridable `PAUSED_FOR_HUMAN`:** No flag, prompt argument, or provider bypasses explicit human approval for irreversible actions.
- [ ] **Sanitized screen observations & linear-time regexes:** All third-party DOM/OCR/notification text is wrapped via `sanitizeScreenOutput()`, and regexes pass `assertLinearSafeRegex()`.

---

## Commit & License Policy

- Use Conventional Commits (`feat(mcp): ...`, `fix(cdp): ...`, `sec(vault): ...`, `docs(hhp): ...`).
- All contributions are licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)).
- Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/opencrown/opentiara/security/advisories/new) — never in public issues or PRs.
