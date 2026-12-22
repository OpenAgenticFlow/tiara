# Contributing to OpenTiara

Thank you for helping build the open-source **Human Sidecar & MCP (`HHP v1.0`)** for Computer-Use and Coding Agents!

OpenTiara keeps its Node.js core **compact and zero-dependency (`dependencies: {}`)** and pairs it with a pure-Rust daemon (`tiara-rs`) featuring a `< 100 LOC` `tiara-guard` crate so anyone can audit the security boundary in minutes.

---

## Extension Tracks

| Track | Folder | Shipped & Extension Examples | Typical PR Size |
| :--- | :--- | :--- | :---: |
| **Track A · Secret & OTP Providers** | `providers/` | Shipped: `otp-imessage-macos`, `vault-keychain-macos`, `vault-bitwarden-cli`, `vault-1password-cli`, `vault-secret-service-linux`, `vault-wincred-windows`, `vault-router`; Next: KeePassXC, `pass` (GPG) | 50–250 LOC |
| **Track B · Mobile Alert Channels** | `channels/` | Shipped: `channels/ntfy-push/` (UTF-8 JSON + HMAC callbacks), `channels/telegram-hitl/` (chat-locked bot + 64B HMAC `callback_data`); Next: Discord, Slack, Pushover/Gotify | 60–250 LOC |
| **Track C · External Agent Integrations** | `integrations/` | Shipped: `Claude Code` MCP + `PreToolUse` hook, `browser-use` Python client, `Playwright MCP` guide; Next: live E2E example scripts | 40–120 LOC |
| **Mobile Companion** | `mobile/android/` | Apache-2.0 Kotlin Companion APK (Keystore AES-256-GCM, QR pairing, `RECEIVE_SMS` + `NotificationListener`, origin-pinned Pocket Inbox WebView) | Focused module |
| **Rust Daemon** | `tiara-rs/` | Pure-Rust `tiara-rs` daemon (`zeroize` vault, `< 100 LOC` `tiara-guard`, static musl binary, HTTP + MCP parity) | Focused crate |

---

## Pull Request & Protected `main` Branch Workflow

`main` is a **protected branch** — direct pushes, force pushes, and branch deletions are disabled for everyone (including maintainers). All changes enter via Pull Requests:

1. **Pick or open an Issue**: Browse [GitHub Milestones](https://github.com/openkeep/opentiara/milestones) or [`good first issue`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) and comment to claim it.
2. **Fork & create a feature branch** from up-to-date `main` (e.g., `feat/vault-bitwarden-cli`, `fix/android-qr-focus`).
3. **Commit with Conventional Commits** (`feat(...)`, `fix(...)`, `sec(...)`, `docs(...)`, `chore(...)`).
4. **Open a Pull Request** against `main` using `.github/PULL_REQUEST_TEMPLATE.md` and link the issue (`Closes #<id>`).
5. **Pass all 4 required CI checks** on an up-to-date branch:
   - `Verify Node.js & Hygiene (Node 22)`
   - `Verify Node.js & Hygiene (Node 24)`
   - `Verify Rust Daemon (tiara-rs static build & tests)`
   - `Verify Android Companion (Unit Tests, Lint & APKs)`
6. **Review & Merge**: Resolve all review conversations and ensure all 4 required CI checks are green (CODEOWNER approval gates are configured in `.github/CODEOWNERS` and enforced as the maintainer team scales). Merged feature branches are deleted automatically.

---

## Local Development & Verification

### 1. Node.js Core, Providers & Channels (Node.js 22+, zero `npm install` needed)

```bash
git clone https://github.com/openkeep/opentiara.git
cd opentiara

# Run all unit, provider, channel, MCP zero-leak, and acceptance tests
npm test

# Validate workflows/*.yaml against SECURITY.md invariants
npm run validate

# Optional: launch local 2FA + Takeover + Checkout sandbox on 127.0.0.1:7743
npm run harness
```

### 2. Pure-Rust Daemon (`tiara-rs`)

```bash
# Enforce < 100 LOC guard boundary
test "$(wc -l < tiara-rs/crates/tiara-guard/src/lib.rs)" -lt 100

# Run Rust unit, guard, and zeroize memory-wiping tests
cargo test --manifest-path tiara-rs/Cargo.toml

# Build optimized release binary (use --target x86_64-unknown-linux-musl on Linux for static binary)
cargo build --release --manifest-path tiara-rs/Cargo.toml
```

### 3. Android Companion (`mobile/android/`, Java 17 + Android API 35)

```bash
# Run JVM unit tests, lint, and build debug + unsigned release APKs
./mobile/android/gradlew -p mobile/android testDebugUnitTest lintDebug assembleDebug assembleRelease --no-daemon

# Optional: run end-to-end test against a connected USB device or booted emulator
node scripts/e2e-android-device.mjs
```

---

## Mandatory Security & Hygiene Checklist (Every PR)

Before opening a pull request, confirm your changes preserve all invariants in [`SECURITY.md`](SECURITY.md) and pass CI (`.github/workflows/ci.yml`):

- [ ] **Zero external runtime dependencies** added to root `package.json` (`"dependencies": {}`).
- [ ] **Zero plaintext secret leakage:** OTPs, passwords, and raw SMS/notification messages never appear in MCP `stdout`, `stderr`, HTTP responses, SSE events, push payloads (`ntfy`/`Telegram`), Android `logcat`, timeline entries, or disk logs.
- [ ] **Zero public port exposure:** Control plane binds strictly to loopback (`127.0.0.1` / `localhost` / `::1`) or Tailscale CGNAT (`100.64.0.0/10`); Chrome CDP stays loopback-only; Android rejects non-loopback `http://`.
- [ ] **Non-overridable `PAUSED_FOR_HUMAN` & `< 100 LOC` `tiara-guard`:** No flag, prompt argument, or provider bypasses explicit human approval for irreversible actions, and `tiara-rs/crates/tiara-guard/src/lib.rs` remains strictly `< 100` lines.
- [ ] **Sanitized screen observations & linear-time regexes:** All third-party DOM/OCR/notification text is wrapped via `sanitizeScreenOutput()`, and regexes pass `assertLinearSafeRegex()`.
- [ ] **Repository hygiene:** Zero committed secrets/tokens/keystores, zero `runtime.json` / `.env` / `local.properties` / APK artifacts, and zero hardcoded local machine paths in tracked files.

---

## Commit & License Policy

- Use Conventional Commits (`feat(mcp): ...`, `fix(android): ...`, `sec(vault): ...`, `docs(hhp): ...`).
- All contributions are licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)).
- Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/openkeep/opentiara/security/advisories/new) — never in public issues or PRs.
