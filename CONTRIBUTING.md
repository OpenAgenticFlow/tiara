# Contributing to OpenTiara

Thank you for helping build OpenTiara — an open-source **Trusted Surface / approval layer for AI agents** (*Clear approvals for AI agents*), with `HHP-*` protocol headers/envelopes for human handoff across coding and browser agents.

OpenTiara keeps its Node.js core **compact and zero-dependency (`dependencies: {}`)** and includes a 5-crate Rust workspace (`tiara-rs`, optional today — not the default hook path) featuring a `< 100 LOC` `tiara-guard` invariant kernel. The local regex/hook layer is a fast tripwire, not a security boundary; the approval gate, state binding, and receipts are the core.

Terminology: product **OpenTiara**, repo `OpenAgenticFlow/tiara`, npm/PyPI/CLI `opentiara`, Rust crates `tiara-*`, and `HHP-*` for protocol headers and envelopes.

---

## Extension Tracks

| Track | Folder | Shipped & Extension Examples | Typical PR Size |
| :--- | :--- | :--- | :---: |
| **Track A · Secret & OTP Providers** | `providers/` | Shipped: `otp-imessage-macos`, `vault-keychain-macos`, `vault-bitwarden-cli`, `vault-1password-cli`, `vault-secret-service-linux`, `vault-wincred-windows`, `vault-router`; Next: KeePassXC, `pass` (GPG) | 50–250 LOC |
| **Track B · Mobile Alert Channels (experimental)** | `channels/` | Experimental: `channels/ntfy-push/` (UTF-8 JSON + HMAC callbacks), `channels/telegram-hitl/` (chat-locked bot + 64B HMAC `callback_data`), plus Slack, Discord, web push. Frozen as contrib-candidate until there is demand. | 60–250 LOC |
| **Track C · External Agent Integrations** | `integrations/` | Shipped: `Claude Code` MCP + `PreToolUse` hook, `browser-use` Python client, `Playwright MCP` guide; Next: live E2E example scripts | 40–120 LOC |
| **Desktop UX** | `desktop/`, `channels/desktop-hitl/` | macOS Menu Bar shield, native macOS/Windows/Linux Approve-Block dialogs, Local Console (`src/web/index.html`) | Focused module |
| **5-Crate Rust Workspace (optional)** | `tiara-rs/` | `tiara-guard` (`< 100 LOC`), `tiara-firewall` (`O(n)` + DLP + PII + 9-agent hook), `tiara-mcp-proxy` (TOFU lock + bounded 1 MiB proxy), `tiara-sandbox` (Seatbelt/Bubblewrap + `zeroize` CloakVault), `tiara-rs` CLI & Hub | Focused crate |

---

## Pull Request & Protected `main` Branch Workflow

`main` is a **protected branch** — direct pushes, force pushes, and branch deletions are disabled for everyone (including maintainers). All changes enter via Pull Requests:

1. **Pick or open an Issue**: Browse [GitHub Milestones](https://github.com/OpenAgenticFlow/tiara/milestones) or [`good first issue`](https://github.com/OpenAgenticFlow/tiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) and comment to claim it.
2. **Fork & create a feature branch** from up-to-date `main` (e.g., `feat/vault-bitwarden-cli`, `fix/android-qr-focus`).
3. **Commit with Conventional Commits** (`feat(...)`, `fix(...)`, `sec(...)`, `docs(...)`, `chore(...)`).
4. **Open a Pull Request** against `main` using `.github/PULL_REQUEST_TEMPLATE.md` and link the issue (`Closes #<id>`).
5. **Pass all 4 required CI checks** on an up-to-date branch:
   - `Verify Node.js & Hygiene (Node 22)`
   - `Verify Node.js & Hygiene (Node 24)`
   - `Verify Rust Daemon (tiara-rs static build & tests)` (incl. `cargo clippy -- -D warnings`, 5-crate `cargo package --list`, HHP conformance & `tiara-rs gauntlet`)
   - `Supply-Chain Audit (Zero-Dep, cargo-deny, cargo-audit, SLSA)`
6. **Review & Merge**: Resolve all review conversations and ensure all 4 required CI checks are green (CODEOWNER approval gates are configured in `.github/CODEOWNERS` and enforced as the maintainer team scales). Merged feature branches are deleted automatically.

---

## Local Development & Verification

### 1. Node.js Core, Providers & Channels (Node.js 22+, zero `npm install` needed)

```bash
git clone https://github.com/OpenAgenticFlow/tiara.git
cd tiara

# Run all unit, provider, channel, MCP canary-leak, and acceptance tests
npm test

# Validate workflows/*.yaml against SECURITY.md invariants
npm run validate

# Optional: launch local 2FA + Takeover + Checkout sandbox on 127.0.0.1:7743
npm run harness
```

### 2. 5-Crate Rust Workspace (`tiara-rs/`, optional today)

```bash
# Enforce < 100 LOC guard boundary
test "$(wc -l < tiara-rs/crates/tiara-guard/src/lib.rs)" -lt 100

# Strict zero-warning Clippy lint + all 5-crate workspace tests
cargo clippy --workspace --all-targets --manifest-path tiara-rs/Cargo.toml -- -D warnings
cargo test --workspace --manifest-path tiara-rs/Cargo.toml

# Build optimized release binary & run the Rust 5-suite Security Gauntlet
cargo build --release --manifest-path tiara-rs/Cargo.toml
./tiara-rs/target/release/tiara-rs gauntlet --fuzz-iterations 2000
```

---

## Mandatory Security & Hygiene Checklist (Every PR)

Before opening a pull request, confirm your changes preserve all invariants in [`SECURITY.md`](SECURITY.md) and pass CI (`.github/workflows/ci.yml`):

- [ ] **Zero external runtime dependencies** added to root `package.json` (`"dependencies": {}`).
- [ ] **Blind-path secret handling:** on documented blind paths, OTPs, passwords, and raw messages are not returned through MCP `stdout`, `stderr`, HTTP responses, SSE events, push payloads, timeline entries, or disk logs. Add canary tests for new paths.
- [ ] **Zero public port exposure:** Control plane binds strictly to loopback (`127.0.0.1` / `localhost` / `::1`) or Tailscale CGNAT (`100.64.0.0/10`); Chrome CDP stays loopback-only.
- [ ] **Non-overridable `PAUSED_FOR_HUMAN` & `< 100 LOC` `tiara-guard`:** No flag, prompt argument, or provider bypasses explicit human approval for irreversible actions routed through OpenTiara, and `tiara-rs/crates/tiara-guard/src/lib.rs` remains strictly `< 100` lines.
- [ ] **Sanitized screen observations & linear-time regexes:** All third-party DOM/OCR/notification text is wrapped via `sanitizeScreenOutput()`, and regexes pass `assertLinearSafeRegex()`.
- [ ] **Repository hygiene:** Zero committed secrets/tokens/keystores, zero `runtime.json` / `.env` / `local.properties` / APK artifacts, and zero hardcoded local machine paths in tracked files.

---

## Commit & License Policy

- Use Conventional Commits (`feat(mcp): ...`, `fix(android): ...`, `sec(vault): ...`, `docs(hhp): ...`).
- All contributions are licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)).
- Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/OpenAgenticFlow/tiara/security/advisories/new) — not in public issues or PRs.
