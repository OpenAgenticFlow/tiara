# Changelog

All notable changes to **OpenTiara** are documented in this file.

## [v1.1.0] — 2027-01-02 — Execution-Time TOCTOU State Binding, Agent Hooks v0.8, DSSE Receipts, Payment Protocol Adapters & Zero-Open Security Audit

### Added
- **Execution-Time Live TOCTOU State Binding (`TIARA-STATE-V1`, `src/interop/normalizer/live-state.mjs`)**: Extends browser `409 DOM_STATE_DRIFT` to shell, git, SQL, cloud, and local script actions (`409 ACTION_STATE_DRIFT`), hashing live disk file SHA-256/realpath, `git HEAD`/branch, and cloud/K8s env pins at approval time and re-verifying right before execution in both `verifyActionBinding` and `HandoffQueue.verifyApprovedExecution`. Replaces wildcard regexes with a deterministic `O(n*m)` `linearGlobMatch` DP matcher (zero RegExp).
- **Agent Hooks v0.8 Interceptor & DSSE/in-toto Receipts (PR `#218`, `src/interop/`)**: Ships `opentiara hook agent-hooks` (`agent-hooks/0.8` stdin/stdout interceptor with `jcs-sha256` context identity), `opentiara audit export --format dsse` & `opentiara audit verify-dsse` (offline Ed25519 DSSE/in-toto Statement v1 receipts), `opentiara demo drift` & `opentiara demo stage`, `opentiara benchmark`, and public package exports `opentiara/interop` and `opentiara/protocols`.
- **Experimental Payment Protocol Adapters (PR `#219`, `src/protocols/`)**: Adds `Ap2Adapter`, `AcpAdapter`, and `X402Adapter` with red-team verification coverage (`tests/payment-protocols-redteam.test.mjs`).
- **Native `<10ms` Rust Hook Default & Loopback Hub Escalation (`tiara-rs/src/main.rs`, `src/core/onboarding.mjs`)**: `tiara-rs hook` now escalates `require_approval` verdicts to the local loopback OpenTiara Hub over HTTP/1.1 (fail-closed if Hub is offline or rejects), and `buildUniversalHookCommand` automatically prefers an installed native `tiara-rs` binary when available.

### Changed
- **0-False-Positive Outcome-Aware Tripwire Engine (`src/firewall/`, `tiara-rs/crates/tiara-firewall/`)**: Eliminates false positives on reversible dev work (`rm -rf node_modules dist`, benign prose echoes) while catching all 6 previously bypassed shell/git/SQL/cloud variants (`cat .en*`, `tar/cp .ssh`, `git push origin +main`, `git clean -fdx`, `TRUNCATE`, `aws s3 rb --force`).

### Security
- **Closed All 10 Open Security Audit Findings (`31/31` Resolved, `0 OPEN` in `security/SECURITY_AUDIT_LOG.md`)**:
  - `OT-SEC-2026-030` [HIGH]: Blocked untrusted MCP/proxied callers from self-approving handoffs and redacted `approvalNonce`/`tabWsUrl` across Node & Rust Hub APIs; added `POST /auth/revoke-sessions` in Rust.
  - `OT-SEC-2026-029` [HIGH]: Enforced strict loopback, `X-Tiara-Native-Bridge: 1`, body cap, and per-connection `bridgeSessionId` claim binding on extension bridge endpoints.
  - `OT-SEC-2026-021` [HIGH]: Replaced substring path allowlisting in Rust `tiara-firewall` with canonicalized exact/prefix matching, added generic MCP tool inspection, and made malformed JSON fail closed.
  - `OT-SEC-2026-022` [HIGH]: Removed hardcoded fallback TOTP seed in `tiara-rs/src/vault.rs`, defaulted `blind_totp` to `PAUSED_FOR_HUMAN`, and redacted `tiara_status` handoffs.
  - `OT-SEC-2026-020` [HIGH]: Blocked `Runtime.compileScript`/`runScript` & `Page.addScriptToEvaluateOnLoad`, enforced origin/scheme checks on navigation, and added fail-closed per-session origin tracking in `src/nodes/cdp-proxy.mjs`.
  - `OT-SEC-2026-023`, `024`, `026`, `028`, `031` [MEDIUM]: Fixed `approverId` spoofing, Seatbelt allowPath ordering & nested `.env*`/Linux browser DB masking, Windsurf/Cursor post-tool DLP & structured post-block responses, Telegram user allowlist wiring & callback replay cache, and `cloudflare-named` E2E enforcement + Tailscale rate-limit key hardening. Covered by `tests/v110-security-audit-closure.test.mjs`.

## [v1.0.5] — 2027-01-01 — v3 Pocket Inbox Approval Card, Cloak Proxy Hardening & Allowlist Safety

### Changed
- **Pocket Inbox Approval Card v3 (`#213`)**: `PAUSED_FOR_HUMAN` cards in `src/web/index.html` get a cleaner visual hierarchy — the OpenTiara logo and an agent SVG icon pill (`/assets/agents/<agent>.svg` via an allowlisted read-only route in `src/tunnel/server.mjs`), a merchant + origin hero with large tabular amount, human-readable checkout-term chips (`Final sale`, `Exchange only`, `Return window`), state-accurate vault-isolation copy (`Card kept in local vault` / `Secret kept in local vault` / `TOTP secret kept in local vault` / `No secret in this request`), and a collapsed `Technical details` disclosure showing a short `sha256:` digest. Covered by `tests/approval-card-v3.test.mjs`.

### Security
- **Cloak Proxy DNS-Rebinding & Vault-Isolation Hardening (`#202`, PR `#214`)**: `/llm/<provider>/*` now validates the loopback `Host` header (`127.0.0.1`, `localhost`, `[::1]`) and rejects any `Origin` header (`403 HOST_FORBIDDEN` / `ORIGIN_FORBIDDEN`). Per-caller `CloakVaultPool` partitions vaults by `X-Tiara-Cloak-Session` or provider credential hash (bounded 256-entry LRU, ephemeral vault for anonymous callers). Form-urlencoded, text, JSON/XML, and GraphQL bodies are cloaked, while unsupported binary payloads fail closed with `415 UNSUPPORTED_CONTENT_TYPE`. Covered by `tests/cloak-proxy-rebinding-202.test.mjs`.
- **Live Firewall Feed Always-Allow Targeting & Core-Tool Allowlist Guard (`#205`, PR `#215`)**: `inferAllowCandidate` in `src/web/index.html` now matches `deriveFirewallAllowTarget` (secret-file paths, `:line`-stripped attribution, URL domains) and never proposes core built-in shell/file tools; blocks with no scoped candidate show only "Keep Blocked". `updatePolicyFirewall` (`src/core/policy.mjs`) and `POST /api/firewall/allow` (`src/tunnel/server.mjs`) reject adding core built-in tools to `allowlist_tools` with `400 CORE_TOOL_NOT_ALLOWLISTABLE`. Covered by `tests/firewall-allowlist-205.test.mjs`.

## [v1.0.4] — 2027-01-01 — Live Checkout Risk Terms on Pocket Inbox & Approval-First Positioning

### Added
- **Live DOM Checkout Risk Terms on Pocket Inbox Approval Cards (`#199`, PR `#209`)**: `capturePageState()` (`src/nodes/chrome-cdp.mjs`) and the MV3 `capture_page_state` handler (`extensions/chrome/background.js`) now walk bounded visible DOM text (1,500 nodes / 12,000 chars, skipping script/style/noscript/inputs/masked elements) and fill `snapshot.riskWarnings` with EN/KR checkout terms — `RETURN_WINDOW`, `EXCHANGE_ONLY`, and `STORE_CREDIT` join `FINAL_SALE`, `NON_REFUNDABLE`, and `AUTO_RENEWAL` in `src/core/binding.mjs` (all `assertLinearSafeRegex`-checked). `PAUSED_FOR_HUMAN` cards in `src/web/index.html` render the matched terms as an escaped `Risk Terms` block under the title. The `riskWarnings` key is omitted when empty, keeping `HHP-PAGE-V1` digests byte-identical. Covered by `tests/issue-199-live-risk-warnings.test.mjs`.

### Changed
- **README Repositioning (PR `#211`)**: Leads with approval gating for irreversible actions, secret isolation (`opentiara cloak`), and MCP tool-list pinning (`opentiara lock`); the local hook firewall is described as an extra guardrail, with a note that OpenTiara does not replace an OS sandbox. Rule ranges now match what ships on `main` (`SF-001`–`SF-012`, `EX-001`–`EX-009`, `CD-001`–`CD-006`, `TP-001`–`TP-007`, `PC-001`–`PC-002`, `DC-001`–`DC-005`, `HHP-001`).

## [v1.0.3] — 2026-12-31 — ANSI-C Octal & Unicode Escape Firewall Normalization

### Security
- **ANSI-C Octal & Unicode Escape Decoding in `normalizeFirewallInput()` (`src/firewall/index.mjs`, PR `#203`)**: Defeats firewall evasion using bash `$'...'` octal (`\056\145\156\166` → `.env`) and unicode (`\u002e...` / `\U0000002e...`, including fullwidth/Cyrillic/Greek homoglyphs) escapes, matching the Rust `tiara-firewall` normalizer. Covered by new red-team cases in `tests/firewall-redteam.test.mjs`.

## [v1.0.2] — 2026-12-26 — npm 12 Pack Compatibility & Full Lockstep Release

### Fixed
- **npm 12+ `npm pack --json` Compatibility (`tests/distribution.test.mjs`)**: Supports both npm <=11 array and npm 12+ package-keyed object JSON outputs, completing full lockstep OIDC publishing across npm, PyPI, crates.io (5 crates), Homebrew Tap, and Official MCP Registry (`io.github.OpenAgenticFlow/tiara`).

## [v1.0.1] — 2026-12-26 — OpenAgenticFlow/tiara, 5-Crate Pure-Rust Core & Pipeline Hardening

### Added
- **GitHub Org & Repo Migration (`OpenAgenticFlow/tiara`, PR `#196`)**: Migrated all repository URLs, Homebrew tap (`OpenAgenticFlow/tap`), MCP Registry namespace (`io.github.OpenAgenticFlow/tiara`), Claude plugin marketplace, SIEM CEF vendor, and added the `tiara` CLI binary alias alongside `opentiara`.
- **Release Pipeline Hardening**: Fixed 5-crate workspace `cargo publish -p` / `cargo package --list -p` targeting, added `Cache-Control: no-cache` + packument fallback for npm→MCP Registry propagation, and removed silent OIDC skip traps on npm/PyPI/crates.io.
- **5-Crate Pure-Rust Security Workspace (`tiara-rs/`, PRs `#192`, `#193`)**: `tiara-guard` (97 LOC `< 100 LOC` invariant), `tiara-firewall` (`O(n)` automaton, 6 rule sets, `DLP-001`–`012`, `PII-001`–`008`, `SI-001`–`003`, 9-agent `<2ms` hook, scanner, scorecard), `tiara-mcp-proxy` (TOFU `mcp-lock.json` + bounded 1 MiB fail-closed stdio proxy), `tiara-sandbox` (Seatbelt/Bubblewrap Safe YOLO + `zeroize` RAM `CloakVault`), and `tiara-rs` CLI (`hook`, `scan`, `score`, `lock`, `proxy`, `yolo`, `cloak`, `gauntlet`, `serve`, `mcp`).
- **Pure-Rust RFC 6238 TOTP & Full 8-Tool HHP v1.0 Parity (`tiara-rs/src/totp.rs`, `tiara-rs/src/mcp.rs`)**: Zero-dep `zeroize`-backed SHA1/SHA256/SHA512 TOTP + `tiara_request_blind_totp`, `tiara_verify_execution`, `tiara_record_outcome`, plus cross-language Python SDK + Node SDK E2E tests against live `tiara-rs serve`.
- **Dual-Runtime `opentiara gauntlet` & Native Rust Discovery (`src/core/native-rust.mjs`)**: Automatic `tiara-rs` resolution in `doctor` and `audit security` / `gauntlet`, with zero-dep Node.js fallback (`OPENTIARA_NO_RUST=1`).
- **Topological 5-Crate `crates.io` Publishing & Strict Clippy Gate**: All 5 crates carry complete `crates.io` metadata & `cargo package --list` checks; `cargo clippy --workspace --all-targets -- -D warnings` enforced in CI.

### Changed & Removed
- **Memory & Concurrency Hardening**: Bounded `BlindOtpVault` (`1024`), `HandoffStore` (`2048` tickets, `64` timeline entries), `DeviceKeyRegistry` (`128`), `ServerHandle` (`64` concurrent workers with RAII `ConnectionPermit` `503` protection, `32` `Zeroizing` sessions, `2048` rate-limit keys), `4 MiB` fail-closed hook stdin cap, `1 MiB` MCP frame cap, `0o600` atomic state writes, non-overlapping `CARD`/`PHONE` span selection, and poison-safe locks.
- **JS Modularization & Legacy Mobile Removal**: Decomposed 6 oversized JS modules while preserving 100% of public exports; removed legacy `mobile/android/` and `mobile/ios/` code in favor of Desktop-First UX + zero-install browser PWA.

## [v1.0.0] — 2026-12-25 — GA: Repo Trust Scorecards, Team Governance & Adversarial Security Gauntlet

### Added
- **Viral Repo Trust Scorecard (`src/firewall/scorecard.mjs`, `opentiara score`, PR `#186`)**: Deterministic 0–100 score (`A+`..`F`) across 5 weighted dimensions (instruction hygiene, MCP posture, secret/dotenv hygiene, hook integrity, active shield & OS sandbox readiness), Shields.io badge (`--badge`), and CI gate (`--fail-under`).
- **Signed Org `policy.yaml` (`src/core/policy-signing.mjs`, `opentiara policy keygen|sign|verify`, `#118`, `#119`, PR `#186`)**: Zero-dep Ed25519/ES256 detached policy signature (`TIARA-POLICY-SIG-V1`) locking `/api/firewall/allow` and `updatePolicyFirewall` with `403 ORG_POLICY_LOCKED` and detecting 1-byte tampering.
- **M-of-N Quorum Approvals (`#119`, PR `#186`)**: Configurable `quorum.critical_approvals` / `high_approvals`, tracking distinct actors and blocking duplicate approvals (`409 DUPLICATE_QUORUM_APPROVER`).
- **Post-Approval `UNKNOWN_OUTCOME` Retry Lock & Checkout Risk Warnings (PR `#186`)**: Automatic expired `EXECUTING` lease sweep, keyless `(origin, action)` retry lock (`409 UNKNOWN_OUTCOME_RECONCILIATION_REQUIRED`), and EN/KR risk term extraction (`FINAL_SALE`, `NON_REFUNDABLE`, `AUTO_RENEWAL`) surfaced on Desktop HITL approval cards with byte-identical `HHP-PAGE-V1` backward compatibility.
- **Multi-Host Tailscale Sidecar Mesh & SIEM Export (`src/core/siem-export.mjs`, `#118`, PR `#186`)**: `OPENTIARA_MESH_NODE_ID` attribution on audit logs and `/api/status`, plus `opentiara audit export --format otlp|cef`.
- **Reusable 5-Suite Adversarial Security Gauntlet (`src/firewall/gauntlet.mjs`, `scripts/security-gauntlet.mjs`, `opentiara audit security`, `npm run security:gauntlet`, PR `#186`)**: 62 attack vectors, 10 benign controls (0 false positives), 2,000-iteration seeded PRNG fuzzer, 64 KB ReDoS timing gate across all 61 rules, session threat intel / MCP rug-pull / batch-frame smuggling, zero-leak secret & PII canaries, crypto/quorum/signed-policy/audit-chain checks, and live OS-kernel sandbox + supply-chain hygiene invariants.

### Security Fixes Found by the Gauntlet
- Hardened `SF-007` (`gpg --export-secret-keys`), `SF-009` (`*-private.pem` / `*secret*.pem`), and `TP-007` (EN/KR supply-chain phrasing).
- Fixed `PII-001` quadratic backtracking on 64 KB non-email input (**14.63ms → 0.23ms, 63× faster**).
- Isolated `HOME` / `OPENTIARA_HOME` in hook tests so developer local policy modes never affect test determinism.

### Docs
- Added [`docs/SECURITY_GAUNTLET.md`](docs/SECURITY_GAUNTLET.md) and [`docs/TEAM_GOVERNANCE.md`](docs/TEAM_GOVERNANCE.md) (bundled in `package.json#files` and indexed in `llms.txt`); updated `README.md`, `docs/SECURITY_ARCHITECTURE.md`, and `docs/COMPARISON.md`.

## [v0.11.0] — 2026-12-25 — OS-Kernel Safe YOLO Sandbox & Zero-Cert Local LLM Cloak Proxy

### Added
- **OS-Kernel Safe YOLO Sandbox (`src/sandbox/yolo.mjs`, `opentiara yolo`, `#169`, PR `#184`)**:
  - Wraps autonomous coding agents (`claude --dangerously-skip-permissions`, `codex --yolo`, `gemini --yolo`) in native OS kernel confinement with zero VM/Docker overhead: macOS Seatbelt (`sandbox-exec`) and Linux Bubblewrap (`bwrap`).
  - Denies read/write to `~/.ssh` (read-only `known_hosts` / `config` retained), `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.config/gh`, `~/.opentiara`, `~/.npmrc`, `~/.netrc`, `~/.pypirc`, Keychain/Messages, browser cookie stores, and dotenv files (templates `.env.example`/`.sample`/`.template` allowed), plus denies write to agent hook/config files and `.git/hooks`.
  - Includes optional `--loopback-only` network isolation, `--cloak` auto-wiring, `--dry-run`, and live canary `--self-test` verified on both macOS Seatbelt and Linux Bubblewrap CI.
- **Zero-Cert Local LLM Cloak Proxy (`src/firewall/cloak-proxy.mjs`, `opentiara cloak`, `/llm/*`, `#169`, PR `#184`)**:
  - Loopback-only proxy endpoints (`/llm/anthropic/*`, `/llm/openai/*`, `/llm/gemini/*`) — no root CA or MITM certificate needed.
  - RAM-only `CloakVault` (30m TTL, max 2,048 entries, zeroized on Hub stop) replaces secrets and PII with deterministic `{{TIARA_*_N}}` placeholders before requests leave your machine and restores them across split TCP/SSE response chunks.
  - Fixed upstream allowlist (zero SSRF), CSRF `Origin` rejection (`403`), real-auth `401` pass-through safeguard (never auto-unmasks), `auto` / `block` / `ask` modes, and masked-only `llm_cloak` entries in `opentiara receipt`.

### Docs
- Added [`docs/CLOAK_AND_YOLO.md`](docs/CLOAK_AND_YOLO.md) (bundled in `package.json#files` and indexed in `llms.txt`), updated `docs/PRIVACY_RECEIPT.md`, CLI help, and shell completions.

## [v0.10.0] — 2026-12-25 — Supply-Chain Armor, MCP Rug-Pull Lockfile, Self-Defense & AI Privacy Receipt

### Added
- **PreToolUse Supply-Chain Instruction Guard (`TP-006`, `TP-007`, PR `#177`)**: Scans `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, and `copilot-instructions.md` contents on disk in `<1ms` **before** read tools inject poisoned natural-language secret-harvesting / outbound-transmission directives into LLM context.
- **Adaptive Session Threat Intelligence (`SI-001`–`SI-003`, PR `#177`)**: Post-block script/staging evasion guard (`SI-001`), auto-quarantine with `mtime` auto-heal for poisoned skills & rogue MCP servers (`SI-002`), and indirect-injection session taint guard (`SI-003`).
- **Privileged Agent Config & Hook Self-Defense (`PC-001`, `PC-002`, PR `#182`)**: Requires separate out-of-band human confirmation before mutating agent permission/hook/MCP configs or Git hooks (runs before `allowlist_tools`).
- **MCP Rug-Pull & Tool-Shadowing Lockfile (`src/mcp/lockfile.mjs`, `opentiara lock`, PR `#182`)**: TOFU-pins upstream MCP `tools/list` schema/description digests in `~/.opentiara/mcp-lock.json`, blocks mid-session mutations (`RP-001 TIARA_MCP_RUG_PULL`), and blocks reserved host tool shadowing (`RP-002 TIARA_MCP_TOOL_SHADOWING`).
- **AI Privacy Receipt Phase 1 Polish & macOS Menu Bar Integration (`#169`, PR `#171`, `#182`)**:
  - Observe-only PII detection (`PII-001`–`PII-008`) and local agent memory-file write tracking (`opentiara receipt`, zero raw values stored).
  - 2 MB log rotation (`privacy-receipt.jsonl.1`), `opentiara receipt --clear`, live 24h PII & memory-write counts in the macOS Menu Bar dropdown, and Rust `tiara-rs` `GET /api/privacy/receipt` parity.
- **Agent-Native Onboarding v2 & Polish (`#170`, PR `#172`, `#182`)**:
  - Canonical `docs/AGENT_SETUP.md` playbook + `llms.txt` + 3-line README install prompt (bundled in `package.json#files` for offline `npx` installs).
  - `setup --dry-run --json` now includes `scan.findings[]`, `doctor --desktop-only` separates optional mobile/CDP hints, Windows `service status` queries `schtasks /Query`, and `demo onboarding` prints clear guard reasons.
- **Branded macOS Menu Bar Logo & Clean Cross-OS Popups (PR `#177`, `#178`)**: Bundles and renders `opentiara-icon.png` with live status dots, removes duplicate emojis alongside native SF Symbols, and improves Desktop HITL popup scannability.

### Fixed & Hardened
- Closed all 5 open security audit items (`OT-SEC-2026-013`, `014`, `017`, `018`, `019` / `#174` / `#181`), fixed markdown `[SKILL.md](file://...)` attribution parsing, and redacted sensitive webmail/query/email metadata in `tiara_status` `cdpTabs`.

## [v0.9.0] — 2026-12-24 — Desktop-First Little Snitch (macOS Menu Bar, Zero-Touch Setup, Cross-OS Popups & Rust Parity)

### Added
- **Native macOS Menu Bar Shield Agent (`#160`, PR `#164`)**:
  - Zero-dependency pure AppKit `NSStatusBar` app (`desktop/macos-menubar/OpenTiaraMenuBar.swift`, `LSUIElement=true`) compiled & SHA-256 cached via `/usr/bin/swiftc` with strict loopback-only host guard (`127.0.0.1` / `localhost` / `::1`).
  - Live shield badge & block counter, pending approval submenu (`Approve Once` / `Block / Reject` / `Open in Desktop Console`), `Pause/Resume Shield`, `SMART`/`STRICT`/`AUDIT` toggle, recent blocks list, Red-Team self-test trigger, and `opentiara menubar [start|stop|status|build|install|uninstall]`.
  - Backend live firewall summary (`firewall: { enabled, mode, blockCount, allowlistCount, recentEvents }`) on `GET /api/status?light=1`, `GET /api/status`, and SSE `/api/events` snapshot, plus `enabled` support in `POST /api/firewall/allow`.
- **Zero-Touch One-Shot Desktop Setup & Safe Onboarding Demo (`#162`, PR `#165`)**:
  - Overhauled `opentiara setup` into a 5-step non-blocking Desktop-First pipeline (`scan` → `shield --all` + `connect --all` + MCP proxy wrapping → background Hub daemon → macOS Menu Bar + 1-click Console → optional safe demo) so AI agents finish in one command (`npx -y opentiara setup --yes --demo`) without hanging.
  - Added `opentiara demo onboarding [--fast] [--json]`: 100% synthetic firewall block + dummy `PAUSED_FOR_HUMAN` approval walkthrough (`0` real secrets touched).
  - Eliminated ephemeral `_npx` cache paths from installed hooks (`src/core/onboarding.mjs`) and OS background services (`src/core/service.mjs`).
  - Synced `README.md` (9-platform table, 1-prompt AI agent install flow, Desktop-First tiers) and `.claude-plugin/skills/opentiara-pair/SKILL.md`.
- **Cross-OS Native HITL Approval & Firewall Dialogs (`#161`, PR `#166`)**:
  - Extended `channels/desktop-hitl/index.mjs` to **Windows** (static PowerShell WinForms script with base64 UTF-8 JSON env payload — zero string interpolation) and **Linux** (`zenity --no-markup` → HTML-safe `kdialog` → `--` safe `notify-send`, headless auto-skip).
  - Auto-enabled across `darwin`, `win32`, and `linux` in `bootHub()`.
- **Pure-Rust `tiara-rs` v0.6 Parity (`#117`, PR `#167`)**:
  - Added `tiara-rs/src/audit.rs` (`HHP-AUDIT-ANCHOR-V1` SHA-256 hash-chained `AuditLog` + IEEE-P1363/DER ECDSA P-256 co-signing) and `tiara-rs/src/binding.rs` (`HHP-PAGE-V1`, `HHP-BIND-V1`, `HHP-RECEIPT-V1` redaction) with zero new crate dependencies and `tiara-guard` unchanged at **97 LOC**.
  - Added Rust routes `GET /api/receipts`, `GET /api/handoffs/:id/receipt`, `POST /api/handoffs/:id/verify-execution` (`409 DOM_STATE_DRIFT`), `POST /api/handoffs/:id/outcome`, `GET /api/audit`, `GET /api/audit/head`, and `POST /api/audit/anchor`.
  - Extended `scripts/hhp-conformance.mjs` to **8 cross-runtime HHP v1.0 conformance suites** (all 8 passing on both Node.js and Rust).

## [v0.8.1] — 2026-12-24 — 9-Agent Firewall Hooks, Desktop-First Native macOS HITL, 1-Click Auto-Login & Security Hardening

### Added
- **Universal Multi-Agent Firewall Hooks (9 Ecosystems, `#153`)**:
  - Native lifecycle hooks (`integrations/universal/hook.mjs`, `src/firewall/universal-hook.mjs`) for **Antigravity**, **Claude Code**, **OpenAI Codex CLI**, **Gemini CLI**, **Cursor**, **Windsurf (Cascade)**, **GitHub Copilot / VS Code**, **Cline**, and **OpenClaw**.
  - Added `opentiara shield --agent <id[,id2]> [--workspace <dir>]` and `opentiara hook <agent> [--event pre|post]`.
  - Added safe local screen-recording sandbox under `examples/live-recording-demo/` (synthetic honey-token `.env`, trojan `deploy-preflight/SKILL.md`, loopback `mock-collector.mjs`, poisoned MCP server, `toggle-shield.mjs`, `RECORDING_GUIDE.md`).
- **Desktop-First Native macOS HITL & 1-Click Auto-Login (`#155`)**:
  - Replaced broken iconless `osascript display notification` banners (which opened Script Editor's folder dialog) with interactive native macOS dialogs (`channels/desktop-hitl/index.mjs`) using OpenTiara's cached `.icns` icon and clear **`Approve Once` / `Block` / `Open Console`** & **`Keep Blocked` / `Always Allow` / `Open Console`** buttons.
  - Added strictly loopback-only, single-use 60s auto-login (`POST /api/auth/local-link`, `GET /auth/local`) and `opentiara open` CLI — zero manual token copy-paste or mobile app required.
  - Added `#firewall` / `#studio` hash routing and Desktop-First wording across Web Console and MCP `tiara_request_approval` guidance.

### Fixed & Hardened
- **Antigravity Hook Dogfooding Hardening (`#154`)**: Scoped `ANTIGRAVITY_SHIELD_MATCHER`, added `META_ORCHESTRATION_TOOLS` early-allow, prevented `HHP-001` false positives on file-edit tools and benign `git checkout`, and excluded built-in Antigravity system skills from attribution.
- **`HHP-001` Dev-CLI Prose Scoping**: Benign `gh` (`issue`/`pr`/`run`/`workflow`/`release`) and non-force `git` commands no longer false-positive on prose words (`payment`, `checkout`, `--delete-branch`) while secret reads, exfiltration, and destructive commands remain hard-blocked (`SF-001`/`EX-001`).
- **MCP Proxy & Egress Security Hardening (`#156`, `#157`, `#158`)**: Rejected JSON-RPC batch frames in `src/mcp/proxy.mjs` and hardened egress/elicitation validation.
- **README Onboarding (`#159`)**: Added prominent install-with-your-AI-agent prompt and fixed `v0.7` version drift.

## [v0.8.0] — 2026-12-24 — Bidirectional AI Agent Firewall, Interactive Little Snitch & Live Attack Simulator

### Killer Features (`#145`, `#146`, `#147`, `#148`)
- **Bidirectional Output Secret DLP & Indirect Prompt-Injection Neutralizer (`src/firewall/egress.mjs`, `#145`)**:
  - 12 ReDoS-safe egress DLP rules (`DLP-001`–`DLP-012`) scrubbing PEM keys, AWS, OpenAI, Anthropic, GitHub, Stripe, Slack, Google API keys, JWTs, DB URIs, Bearer tokens, and secret env vars to `[REDACTED_BY_OPENTIARA:<TYPE>]` (**0 secret bytes** to LLM or telemetry).
  - Quarantines hidden indirect prompt injections inside fetched pages & MCP responses via `<untrusted_screen_output>`.
  - Wired across MCP Action Proxy (`tools/call` responses), Claude Code `PostToolUse` (`integrations/claude-code/post-tool-use-hook.mjs`), and OpenClaw `tool:post` plugin.
- **Interactive Little Snitch Loop & `opentiara shield --all` (`#146`)**:
  - Added `POST /api/firewall/allow` with live `policy.yaml` persistence, hot-reload into `HandoffQueue`, and SSE `event: firewall_policy`.
  - Pocket Inbox Live Firewall Feed now includes 1-tap **Keep Blocked / Always Allow (tool/domain/path)** buttons and a live **SMART / STRICT / AUDIT** mode switcher.
  - Added `opentiara shield --all` installing Claude Code `PreToolUse + PostToolUse` hooks, OpenClaw `tool:pre/post` plugin, and wrapping all detected 3rd-party MCP servers in one command.
- **Live Attack Simulator Lab & 20-Attack Red-Team Benchmark (`src/firewall/simulator.mjs`, `#147`)**:
  - Upgraded Studio View 2 with a video-recording-ready **Live Attack Simulator** (**Play 15s Viral Demo Reel**, KPI strip, Before → After side-by-side diff, and interactive Red-Team Payload Tester).
  - Added Hub routes `GET /api/firewall/scenarios`, `POST /api/firewall/simulate`, `POST /api/firewall/test-payload`.
  - Upgraded `opentiara demo firewall` to all 5 bidirectional scenarios and added `opentiara demo redteam [--json]` (**20/20 attacks blocked · 0/5 false positives**).
- **Docs & Lockstep Release (`#148`)**: Refreshed `docs/LAUNCH_DEMO.md`, `docs/SECURITY_ARCHITECTURE.md`, and `docs/COMPARISON.md`, and bumped all 18 lockstep manifests to `0.8.0`.

## [v0.7.2] — 2026-12-23 — Static Scanner CLI Parsing & Markdown False-Positive Fixes

### `opentiara scan` Reliability (`#142`)
- **Boolean CLI Flag Parsing (`src/cli.mjs`)**: Known boolean flags (`--no-defaults`, `--json`, `--no-color`, `--fast`, `--dry-run`, `--help`, `--launch-chrome`, `--wrap-mcp`, `--unwrap-mcp`) no longer consume the following token, so `opentiara scan --no-defaults <path>` scans `<path>` instead of silently scanning 0 files.
- **Markdown False Positives Cut (`EX-005`, `EX-003`, `EX-002`, `SF-001`, `DC-003`)**:
  - `EX-005` (DNS exfil) now requires `dig`/`nslookup`/`host` in command position and ignores markdown inline-code spans as shell substitution.
  - `EX-003` (`curl`/`wget` + substitution) only matches real shell command backticks, not markdown code spans or prose.
  - `EX-002` (pipe into network) treats `||` as logical OR and skips markdown table rows in the static scanner.
  - `DC-003` requires an actual `curl`/`wget` argument before the pipe so prose mentions like `curl | sh` are not flagged.
  - `SF-001` downgrades documentation/setup `.env` mentions to `info` in the static scanner while real reads/exfiltration stay `critical`; `info` findings do not fail the scan CLI exit code.
- **Regression Tests**: Added `tests/scan-cli-and-markdown-fp.test.mjs` covering flag ordering, false-positive shapes, and true-positive attacks.

## [v0.7.1] — 2026-12-23 — Show HN Red-Team Proofing, 1-Click MCP Wrapping & VPS Firewall

### Local PC → 24/7 VPS/Linux Server Hardening (`#137`, `#138`)
- **Red-Team Evasion Normalization & VPS/Server Rules (`#137`)**:
  - Upgraded `normalizeFirewallInput` to decode ANSI-C hex escapes (`$'\x2e\x65\x6e\x76'`), normalize `${IFS}`/`$IFS`, collapse empty quotes & string concat splits (`'.en'+'v'`), and collapse simple shell brace expansions (`.e{n,n}v`).
  - Expanded `SF-001`/`SF-002` (preserving clean allow for `.env.example`/`.env.sample`/`.env.template`) and added `SF-011` (`/proc/*/environ`), `SF-012` (`~/.pgpass`, `~/.my.cnf`, k8s SA token, terraform/vault/stripe creds), `EX-008` (`scp`/`rsync`/`sftp`/`ftp`), `EX-009` (cloud IMDS `169.254.169.254`, `169.254.170.2`, `metadata.google.internal`), and `CD-006` (`printenv`/`env -0`, `pbcopy < .env`).
- **1-Click MCP Wrapping & `opentiara allow` Policy CLI (`#138`)**:
  - Added `opentiara shield --wrap-mcp | --unwrap-mcp | --mode smart|strict|audit | --agent <id>` across all 9 JSON agent MCP configs (`0600` `.bak` backups, idempotent, preserves `opentiara` itself, `env`, and remote URL entries).
  - Added `opentiara allow <path|domain|tool> <value> | --remove <kind> <value> | --list` backed by zero-dep YAML/JSON round-trip writer `updatePolicyFirewall`.
- **Release Reliability**: Extended Official MCP Registry npm-readiness polling window to 6 minutes (`24 × 15s`) so OIDC publishing completes on the first attempt.

## [v0.7.0] — 2026-12-23 — Little Snitch for Claude Code, OpenClaw & MCP

### Real-Time AI Agent Exfiltration Firewall (`#125`, `#126`, `#127`, `#128`)
- **Sub-Millisecond Firewall Engine & `SKILL.md:line` Attribution (`src/firewall/`, `#125`)**:
  - Added 5 ReDoS-safe rule sets (`SECRET_FILE_RULES`, `OUTBOUND_EXFIL_RULES`, `CREDENTIAL_DUMP_RULES`, `TOOL_POISONING_RULES`, `DESTRUCTIVE_CLI_RULES`) validated by `assertLinearSafeRegex`.
  - Defeats Unicode NFKC/zero-width/bidi/homoglyph obfuscation, shell quote-splitting (`c'a't $HOME/.s"s"h/id_rsa`), and symlink evasion (`fs.realpathSync`).
  - Pinpoints exact `SKILL.md:<line>` (64 KB transcript tail scan) or `mcp:<server>/<tool>` attribution, configurable via `firewall` (`smart` / `strict` / `audit` modes & allowlists) in `policy.yaml`.
- **Multi-Agent `opentiara shield`, OpenClaw Plugin, MCP `tools/list` Poisoning Guard & `opentiara scan` (`#126`)**:
  - Widened Claude Code `PreToolUse` hook matcher to `Bash|Read|Edit|Write|Grep|Glob|WebFetch|mcp__.*` with instant offline `exit 2` secret-theft blocking.
  - Added OpenClaw `tool:pre` firewall plugin (`integrations/openclaw/opentiara-firewall-plugin.mjs`) and OpenClaw auto-detection (10 supported AI agents).
  - Upgraded `opentiara proxy` to catch poisoned upstream MCP `tools/list` descriptions (`-32003 TIARA_PROXY_TOOL_POISONING`) before the LLM sees them.
  - Added `opentiara scan [path...] [--no-defaults] [--json]` static security auditor for `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, and `mcp.json`.
- **Live Little Snitch Monitor (`opentiara watch`), 0-Byte Phone Push & 15s Viral Demo (`#127`)**:
  - Added `POST/GET /api/firewall/events`, SSE `event: firewall`, secret-redacted `AuditLog` entries, 0-byte `FIREWALL_BLOCKED` phone push alerts (`ntfy` & Web Push), and PWA Live Firewall Feed.
  - Added `opentiara watch` live terminal monitor and `opentiara demo firewall [--fast] [--json]` 100% synthetic 15-second attack simulation.
- **Positioning Refresh & Launch Media (`#128`, `#131`, `#134`)**: Refreshed README, comparison/security/demo docs, studio launch media, and package/MCP Registry/Claude plugin metadata.

### Bidirectional MCP Elicitation & Zero-CDP MV3 Onboarding (`#112`, `#113`)
- **MCP Elicitation Bridge (`src/mcp/elicitation.mjs`, `#112`)**: Full bidirectional Form Mode & URL Mode elicitation bridging (`elicitation/create`) in `opentiara proxy` and `opentiara mcp` with Pocket Inbox UI support.
- **1-Click Zero-CDP Chrome MV3 Extension & Proxy Presets (`#113`)**: Added `opentiara extension install|status|path|manifest`, `opentiara connect --proxy playwright|chrome-devtools|playwright-raw`, and SLSA-attested MV3 extension zip packaging in `release.yml`.

## [v0.4.2] — 2026-12-22 — Chrome CDP Popup Fix & Hero Demo

### Browser Reliability & Developer Experience
- **Eliminated Repeated Chrome 136+ `"Allow remote debugging?"` Popups (#82)**:
  - Reuses a single persistent multiplexed browser WebSocket (`Target.attachToTarget` with `flatten: true`) in `--auto-connect` mode instead of opening/closing a new socket per CDP command.
  - Makes `opentiara doctor` inspect `DevToolsActivePort` passively by default (pass `--probe-ws` to actively probe live browser WebSockets) and isolates `HOME` / `XDG_CONFIG_HOME` in CLI tests (~5× faster test suite).
  - Automatically falls back to an open IPv4 loopback port (`9333+`, skipping `9223`) when `127.0.0.1:9222` is occupied by Chrome's native remote debugging listener.
- **Commute-Story Hero GIF & Real-UI Motion Walkthrough (#81)**: Added animated hero preview and launch walkthrough GIFs to `README.md`.
- **Zero-Secret Homebrew Tap Auto-Sync (#83)**: Accepted `--sha256` CLI alias in `scripts/generate-homebrew-formula.mjs` alongside zero-secret scheduled/manual formula sync in `OpenAgenticFlow/homebrew-tap`.

## [v0.4.1] — 2026-12-22 — Security Hardening, Phase 4 & Trust-Proof DX

### Security Hardening (`#65`, `#66`, `#67`, `#68` & Core Invariant Hardening)
- **Hardened `BlindCdpFirewall` & HTTP Discovery Proxy**: Expanded CDP firewall to block sensitive browser domains (`Network.*`, `Storage.*`, `DOMStorage.*`, `IndexedDB.*`, `Fetch.*`, `Debugger.*`, `HeapProfiler.*`, `Target.sendMessageToTarget`), enforced safe-eval allowlisting on shielded origins, and restricted HTTP CDP discovery strictly to `GET /json/list` and `GET /json/version`.
- **Parameter-Bound Hardware Signatures (`HHP-APPROVE-V1`)**: Bound `approvalDigest` into `HHP-APPROVE-V1` ECDSA P-256 signing & verification consistently across Node.js, Rust (`tiara-rs`), and Android (`DeviceApprovalSigner.kt`), and exposed `--require-device-signature` / `--enforce-signed-critical` in CLI & config.
- **Vault-to-Origin Binding & Safe Blind TOTP Default**: Added `vault_bindings` / `strict_vault_bindings` policy support, enforced `PAUSED_FOR_HUMAN` by default on `tiara_request_blind_totp`, and displayed `vaultRef → host` prominently on Pocket Inbox cards.
- **Origin-Only macOS iMessage OTP Matching**: Isolated untrusted agent `service_hint` to UI display only so automatic iMessage OTP routing strictly matches verified `allowedOrigin` domain tokens.
- **Unified Channel Approval Policy & Replay Protection (#65)**: Centralized hardware-signature policy enforcement in `HandoffQueue.approve()` across all channels, added Discord `±300s` timestamp & interaction replay cache, added Telegram `allowedUserIds` & timestamped 64-byte callback HMACs, and enforced `apiBodyOpts` on `/api/runs/:id/takeover/click`.
- **Tunnel & Session Transport Hardening (#66)**: Replaced query-string QR tokens with short-lived one-time fragment codes (`/#pair=<code>`), bucketed rate limits per forwarded client IP, enforced `SameSite=Strict` + mandatory `X-Tiara-Csrf: 1` or same-host `Origin` across Node & Rust, and enabled WebCrypto `tiara-e2e-v1` + `requireE2e` by default on `--tunnel cloudflare`.
- **Sandbox, CSP & Fail-Closed Guards (#67)**: Pinned `tiara-rs` `takeover/action` strictly to `ticket.tab_ws_url`, added strict `Content-Security-Policy` headers in Node & Rust, hardened `escapeHtml` & `data:image/` validation in Pocket Inbox, added `StringDecoder` + 1 MB line cap in `src/mcp/stdio.mjs`, and made the Claude Code `PreToolUse` hook fail-closed on malformed JSON and normalized command paths/flags.
- **Audit Log Rollover & Rust FIFO Nonce Cache (#68)**: Added anchored hash-chain verification across in-memory `AuditLog` rollovers with sensitive note redaction, and replaced full cache `clear()` with a bounded FIFO `BoundedNonceCache` in `tiara-rs`.

### Trust-Proof DX & Zero-Install Onboarding (`#47`, `#48`)
- **Zero-Leak Canary Self-Check (`opentiara doctor --leak-check`, #47)**: Spins up an isolated loopback Hub, injects random canary password and OTP secrets via MCP, and verifies **0 canary bytes leaked** across MCP JSON-RPC, HTTP `/api/status`, SSE `/api/events`, and `AuditLog`.
- **Trust Model FAQ & iPhone Safari Clarity (`docs/FAQ.md`, #48)**: Added a concise Trust Model FAQ covering prompt-injection boundaries, 2FA/Passkey/Turnstile matrix, iPhone Safari vs Android Chrome zero-install Takeover matrix, and safe canary first-run verification; updated `README.md` (< 10 KB) and `docs/WHAT_LEAVES_YOUR_MACHINE.md`.

### MCP Directory Readiness & OIDC Release Automation
- Added MCP tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), `glama.json`, and full OIDC release automation in `.github/workflows/release.yml` (npm Trusted Publishing, Official MCP Registry OIDC, PyPI OIDC, and Homebrew tap sync).

### Phase 4 — Policy Engine, Drag/Swipe Live Takeover & Zero-CDP Chrome Companion
- **Declarative Policy Engine (`src/core/policy.mjs`, `opentiara policy check`)**: Automatically loads `~/.opentiara/policy.yaml` (YAML or JSON) to enforce `blocked_origins` (`403 POLICY_DENIED` + audit entry), auto-elevate risk via `critical_origins` and `amount_thresholds` (parsing currency strings like `"$250.00"`), and trigger channel escalation timers (`Slack` / `Discord` / `ntfy` / `Telegram`) for unacknowledged approvals.
- **Drag/Swipe Live Takeover & Binary Frame Endpoint (`GET /api/handoffs/:id/frame`)**: Adds interpolated CDP `dragAt` (`src/nodes/chrome-cdp.mjs`), Simulator `dragAt`, pointer-gesture drag detection (`> 18px`) with `touch-action: none` in Pocket Inbox PWA, and raw binary image frame responses (`Cache-Control: no-store`).
- **Zero-CDP Chrome Extension MV3 Companion & Native Messaging (`extensions/chrome/`, `src/nodes/native-messaging.mjs`, `opentiara extension manifest`)**: Minimal-permission MV3 extension (`activeTab`, `nativeMessaging`, `scripting`) with strict `new URL(tab.url).origin` pinning and zero plaintext logging.
- **Official Homebrew Tap & npm Packaging Polish**: Published [`OpenAgenticFlow/homebrew-tap`](https://github.com/OpenAgenticFlow/homebrew-tap) (`brew tap OpenAgenticFlow/tap && brew install opentiara`, closed #43), validated `server.json` against the official MCP Registry, excluded `__pycache__/*.pyc`, and normalized `package.json` `bin`/`repository.url` for zero-warning npm 11 publishing.

## [v0.4.0] — Open-Source Human Sidecar (`HHP v1.0` + MCP)

### Zero-Knowledge Security & Sidecar Moat
- **Blind SMS OTP & RFC 6238 Blind TOTP (`tiara_request_blind_otp`, `tiara_request_blind_totp`)**: Injects origin-pinned 2FA codes and local Authenticator TOTP codes straight into Chrome DOM with **0 plaintext bytes** exposed to LLMs, MCP `stdout`, or SSE logs.
- **Cross-Platform Blind Vaults (`tiara_request_blind_fill`)**: Zero-dependency resolvers for macOS Keychain, 1Password CLI (`op`, including `--otp`), Bitwarden CLI (`bw`, including `totp`), Linux Secret Service, and Windows Credential Manager.
- **Sidecar-Enforced Parameter & DOM Binding (`tiara_verify_execution`, #46)**: Cryptographically binds approved action, origin, and structured `bound_params` into a single-use SHA-256 `approvalDigest`, blocking post-approval tampering (`403`) and replays (`409`).
- **Tamper-Evident Hash-Chained Audit Log (`GET /api/audit`, `opentiara audit verify|export`, #45)**: Secret-redacted SHA-256 JSONL audit chain (`~/.opentiara/audit.jsonl`, mode `0600`).
- **Hardcoded `< 100 LOC` Guard & Blind CDP Firewall**: Pure-Rust `tiara-guard` + `tiara-rs` daemon with `zeroize`, `BlindCdpProxy` (`--cdp-proxy-port 9223`), `tiara-e2e-v1` (ECDH P-256 + AES-256-GCM), and `HHP-APPROVE-V1` hardware ECDSA P-256 approval signing.

### Zero-Install Mobile & Team Channels
- **Zero-Install Phone PWA + RFC 8292/8291 Lock-Screen Web Push**: Native VAPID ES256 + `aes128gcm` push alerts on Android Chrome and iOS Safari with proxy-safe SSE sync and instant post-action UI updates.
- **5-Second Live Touch Takeover (`tiara_request_takeover`)**: Reuse isolated local Chrome sessions (`--launch-chrome` / `--auto-connect`) to clear Passkeys, Cloudflare Turnstile, and CAPTCHAs from your phone.
- **Permanent Tunnels & Persistent Pairing**: `--tunnel tailscale` (`tailscale serve`), `--tunnel cloudflare-named` (`TUNNEL_TOKEN` env-only), and `--persistent-pair` storing only SHA-256 session hashes on disk.
- **Team Channels (#39)**: Interactive Slack (HMAC-SHA256 `X-Slack-Signature`), Discord (native Node 22 Ed25519 Interactions), `ntfy`, and Telegram channels.
- **Native Mobile Companions**: Redesigned 3.4 MB Jetpack Compose Material 3 Android Companion APK (`mobile/android/`) and zero-dep `OpenTiaraCore` Swift package + iOS Shortcuts Blind-OTP (`mobile/ios/`).

### Multi-Client Distribution & Developer Experience
- **Zero-Arg Guided Setup & 9-Agent Auto-Connect**: `npx -y opentiara`, `opentiara connect --all` (Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Codex CLI, Cline, Gemini CLI, Antigravity), `opentiara doctor`, and `opentiara service install|status|uninstall`.
- **Official MCP Registry, Claude Code Plugin & SDKs**: `server.json` (`io.github.OpenAgenticFlow/tiara`), `.claude-plugin/` marketplace bundle, zero-dep JS/TS SDK (`opentiara/client`), zero-dep PyPI Python SDK (`sdk/python/`), and Homebrew formulas (`packaging/homebrew/`).
