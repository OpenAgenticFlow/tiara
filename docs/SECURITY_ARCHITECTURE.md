# OpenTiara Security Architecture

OpenTiara is a local-first **Trusted Surface / approval layer** between AI
agents and irreversible actions. It has **zero external runtime dependencies** in
Node.js (`"dependencies": {}`), **no central cloud**, and **no telemetry** (see
[`WHAT_LEAVES_YOUR_MACHINE.md`](WHAT_LEAVES_YOUR_MACHINE.md)).

It is **not** an OS sandbox, a secret vault, or an MCP scanner. The local
regex/hook layer is a **fast local tripwire**, not a security boundary: command
strings can be bypassed by globbing, alternative flags, or scripts. True
process/file isolation belongs to an OS sandbox such as OpenShell,
`anthropics/sandbox-runtime`, `nono`, bubblewrap, Seatbelt, or Docker.

<p align="center">
  <img src="assets/opentiara-architecture.png" alt="OpenTiara architecture overview" width="100%">
</p>

---

## Architectural boundaries

1. **Layer 1 · `tiara-tunnel` (Encrypted remote control plane)** — Binds to
   loopback (`127.0.0.1` / `::1`) or Tailscale CGNAT (`100.64.0.0/10`), not
   `0.0.0.0`. Optional phone access runs over outbound Cloudflare Tunnel or
   Tailscale.
2. **Layer 2 · `tiara-core` (Approval queue, binding, receipts)** — Coordinates
   `HHP v1.0` tickets across `stdio` MCP, Streamable HTTP `/mcp`, and HTTP/SSE
   callers. `HHP-*` names are protocol headers and envelopes used inside
   OpenTiara, not a separate product name.
3. **Layer 3 · `tiara-vault` (Blind auth broker)** — Injects single-use SMS OTPs,
   TOTP codes, and local vault credentials (`macOS Keychain`; other adapters are
   experimental) into local Chrome DOM with `location.origin` pinning. On these
   blind paths the secret goes into the page instead of being returned to the
   model.
4. **Layer 4 · `tiara-nodes` (Execution drivers)** — Loopback Chrome CDP
   (`--launch-chrome`, `--auto-connect`), `tiara-cdp-proxy` Blind CDP proxy, and
   a built-in simulator.
5. **Layer 5 · `tiara-guard` (`PAUSED_FOR_HUMAN` guard)** — Wraps third-party
   DOM/screen observations in `<untrusted_screen_output>`, strips Trojan-Source
   bidi and homoglyphs, and stops irreversible actions for explicit human
   confirmation.

---

## Defense-in-depth matrix ([`HHP v1.0`](../spec/HHP-1.0.md))

| Layer | Implementation | Design property and scope |
| :--- | :--- | :--- |
| **Approval state machine & binding** | `src/core/handoff-queue.mjs` · `src/core/binding.mjs` · `src/core/receipt.mjs` | Single-use `approvalDigest` + `HHP-PAGE-V1` snapshot binding, `409 DOM_STATE_DRIFT` re-check before execution, `HHP-RECEIPT-V1` receipt in a SHA-256 hash-chained `audit.jsonl`. Browser binding ships today; shell/git/cloud/SQL/payment binding is roadmap. |
| **Local tripwire hook engine (best-effort)** | `src/firewall/rules.mjs` · `src/firewall/index.mjs` · `src/firewall/attribution.mjs` · `src/firewall/scanner.mjs` | 5 linear-safe rule sets (`assertLinearSafeRegex`) flag common secret reads (`.env`, `~/.ssh`, AWS, Chrome cookies, Keychain), outbound exfil, and destructive patterns with `SKILL.md:line` attribution. **Regex/command-string rules can be bypassed and are not a security boundary.** In-process rule-engine time is microseconds; real cold-start hook invocation measured ~170 ms pass / ~190 ms block on the v1.0.5 JS path. |
| **Bidirectional output DLP & injection neutralizer** | `src/firewall/egress.mjs` · `integrations/claude-code/post-tool-use-hook.mjs` · `integrations/openclaw/` (`tool:post`) · `src/mcp/proxy.mjs` | 12 linear-safe egress DLP rules (`DLP-001`–`DLP-012`) redact common PEM, AWS, OpenAI, Anthropic, GitHub, Stripe, Slack, Google API key, JWT, DB URI, Bearer token, and secret env-var patterns to `[REDACTED_BY_OPENTIARA:<TYPE>]`, plus indirect prompt-injection quarantine via `<untrusted_screen_output>`. Pattern-based, not exhaustive. |
| **App-layer E2E (`tiara-e2e-v1`)** | `src/crypto/e2e.mjs` · `tiara-rs/src/crypto.rs` | Ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM + AAD + anti-replay; keeps OTP/approval payloads unreadable at TLS-terminating relays. |
| **Blind CDP proxy (`tiara-cdp-proxy`)** | `src/nodes/cdp-proxy.mjs` (`--cdp-proxy-port`) | Blocks agent `Runtime.evaluate` secret reads, `Network.getCookies`, `Fetch.enable`, and `Debugger.*` (`-32003`) while allowing benign navigation. |
| **Device-signed approvals (`HHP-APPROVE-V1`)** | `src/crypto/device-signing.mjs` · `tiara-rs/src/crypto.rs` | Paired-device ECDSA P-256 signatures over single-use `approvalNonce` for `PAUSED_FOR_HUMAN` challenges. |
| **Declarative policy engine** | `src/core/policy.mjs` · `~/.opentiara/policy.yaml` | Origin denylists (`403 POLICY_DENIED`), amount/origin `critical` elevation, and channel escalation timers. Signed org policy is contrib-candidate (frozen). |
| **Audit chain & anchoring** | `src/core/audit-log.mjs` · `src/core/audit-anchor.mjs` | Tamper-evident local `audit.jsonl` (`opentiara audit verify`), opt-in `HHP-AUDIT-ANCHOR-V1` external anchoring. A host with full write access can still rewrite local state unless anchored externally. |
| **Hard browser interceptor** | `src/mcp/proxy.mjs` · `src/nodes/cdp-proxy.mjs` | Transparent MCP stdio action proxy (`opentiara proxy`) + CDP `critical_origins` click/submit hard freeze (`TIARA_BLIND_CDP_FROZEN`). |
| **Zero-CDP Chrome MV3 companion** | `extensions/chrome/` · `src/nodes/native-messaging.mjs` | Minimal permissions (`activeTab`, `nativeMessaging`, `scripting`) with strict `new URL(tab.url).origin` pinning. |
| **`< 100 LOC` guard & fuzzing** | `tiara-rs/crates/tiara-guard/` · `tests/adversarial-guard.test.mjs` | Unicode NFKC, zero-width/bidi and homoglyph defense + 10k-iteration property fuzzing + `cargo-fuzz`. |
| **OS sandbox convenience wrapper** | `src/sandbox/yolo.mjs` · `tiara-rs/crates/tiara-sandbox/` | macOS Seatbelt / Linux Bubblewrap confinement (`opentiara yolo`) + loopback-only RAM vault `{{TIARA_*_N}}` placeholder proxy (`opentiara cloak`). For real isolation, use the OS sandbox directly or keep this wrapper enabled. |
| **Gauntlet** | `src/firewall/gauntlet.mjs` · `scripts/security-gauntlet.mjs` | Reproducible 5-suite gauntlet testing OpenTiara's own rules (`docs/SECURITY_GAUNTLET.md`). It validates its own rule set, not third-party bypass coverage. |

---

## Trust boundary: `HHP-APPROVE-V1` vs. hub-local `audit.jsonl`

- **Phone-signed approvals (`HHP-APPROVE-V1`)**: the ECDSA P-256 private key
  stays in the paired phone's hardware keystore; a compromised desktop Hub alone
  cannot produce a valid signature over a fresh single-use `approvalNonce`.
- **Hub-local `audit.jsonl` SHA-256 chain**: tamper-evident against accidental
  corruption or partial in-place edits (`opentiara audit verify`). A full desktop
  compromise with write access can truncate or rewrite a local file from `seq: 1`.
- **Opt-in external anchoring (`HHP-AUDIT-ANCHOR-V1`, off by default)**: bind
  the audit head hash externally via an append-only anchor file (`--out`), an
  HTTPS/loopback webhook with HMAC (`X-Tiara-Anchor-Signature`), or paired-device
  ECDSA P-256 co-signing (`GET /api/audit/head` → `POST /api/audit/anchor`), then
  verify with `opentiara audit verify --anchor <file>`.

---

## Rust workspace (`tiara-rs/`) — optional today

The repository contains a 5-crate Rust workspace. **The npm default path runs
the JS engine (`src/`); the Rust core is not the default hook path today.** The
planned direction is to unify the judgment path behind a Rust core with a thin
launcher. `npx -y opentiara hook` is also not version-pinned yet; a pinned native
binary default is planned.

| Crate | Path | Responsibility |
| :--- | :--- | :--- |
| **`tiara-guard`** | `tiara-rs/crates/tiara-guard/` | Auditable **`< 100 LOC`** (`97 LOC`) invariant kernel: `PAUSED_FOR_HUMAN`, NFKC/bidi/homoglyph defense, loopback host and CDP assertions |
| **`tiara-firewall`** | `tiara-rs/crates/tiara-firewall/` | Linear-time `O(n)` tripwire rules (`SF`/`EX`/`CD`/`TP`/`DC`/`PC`), Output DLP (`DLP-001`–`012`), Privacy PII (`PII-001`–`008`), `SI-001`–`003`, 9-agent hook engine, static scanner, 0–100 trust scorecard |
| **`tiara-mcp-proxy`** | `tiara-rs/crates/tiara-mcp-proxy/` | TOFU `mcp-lock.json` (`RP-001`/`RP-002`) + fail-closed stdio JSON-RPC 2.0 proxy (batch rejection `-32600`, tool poisoning block `-32003`, output DLP) |
| **`tiara-sandbox`** | `tiara-rs/crates/tiara-sandbox/` | OS-kernel Safe YOLO confinement (macOS Seatbelt / Linux Bubblewrap + canary self-test) + `zeroize::Zeroizing<String>` RAM-only `CloakVault` and streaming rehydrator |
| **`tiara-rs`** | `tiara-rs/src/` | Static CLI and HTTP/SSE Hub (`hook`, `scan`, `score`, `lock`, `proxy`, `yolo`, `cloak`, `gauntlet`, `serve`, `mcp`, `cdp-tabs`, `guard-check`) |

```bash
# Install via Homebrew Tap or crates.io guard crate
brew tap OpenAgenticFlow/tap && brew install tiara-rs
cargo add tiara-guard

# Build and verify the workspace from source
test "$(wc -l < tiara-rs/crates/tiara-guard/src/lib.rs)" -lt 100
cargo test --workspace --manifest-path tiara-rs/Cargo.toml
cargo build --release --manifest-path tiara-rs/Cargo.toml
./tiara-rs/target/release/tiara-rs gauntlet --fuzz-iterations 2000
./tiara-rs/target/release/tiara-rs serve --host 127.0.0.1 --port 7742
```

---

## Module status

| Area | Status |
| :--- | :--- |
| Approval gate, state binding, signed approvals, receipts, audit chain | Core |
| Desktop approval surface, MCP proxy and lock, blind auth handoff | Core |
| Local tripwire hooks, output DLP, Privacy Receipt, scanner/scorecard | Core, best-effort |
| Telegram, Slack, Discord, ntfy channels; extra vault adapters; PWA tunnel | Experimental |
| M-of-N quorum, SIEM export, signed org policy | contrib-candidate (frozen until design partner demand) |

---

## Declarative workflow spec (`workflows/*.yaml`)

```yaml
api_version: "opentiara/v0.1"
kind: "CrossDeviceWorkflow"
metadata:
  id: "passkey-turnstile-takeover"
  name: "05 · Passkey, Turnstile & App-Push Auth (Live Takeover)"
auth_bridge:
  credential_store: "os_keychain"
  blind_otp: true
  expose_secrets_to_llm: false
hitl_guard:
  enforce_core_hitl: true
  pause_state: "PAUSED_FOR_HUMAN"
  blocked_action_patterns:
    - "(?i)\\b(pay|wire|transfer|checkout|delete|submit_final|grant_oauth)\\b"
```
