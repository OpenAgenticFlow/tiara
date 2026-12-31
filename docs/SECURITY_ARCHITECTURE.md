# OpenTiara Security Architecture & Pure-Rust Core

OpenTiara enforces a strict zero-knowledge trust boundary across **five layers** — with **zero external runtime dependencies** in Node.js (`"dependencies": {}`), **zero central cloud**, and **zero telemetry** (see [`WHAT_LEAVES_YOUR_MACHINE.md`](WHAT_LEAVES_YOUR_MACHINE.md)).

<p align="center">
  <img src="assets/opentiara-architecture.png" alt="OpenTiara Architecture & Zero-Knowledge Trust Boundary" width="100%">
</p>

---

## Five Architectural Boundaries

1. **Layer 1 · `tiara-tunnel` (Encrypted Remote Control Plane)** — Binds strictly to loopback (`127.0.0.1` / `::1`) or Tailscale CGNAT (`100.64.0.0/10`), never `0.0.0.0`. Reaches your phone over outbound Cloudflare Quick Tunnel or Tailscale with zero open public ports.
2. **Layer 2 · `tiara-core` (Multi-Agent Handoff & Orchestrator)** — Coordinates `HHP v1.0` tickets across `stdio` MCP, Streamable HTTP `/mcp`, and HTTP/SSE callers.
3. **Layer 3 · `tiara-vault` (Blind Auth & Scoped OTP Broker)** — Injects single-use SMS OTPs and cross-platform vault credentials (`macOS Keychain`, `bw://`, `op://`, `secret-service://`, `wincred://`) directly into local Chrome DOM with atomic `location.origin` pinning — **0 plaintext bytes** ever reach LLM prompts, MCP `stdout`, or SSE logs.
4. **Layer 4 · `tiara-nodes` (Pluggable Execution Drivers)** — Loopback Chrome CDP (`--launch-chrome`, `--auto-connect`), `tiara-cdp-proxy` Blind CDP Firewall, and built-in Simulator.
5. **Layer 5 · `tiara-guard` (`PAUSED_FOR_HUMAN` Firewall)** — Wraps all third-party DOM/screen observations in `<untrusted_screen_output>`, strips Trojan-Source bidi & homoglyphs, and hard-stops irreversible actions for explicit phone confirmation.

---

## Defense-in-Depth Matrix ([`HHP v1.0`](../spec/HHP-1.0.md))

| Layer | Implementation | Guarantee |
| :--- | :--- | :--- |
| **Real-Time Agent Exfiltration Firewall** | `src/firewall/rules.mjs` · `src/firewall/index.mjs` · `src/firewall/base64-obfuscation.mjs` · `src/firewall/attribution.mjs` · `src/firewall/scanner.mjs` | 7 linear-safe rule sets (`assertLinearSafeRegex`) blocking `.env`/`~/.ssh`/AWS/Chrome Cookies/Keychain theft, VPS/server attacks (`/proc/*/environ`, `.pgpass`, `.my.cnf`, k8s SA tokens, cloud IMDS `169.254.169.254`, `scp`/`rsync`), outbound `curl`/DNS/socket exfil, credential dumps & MCP `tools/list` poisoning (`-32003`) in `<0.1ms`, defeating NFKC/homoglyph/quote-splitting/ANSI-C hex/`$IFS`/brace-expansion/symlink evasions and bounded base64 string literals (`b64decode`, `Buffer.from(..., "base64")`, `atob`, `echo ... | base64 -d`) with exact `SKILL.md:line` forensic attribution |
| **Bidirectional Output DLP & Injection Neutralizer** | `src/firewall/egress.mjs` · `integrations/claude-code/post-tool-use-hook.mjs` · `integrations/openclaw/` (`tool:post`) · `src/mcp/proxy.mjs` | 12 linear-safe egress DLP rules (`DLP-001`–`DLP-012`) redacting PEM keys, AWS, OpenAI, Anthropic, GitHub, Stripe, Slack, Google API keys, JWTs, DB URIs, Bearer tokens & secret env vars to `[REDACTED_BY_OPENTIARA:<TYPE>]` (**0 secret bytes to LLM**), plus indirect prompt-injection quarantine via `<untrusted_screen_output>` |
| **App-Layer E2E (`tiara-e2e-v1`)** | `src/crypto/e2e.mjs` · `tiara-rs/src/crypto.rs` | Ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM + AAD + anti-replay; 0 plaintext bytes even across Cloudflare Edge |
| **Blind CDP Firewall (`tiara-cdp-proxy`)** | `src/nodes/cdp-proxy.mjs` (`--cdp-proxy-port`) | Blocks agent `Runtime.evaluate` secret reads, `Network.getCookies`, `Fetch.enable`, and `Debugger.*` (`-32003`) |
| **Device-Signed Approvals (`HHP-APPROVE-V1`)** | `src/crypto/device-signing.mjs` · `tiara-rs/src/crypto.rs` | Paired-device WebCrypto / OS Keychain ECDSA P-256 signatures over single-use `approvalNonce` |
| **Declarative Policy Engine** | `src/core/policy.mjs` · `~/.opentiara/policy.yaml` | Origin denylists (`403 POLICY_DENIED`), amount/origin `critical` elevation, and channel escalation timers |
| **Parameter Binding & Audit Chain** | `src/core/binding.mjs` · `src/core/audit-log.mjs` · `src/core/audit-anchor.mjs` | Single-use SHA-256 `approvalDigest` + `HHP-PAGE-V1` page-state binding, tamper-evident local `audit.jsonl`, and opt-in `HHP-AUDIT-ANCHOR-V1` external anchoring |
| **Hard Browser Interceptor** | `src/mcp/proxy.mjs` · `src/nodes/cdp-proxy.mjs` | Transparent MCP stdio action proxy (`opentiara proxy`) + CDP `critical_origins` click/submit hard freeze (`TIARA_BLIND_CDP_FROZEN`) |
| **Zero-CDP Chrome MV3 Companion** | `extensions/chrome/` · `src/nodes/native-messaging.mjs` | Minimal permissions (`activeTab`, `nativeMessaging`, `scripting`) with strict `new URL(tab.url).origin` pinning |
| **Hardened `< 100 LOC` Guard & Fuzzing** | `tiara-rs/crates/tiara-guard/` · `tests/adversarial-guard.test.mjs` | Unicode NFKC, zero-width/bidi & homoglyph defense + 10k-iter property fuzzing + `cargo-fuzz` |
| **OS Sandboxing & SLSA CI** | `security/sandbox/` · `.github/workflows/security.yml` | macOS Seatbelt + Linux `systemd` firewall + `cargo-deny` + `cargo-audit` + SLSA provenance |
| **Cross-Runtime Conformance** | `spec/HHP-1.0.md` · `scripts/hhp-conformance.mjs` | Identical black-box HHP v1.0 verification against both Node.js Hub and Rust `tiara-rs` in CI |
| **Safe YOLO OS-Kernel Sandbox & Zero-Cert LLM Cloak** | `src/sandbox/yolo.mjs` · `src/firewall/cloak-proxy.mjs` | macOS Seatbelt / Linux Bubblewrap confinement (`opentiara yolo`) + loopback-only RAM vault `{{TIARA_*_N}}` placeholder proxy (`opentiara cloak`, `docs/CLOAK_AND_YOLO.md`) |
| **Team Governance & Adversarial Gauntlet (`v1.0.0`)** | `src/core/policy-signing.mjs` · `src/core/siem-export.mjs` · `src/firewall/gauntlet.mjs` | Ed25519 org policy lock (`403 ORG_POLICY_LOCKED`), M-of-N quorum (`#119`), keyless `UNKNOWN_OUTCOME` lock, OTLP/CEF SIEM export (`#118`), and reproducible 5-suite gauntlet (`docs/SECURITY_GAUNTLET.md`) |

---

### Base64 obfuscation decoding (best-effort)

`src/firewall/base64-obfuscation.mjs` decodes bounded, printable base64 string literals that are passed to a known decode call (`base64.b64decode("...")`, `codecs.decode("...", "base64")`, `Buffer.from("...", "base64")`, `atob("...")`, `base64 -d <<< "..."`, `echo ... | base64 -d`) and appends the plaintext to the normalized input, so the existing `SF-*` / `EX-*` rules see what the command would actually read. When a shell command runs a local script file (`python3 script.py`, `node script.js`, `bash run.sh`), the same bounded scan reads up to 128 KB of that script and checks only decoded base64 literals against `SF-*` / `EX-*`.

Opaque base64 payloads that do not contain a known sensitive path are gated by `OB-001` (decoded payload passed to `eval`/`exec`/`system`) and `OB-002` (file opened from a decoded path), which require approval in `smart` mode.

This is a convenience layer, not a security boundary. Values assembled at runtime, nested encodings, or a script created and executed inside the same command are out of scope for a regex hook. Use `opentiara yolo` (Seatbelt / Bubblewrap), Docker, or a separate OS user for isolation that does not depend on pattern matching.

---

## Trust Boundary: `HHP-APPROVE-V1` vs. Hub-Local `audit.jsonl`

- **Phone-Signed Approvals (`HHP-APPROVE-V1`)**: Non-repudiable even against a compromised desktop Hub because the ECDSA P-256 private key never leaves the paired phone's hardware keystore.
- **Hub-Local `audit.jsonl` SHA-256 Chain**: Tamper-evident against accidental corruption or in-place edits (`opentiara audit verify`). However, a full desktop compromise with write access can truncate or rewrite a purely local file from `seq: 1`.
- **Opt-In External Anchoring (`HHP-AUDIT-ANCHOR-V1`, off by default)**: Bind the audit head hash externally via an append-only anchor file (`--out`), an HTTPS/loopback webhook with HMAC (`X-Tiara-Anchor-Signature`), or paired-device ECDSA P-256 co-signing (`GET /api/audit/head` → `POST /api/audit/anchor`), then verify with `opentiara audit verify --anchor <file>`.

---

## 5-Crate Pure-Rust Security Workspace (`tiara-rs/`)

OpenTiara follows the `esbuild` / `Biome` hybrid architecture: a **Pure-Rust multi-crate security core** (`<2ms` cold start, guaranteed `O(n)` finite-automaton regex matching, `zeroize` RAM secret wiping) paired with a zero-dependency Node.js `npx` launcher (`src/core/native-rust.mjs`) that transparently delegates to `tiara-rs` when installed and falls back cleanly to Node.js otherwise.

| Crate | Path | Responsibility |
| :--- | :--- | :--- |
| **`tiara-guard`** | `tiara-rs/crates/tiara-guard/` | Auditable **`< 100 LOC`** (`97 LOC`) invariant kernel: `PAUSED_FOR_HUMAN`, NFKC/bidi/homoglyph defense, loopback host & CDP assertions |
| **`tiara-firewall`** | `tiara-rs/crates/tiara-firewall/` | Linear-time `O(n)` firewall (`SF`/`EX`/`CD`/`TP`/`DC`/`PC`), Output DLP (`DLP-001`–`012`), Privacy PII (`PII-001`–`008`), `SI-001`–`003`, 9-agent `<2ms` lifecycle hook, static scanner, 0–100 trust scorecard |
| **`tiara-mcp-proxy`** | `tiara-rs/crates/tiara-mcp-proxy/` | TOFU `mcp-lock.json` (`RP-001`/`RP-002`) + fail-closed stdio JSON-RPC 2.0 proxy (batch rejection `-32600`, tool poisoning block `-32003`, Output DLP) |
| **`tiara-sandbox`** | `tiara-rs/crates/tiara-sandbox/` | OS-kernel Safe YOLO confinement (macOS Seatbelt / Linux Bubblewrap + live canary self-test) + `zeroize::Zeroizing<String>` RAM-only `CloakVault` & `StreamingRehydrator` |
| **`tiara-rs`** | `tiara-rs/src/` | Static CLI & HTTP/SSE Hub (`hook`, `scan`, `score`, `lock`, `proxy`, `yolo`, `cloak`, `gauntlet`, `serve`, `mcp`, `cdp-tabs`, `guard-check`) |

```bash
# Install via official Homebrew Tap or crates.io guard crate
brew tap OpenAgenticFlow/tap && brew install tiara-rs
cargo add tiara-guard

# Build & verify full 5-crate workspace from source
test "$(wc -l < tiara-rs/crates/tiara-guard/src/lib.rs)" -lt 100
cargo test --workspace --manifest-path tiara-rs/Cargo.toml
cargo build --release --manifest-path tiara-rs/Cargo.toml
./tiara-rs/target/release/tiara-rs gauntlet --fuzz-iterations 2000
./tiara-rs/target/release/tiara-rs serve --host 127.0.0.1 --port 7742
```

---

## Declarative Workflow Spec (`workflows/*.yaml`)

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
