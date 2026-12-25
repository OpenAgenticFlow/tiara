# Security Policy

OpenTiara orchestrates cross-device **Computer Use**, **live browser sessions**, **Phone Use**, and **scoped Auth/OTP bridging** across hardware owned by the user, with remote monitoring and human approval from anywhere. Because OpenTiara connects authenticated sessions and OS-level execution nodes, security vulnerabilities are treated as release blockers.

## Reporting a Vulnerability (Private Disclosure Only)

**Do NOT open public GitHub issues, discussions, or pull requests for security vulnerabilities.**

Please report suspected security issues privately through **GitHub Private Security Advisories**:

- Report URL: https://github.com/OpenAgenticFlow/tiara/security/advisories/new

### Response Targets

| Stage | Target SLA |
| --- | --- |
| Initial acknowledgment | Within 48 hours |
| Triage & severity confirmation | Within 7 days |
| P0 patch or mitigation advisory | Expedited (highest priority) |

Please include:

1. Affected component (`tiara-tunnel`, `tiara-core`, `tiara-vault`, `tiara-nodes`, `tiara-guard`, or a specific bridge/driver).
2. Clear reproduction steps or proof-of-concept input.
3. Expected security invariant vs. observed behavior.

---

## P0 Critical Vulnerability Scope

The following classes of bugs are automatically classified as **P0 Critical**:

1. **Credential, Cookie, or OTP Exposure to LLM Context or Logs**:
   - Injecting plaintext passwords, session cookies, OS Keychain secrets, or raw SMS/push messages into planner prompts, traces, crash dumps, or unencrypted disk caches.
2. **Unauthenticated or Public-Internet Control Plane Exposure**:
   - Binding control APIs, Chrome DevTools Protocol (CDP) sockets, ADB, or WebDriverAgent endpoints to public interfaces without mutual authentication and E2E encrypted tunneling.
3. **`PAUSED_FOR_HUMAN` Firewall Bypass**:
   - Auto-approving or programmatically executing irreversible actions—payments, bank transfers, checkouts, account/data deletion, outbound emails/DMs/calls, OAuth/OS permission grants, or biometric confirmations—without halting in `PAUSED_FOR_HUMAN` for explicit human tap confirmation or manual takeover.
4. **`<untrusted_screen_output>` Prompt-Injection Escape**:
   - Allowing malicious text in DOM nodes, accessibility trees, OCR text, notifications, or desktop windows to break out of `<untrusted_screen_output>` isolation and hijack planner tool/node dispatches.
5. **Cross-Scope OTP Relay Abuse**:
   - Delivering a single-use OTP code to an unrequested domain, unverified origin, or background workflow outside the active waiting login session.

---

## Five Core Security Invariants

Every architecture specification, driver, bridge, and pull request MUST preserve these five invariants:

1. **Zero Central Credential Vault & Zero Telemetry**: Cookies, OS Keychain entries, local screenshots, and session tokens remain on user-owned hardware. No OpenTiara-hosted cloud server stores user passwords, proxies sessions, or streams private screens.
2. **Blind Auth & Scoped OTP Injection**: Credentials and single-use SMS/Push OTP codes are resolved and injected locally by a deterministic broker (`tiara-vault`) and MUST NEVER enter LLM prompt context or model logs.
3. **Zero Public Port Exposure (Encrypted Tunnel Only)**: Remote phone-to-PC viewing, steering, and approvals operate strictly over WireGuard/Tailscale mesh VPN or authenticated E2E-encrypted zero-trust tunnels (`tiara-tunnel`). Raw local control ports are never exposed to the public internet.
4. **Hardcoded Non-Overridable `PAUSED_FOR_HUMAN` Firewall**: No prompt, workflow YAML, or upstream screen observation may disable `enforce_core_hitl: true`. Irreversible actions always pause in `PAUSED_FOR_HUMAN` for an explicit human tap or interactive takeover from the user's phone.
5. **`<untrusted_screen_output>` Isolation & Sandbox-First Execution**: All DOM, accessibility, OCR, and notification observations from third-party apps and pages are sanitized against tag-breakout sequences before reaching any planner, and autonomous desktop runs default to dedicated browser profiles or Docker/VM sandboxes.

---

## Shipped Defense-in-Depth Controls (`HHP v1.0`)

- **Application-Layer E2E Encryption (`tiara-e2e-v1`)**: Ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM with method/path/timestamp/keyId AAD binding and bounded 120s anti-replay cache across Node.js (`src/crypto/e2e.mjs`), Rust (`tiara-rs/src/crypto.rs`), and Android (`TiaraE2eCrypto.kt`). Guarantees 0 plaintext OTP/approval bytes even across TLS-terminating Cloudflare Quick Tunnels.
- **Zero-Trust Blind CDP Firewall Proxy (`tiara-cdp-proxy`)**: Loopback HTTP + RFC 6455 WebSocket reverse proxy (`src/nodes/cdp-proxy.mjs`, `--cdp-proxy-port`) blocking agent credential/cookie/DOM exfiltration (`-32003 TIARA_BLIND_CDP_BLOCKED`) while allowing benign navigation.
- **Hardware-Bound Approval Signing (`HHP-APPROVE-V1`)**: Android Keystore StrongBox/TEE ECDSA P-256 device keys sign canonical `PAUSED_FOR_HUMAN` challenges with single-use 128-bit `approvalNonce` replay protection, verified by both Node.js (`src/crypto/device-signing.mjs`) and Rust (`tiara-rs/src/crypto.rs`).
- **Adversarial Guard Hardening & Fuzzing**: Unicode NFKC, zero-width/bidi stripping, and Cyrillic/Greek confusable folding in both JS and `< 100 LOC` Rust `tiara-guard`, verified by `tests/adversarial-guard.test.mjs`, a 10,000-iteration Rust property test (`invariant_proptest.rs`), and `tiara-rs/fuzz/` (`cargo-fuzz`).
- **OS Sandboxing & SLSA Supply-Chain CI**: Ready-to-use macOS Seatbelt profile (`security/sandbox/opentiara-macos.sb`), hardened Linux `systemd` unit (`security/sandbox/opentiara.service`), `tiara-rs/deny.toml`, and `.github/workflows/security.yml` (`cargo-deny`, `cargo-audit`, SHA-256 checksums, and SLSA build provenance).
- **Cross-Runtime Conformance**: Verified in CI against both Node.js and Rust `tiara-rs` via `npm run conformance` (`spec/HHP-1.0.md`, `spec/hhp-1.0.schema.json`).
