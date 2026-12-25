## Summary

<!-- Describe what this PR changes and why. -->

## Linked Issue

<!-- Link the GitHub Issue this PR addresses (e.g., Closes #10). -->
- Closes #

## Extension Track

- [ ] `track:provider` (OTP / local secret vault provider)
- [ ] `track:channel` (Mobile push / remote approval channel)
- [ ] `track:integration` (Agent middleware, MCP transport, hooks)
- [ ] `track:desktop` (Desktop HITL dialogs, macOS Menu Bar, Local Console)
- [ ] `track:core-rust` (`tiara-rs` / `tiara-firewall` / `tiara-mcp-proxy` / `tiara-sandbox` / `tiara-guard`)
- [ ] `track:distribution` / `security` / `documentation`

## Local Verification

- [ ] `npm test && npm run validate && npm run security:gauntlet`
- [ ] `test "$(wc -l < tiara-rs/crates/tiara-guard/src/lib.rs)" -lt 100 && cargo clippy --workspace --all-targets --manifest-path tiara-rs/Cargo.toml -- -D warnings && cargo test --workspace --manifest-path tiara-rs/Cargo.toml` *(if Rust touched)*

## Mandatory P0 Security & Hygiene Checklist ([`SECURITY.md`](../SECURITY.md))

- [ ] **Zero external runtime dependencies** in root `package.json` (`"dependencies": {}`).
- [ ] **Zero plaintext secret leakage:** OTPs, passwords, and raw messages never appear in MCP `stdout`/`stderr`, HTTP responses, SSE streams, push payloads, or disk logs.
- [ ] **Zero public port exposure:** Control plane binds strictly to loopback or Tailscale CGNAT (`100.64.0.0/10`); Chrome CDP remains loopback-only.
- [ ] **Non-overridable `PAUSED_FOR_HUMAN` & `< 100 LOC` `tiara-guard`:** Irreversible actions always pause for explicit human approval, and `tiara-rs/crates/tiara-guard/src/lib.rs` stays strictly under 100 lines.
- [ ] **Sanitized screen observations & clean repo hygiene:** Third-party DOM/OCR text is wrapped via `sanitizeScreenOutput()`; zero committed secrets, tokens, keystores, `.apk`, or local machine paths.
