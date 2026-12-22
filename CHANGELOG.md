# Changelog

All notable changes to **OpenTiara** are documented in this file.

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
- **Official MCP Registry, Claude Code Plugin & SDKs**: `server.json` (`io.github.openkeep/opentiara`), `.claude-plugin/` marketplace bundle, zero-dep JS/TS SDK (`opentiara/client`), zero-dep PyPI Python SDK (`sdk/python/`), and Homebrew formulas (`packaging/homebrew/`).
