# What Leaves Your Machine (OpenTiara Data-Flow Transparency)

OpenTiara is **local-first, zero-telemetry, and zero-dependency**. There is no OpenTiara cloud server, no user account, no analytics SDK, and no central credential vault.

This document specifies **exactly** where every byte of data goes when you run OpenTiara across the Node.js sidecar, the `tiara-rs` pure-Rust daemon, macOS local providers, push channels, and the Android Companion APK.

---

## Byte-Level Data Flow Matrix

| Data Category | Stays on Your Mac/PC? | Sent Over Your Tunnel (`cloudflared` / Tailscale) to Your Paired Phone? | Sent to Any LLM / MCP Caller? | Sent to OpenTiara Developers? |
| :--- | :---: | :---: | :---: | :---: |
| **SMS / Push OTP Codes (e.g. `492817`)** | Ephemeral in-RAM only during DOM injection; wiped immediately (`zeroize` in `tiara-rs`) | Only if forwarded *from* your phone to your Mac over HTTPS/loopback | **0 bytes (NEVER)** — agent receives strictly `{"masked":"••••••"}` | **0 bytes** |
| **Raw SMS / Notification / `chat.db` Text** | Discarded immediately after in-RAM regex extraction (`providers/otp-imessage-macos/` queries `~/Library/Messages/chat.db` read-only **only** while an `AWAITING_OTP` challenge is active) | **Never** sent by Android Companion — Android queries `GET /api/otp/challenges`, drops idle/unmatched messages locally, strips all personal SMS/notification PII in RAM, and relays strictly `"Verification code: <digits>"` | **0 bytes (NEVER)** | **0 bytes** |
| **macOS Keychain Secrets (`providers/vault-keychain-macos/`)** | Read via `/usr/bin/security` into ephemeral RAM only during `blind_fill` DOM injection; wiped immediately | **Never** | **0 bytes (NEVER)** | **0 bytes** |
| **Scoped Chrome Tab Frames (During `LIVE_TAKEOVER` / Approval)** | Captured from loopback Chrome CDP (`127.0.0.1:9222`) | **Yes** — strictly to your authenticated paired phone while takeover/approval is active | **Never** sent by OpenTiara (agent only gets sanitized text summary wrapped in `<untrusted_screen_output>`) | **0 bytes** |
| **Untrusted Page DOM Text** | Read locally via loopback CDP | Shown as sanitized audit entries in Pocket Inbox | Returned **only** wrapped inside `<untrusted_screen_output>` with tag-breakout sequences neutralized | **0 bytes** |
| **Pairing Token & Session Cookie** | Stored locally in RAM + optional `~/.opentiara/runtime.json` (`0600`); encrypted on Android with Keystore AES-256-GCM (`enc_pair_token`); OS CSPRNG fail-closed in `tiara-rs` | Exchanged via single-use fragment code (`/#pair=<code>`, never in proxy query logs) and `POST /auth/pair` into a distinct rotatable `HttpOnly; SameSite=Strict` (`+ Secure` on HTTPS) session cookie protected by mandatory `X-Tiara-Csrf: 1` / `Origin` CSRF checks; revocable via `POST /auth/logout` | **Never** | **0 bytes** |
| **Push Channel Alerts (`channels/ntfy-push/`, `channels/telegram-hitl/`)** | Formatted locally from sanitized ticket metadata (`agent`, `action`, `summary`, `origin`, `/#ticket=<id>` link) | Sent **only** if you opt in via `OPENTIARA_NTFY_TOPIC` or `OPENTIARA_TELEGRAM_BOT_TOKEN` + `OPENTIARA_TELEGRAM_CHAT_ID`; `ntfy` actions carry short-lived HMAC signatures (`OPENTIARA_CALLBACK_SECRET`), never `pairToken` | **Never** | **0 bytes** |
| **Audit Head Anchors (`HHP-AUDIT-ANCHOR-V1`, `src/core/audit-anchor.mjs`)** | **Off by default (`mode: "off"`)**. Contains strictly `{ seq, headHash, count, anchoredAt, reason }` — zero URLs, parameters, or secrets | Only if you opt in to `OPENTIARA_AUDIT_ANCHOR_WEBHOOK` (HTTPS or loopback HTTP only, signed with `X-Tiara-Anchor-Signature`) or phone co-signing (`POST /api/audit/anchor`) | **Never** | **0 bytes** |
| **Telemetry / Crash Reports / Usage Metrics** | None | None | None | **0 bytes** |

---

## Network Endpoints OpenTiara Contacts

1. **Loopback Chrome DevTools Protocol (`http://127.0.0.1:9222` or `localhost`):**
   - Strictly restricted to loopback by `assertLoopbackCdpUrl()` in [`src/nodes/chrome-cdp.mjs`](../src/nodes/chrome-cdp.mjs) and [`tiara-rs/crates/tiara-guard/src/lib.rs`](../tiara-rs/crates/tiara-guard/src/lib.rs).
2. **Optional Outbound Cloudflare Tunnel (`--tunnel cloudflare`):**
   - Spawns your locally installed `cloudflared` binary to establish an outbound-only encrypted tunnel from `127.0.0.1:<port>` so your iPhone or Android can reach your Pocket Inbox over 5G without opening any router or firewall ports.
   - Prefer zero third-party relays? Expose your loopback Hub via **`tailscale serve`** (`https://<host>.ts.net`) over your private WireGuard / Tailscale mesh—Android Companion requires HTTPS for non-loopback hosts (or `http://127.0.0.1:<port>` via USB `adb reverse`).
3. **Optional Opt-In Push Channels (`channels/`):**
   - **`ntfy` (`channels/ntfy-push/`):** Off by default. When `OPENTIARA_NTFY_TOPIC` is set, publishes sanitized UTF-8 JSON alerts (never OTPs, passwords, or `pairToken`) to `OPENTIARA_NTFY_URL` (default `https://ntfy.sh`, requiring HTTPS or loopback/Tailscale HTTP).
   - **`Telegram` (`channels/telegram-hitl/`):** Off by default. When both `OPENTIARA_TELEGRAM_BOT_TOKEN` and `OPENTIARA_TELEGRAM_CHAT_ID` are set, communicates strictly with `api.telegram.org` (or an HTTPS/loopback `OPENTIARA_TELEGRAM_API_URL`) and ignores all updates outside `OPENTIARA_TELEGRAM_CHAT_ID`.

---

## Proof by Local Self-Check & Automated CI

Verify zero leakage on your own machine anytime in 1 command (injects a synthetic canary password and synthetic 6-digit OTP through an isolated ephemeral Hub and checks MCP JSON-RPC, HTTP receipts, SSE frames, and `audit.jsonl`):

```bash
npx -y opentiara doctor --leak-check
```

The Zero-Leak invariant is also enforced in CI on every commit across all runtimes:
- **Node.js (`npm test`):** [`tests/acceptance.test.mjs`](../tests/acceptance.test.mjs), [`tests/providers.test.mjs`](../tests/providers.test.mjs), [`tests/channels.test.mjs`](../tests/channels.test.mjs), [`tests/mcp-and-handoff.test.mjs`](../tests/mcp-and-handoff.test.mjs), and [`tests/e2e-server.test.mjs`](../tests/e2e-server.test.mjs) inject canary OTP codes and Keychain secrets and assert **zero occurrences** across MCP `stdout`, `stderr`, HTTP receipts, SSE event streams, `ntfy`/Telegram payloads, and ticket state snapshots.
- **Rust (`cargo test`):** [`tiara-rs/tests/vault_zeroize_tests.rs`](../tiara-rs/tests/vault_zeroize_tests.rs) verifies `zeroize` byte-level memory wiping on drop and zero canary leakage across MCP `stdout` and HTTP responses.
- **Android (`./mobile/android/gradlew testDebugUnitTest` & `scripts/e2e-android-device.mjs`):** Verifies Android Keystore AES-256-GCM encryption (`OtpConfigStoreTest.kt`), HTTPS/loopback URL enforcement (`OtpExtractorTest.kt`), QR parser validation (`PairingQrParserTest.kt`), and zero leakage of `canaryOtp` or `pairToken` in `logcat` (`OpenTiaraOtp:*`).
