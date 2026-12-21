# What Leaves Your Machine (OpenTiara Data-Flow Transparency)

OpenTiara is **local-first, zero-telemetry, and zero-dependency**. There is no OpenTiara cloud server, no user account, no analytics SDK, and no central credential vault.

This document specifies **exactly** where every byte of data goes when you run OpenTiara.

---

## Byte-Level Data Flow Matrix

| Data Category | Stays on Your Mac/PC? | Sent Over Your Tunnel (`cloudflared` / Tailscale) to Your Paired Phone? | Sent to Any LLM / MCP Caller? | Sent to OpenTiara Developers? |
| :--- | :---: | :---: | :---: | :---: |
| **SMS / Push OTP Codes (e.g. `492817`)** | Ephemeral in-RAM only during DOM injection; wiped immediately | Only if entered/forwarded *from* your phone to your Mac over HTTPS/WireGuard | **0 bytes (NEVER)** — agent receives strictly `{"masked":"••••••"}` | **0 bytes** |
| **Raw SMS / Notification Message Text** | Discarded immediately after regex extraction | Only during inbound webhook delivery from your phone | **0 bytes (NEVER)** | **0 bytes** |
| **OS Keychain / 1Password / Bitwarden Secrets** | Ephemeral in-RAM only during blind DOM fill | **Never** | **0 bytes (NEVER)** | **0 bytes** |
| **Scoped Chrome Tab Frames (During `LIVE_TAKEOVER` / Approval)** | Captured from loopback Chrome CDP (`127.0.0.1:9222`) | **Yes** — strictly to your authenticated paired phone while takeover/approval is active | **Never** sent by OpenTiara (agent only gets sanitized text summary wrapped in `<untrusted_screen_output>`) | **0 bytes** |
| **Untrusted Page DOM Text** | Read locally via loopback CDP | Shown as sanitized audit entries in Pocket Inbox | Returned **only** wrapped inside `<untrusted_screen_output>` with tag-breakout sequences neutralized | **0 bytes** |
| **Pairing Token & Session Cookie** | Stored locally in RAM + optional `~/.opentiara/runtime.json` (`0600`) | Exchanged once via `?pair=<token>` into `HttpOnly; SameSite=Strict` cookie | **Never** | **0 bytes** |
| **Telemetry / Crash Reports / Usage Metrics** | None | None | None | **0 bytes** |

---

## Network Endpoints OpenTiara Contacts

1. **Loopback Chrome DevTools Protocol (`http://127.0.0.1:9222` or `localhost`):**
   - Strictly restricted to loopback by `assertLoopbackCdpUrl()` in [`src/nodes/chrome-cdp.mjs`](../src/nodes/chrome-cdp.mjs).
2. **Optional Outbound Cloudflare Tunnel (`--tunnel cloudflare`):**
   - Spawns your locally installed `cloudflared` binary to establish an outbound-only encrypted tunnel from `127.0.0.1:<port>` so your iPhone or Android can reach your Pocket Inbox over 5G without opening any router or firewall ports.
   - Prefer zero third-party relays? Run `opentiara start --host <your-100.x.y.z-tailscale-ip>` over your private WireGuard / Tailscale mesh instead.

---

## Proof by Automated CI

The Zero-Leak invariant is not a promise—it is enforced in CI on every commit by [`tests/mcp-and-handoff.test.mjs`](../tests/mcp-and-handoff.test.mjs) and [`tests/e2e-server.test.mjs`](../tests/e2e-server.test.mjs), which inject canary OTP codes and assert **zero occurrences** across MCP `stdout`, `stderr`, HTTP receipts, SSE event streams, and run/handoff state snapshots.
