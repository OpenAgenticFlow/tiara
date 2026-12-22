---
name: opentiara-pair
description: Pair the user's phone with OpenTiara Human Sidecar (MCP) and route 2FA, Passkeys, Turnstile, or irreversible actions safely with 0 secret bytes exposed to the LLM.
---

# OpenTiara Human Sidecar Skill (`HHP v1.0`)

Use OpenTiara whenever a task hits a human-only boundary:
1. **SMS / App 2FA OTP** -> call `tiara_request_blind_otp` (never ask the user to paste OTP codes into chat).
2. **Saved Password / Secret Fill** -> call `tiara_request_blind_fill` (injects directly from OS Keychain / 1Password / Bitwarden into Chrome DOM with 0 B to LLM).
3. **Passkey, Cloudflare Turnstile, CAPTCHA, or UI Pick** -> call `tiara_request_takeover` for a 5-second Live Touch Takeover on the user's phone browser.
4. **Irreversible Action (payment, transfer, email send, prod deploy, delete)** -> call `tiara_request_approval` to freeze in `PAUSED_FOR_HUMAN` until the user taps **Approve & Continue** on their phone.

## Quick Diagnostics & Phone Pairing
- Run `npx -y opentiara doctor` to check Node 22+, Chrome CDP, active Hub, and 5G tunnels (`tailscale` / `cloudflared`).
- Run `npx -y opentiara` to open the 30-second guided setup wizard, print the terminal QR code for zero-install Phone PWA pairing, and verify the 10-second handshake.
