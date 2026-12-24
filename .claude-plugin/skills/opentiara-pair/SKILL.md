---
name: opentiara-pair
description: Set up OpenTiara Desktop-First Little Snitch firewall, macOS Menu Bar, and HHP v1.0 0-byte Blind Vault (MCP) so 2FA, Passkeys, Turnstile, or irreversible actions execute safely with 0 secret bytes exposed to the LLM.
---

# OpenTiara Desktop Firewall & Human Sidecar Skill (`HHP v1.0`)

## Zero-Touch Desktop Setup (1 Command)
When the user asks to install or set up OpenTiara on their machine:
1. Run `npx -y opentiara setup --dry-run` first to preview risk findings (`scan`) and exact hook/MCP/service/Menu Bar changes.
2. After the user confirms, run **`npx -y opentiara setup --yes --demo`** (non-blocking, exits `0`):
   - Arms real-time Pre+Post firewall hooks across all detected AI agents (Claude Code, Antigravity, Codex CLI, Gemini CLI, Cursor, Windsurf, GitHub Copilot / VS Code, Cline, OpenClaw) and wraps third-party MCP servers in `opentiara proxy`.
   - Installs & starts the local background Hub daemon (`127.0.0.1:7742`, 0 public ports).
   - On macOS, builds, registers, and launches the native Menu Bar Shield (`opentiara menubar`).
   - Runs a 100% safe synthetic firewall block + dummy approval walkthrough (`0` real secrets touched).
3. Verify with `npx -y opentiara doctor` and `npx -y opentiara shield status`.
4. To open the auto-signed-in Desktop Console anytime without copying tokens: `npx -y opentiara open`.

## Routing Human-Only Boundaries via MCP
Use OpenTiara whenever a task hits a human-only boundary:
1. **SMS / App 2FA OTP** -> call `tiara_request_blind_otp` (never ask the user to paste OTP codes into chat).
2. **Saved Password / Secret Fill** -> call `tiara_request_blind_fill` (injects directly from OS Keychain / 1Password / Bitwarden into Chrome DOM with 0 B to LLM).
3. **Passkey, Cloudflare Turnstile, CAPTCHA, or UI Pick** -> call `tiara_request_takeover` for live touch takeover in Desktop Console or optional mobile browser.
4. **Irreversible Action (payment, transfer, email send, prod deploy, delete)** -> call `tiara_request_approval` to freeze in `PAUSED_FOR_HUMAN` until the user clicks **Approve Once** / **Block** on the native Desktop popup, macOS Menu Bar, or Desktop Console (`npx -y opentiara open`).
