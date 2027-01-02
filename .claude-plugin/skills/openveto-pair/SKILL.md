---
name: opentiara-pair
description: Set up OpenTiara — clear approvals for AI agents (outcome-first approval, state-bound re-checks, signed receipts, local tripwire, blind auth handoff, optional macOS menu bar and MCP) so 2FA, Passkeys, Turnstile, or irreversible actions can be handled safely.
---

# OpenTiara Approval Layer Skill (`HHP v1.0` protocol headers)

## Zero-Touch Desktop Setup (1 Command)
When the user asks to install or set up OpenTiara on their machine:
1. Run `npx -y opentiara setup --dry-run` first to preview risk findings (`scan`) and exact hook/MCP/service/Menu Bar changes.
2. After the user confirms, run **`npx -y opentiara setup --yes --demo`** (non-blocking, exits `0`):
   - Arms Pre/Post tripwire hooks across all detected AI agents (Claude Code, Antigravity, Codex CLI, Gemini CLI, Cursor, Windsurf, GitHub Copilot / VS Code, Cline, OpenClaw) and wraps third-party MCP servers in `opentiara proxy`. The hooks are a fast regex tripwire, not a security boundary; approval binding and receipts are the core.
   - Installs & starts the local background Hub daemon (`127.0.0.1:7742`, 0 public ports).
   - On macOS, builds, registers, and launches the native Menu Bar Shield (`opentiara menubar`).
   - Runs a safe synthetic tripwire block + dummy approval walkthrough (no real secrets touched).
3. Verify with `npx -y opentiara doctor` and `npx -y opentiara shield status`.
4. To open the auto-signed-in Desktop Console anytime without copying tokens: `npx -y opentiara open`.

## Routing Human-Only Boundaries via MCP
Use OpenTiara whenever a task hits a human-only boundary:
1. **SMS / App 2FA OTP** -> call `tiara_request_blind_otp` (never ask the user to paste OTP codes into chat).
2. **Saved Password / Secret Fill** -> call `tiara_request_blind_fill` (injects directly from a local vault into Chrome DOM without returning the secret to the model; vault adapters beyond the local Keychain are experimental).
3. **Passkey, Cloudflare Turnstile, CAPTCHA, or UI Pick** -> call `tiara_request_takeover` for live touch takeover in Desktop Console or optional mobile browser.
4. **Irreversible Action (payment, transfer, email send, prod deploy, delete)** -> call `tiara_request_approval` to freeze in `PAUSED_FOR_HUMAN` until the user clicks **Approve Once** / **Block** on the native Desktop popup, macOS Menu Bar, or Desktop Console (`npx -y opentiara open`).
