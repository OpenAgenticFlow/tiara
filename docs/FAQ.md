# OpenTiara Trust Model & Onboarding FAQ

Practical answers to the security, 2FA, platform, and first-run questions developers ask most before connecting OpenTiara to real accounts.

---

## 1. Is `PAUSED_FOR_HUMAN` enforced outside the agent?

**For actions routed through OpenTiara, the approval state machine lives outside the model — with important limits:**

OpenTiara is an approval layer, not an OS sandbox. The local regex/hook layer is a best-effort tripwire that simple variants can bypass; isolation belongs to an OS sandbox.

- **Outside the LLM context**: Every `PAUSED_FOR_HUMAN` ticket lives in the local OpenTiara sidecar (`HandoffQueue` / `tiara-rs`) and can only transition to `APPROVED` via an authenticated action from your paired phone (backed by a single-use `approvalNonce`, optional StrongBox/TEE ECDSA P-256 hardware signature bound to `approvalDigest`, and a SHA-256 hash-chained `audit.jsonl`). Approval transitions require an authenticated human action; an agent calling the ticket tools does not approve its own ticket.
- **Hard external interception**:
  - For **Claude Code**, the `PreToolUse` hook ([`integrations/claude-code/pre-tool-use-hook.mjs`](../integrations/claude-code/pre-tool-use-hook.mjs)) routes destructive commands (`rm -rf`, `git push --force`, `terraform destroy`, payments/deletes) to `PAUSED_FOR_HUMAN` and exits with code `2` if rejected, expired, malformed, or if the Hub is offline. It only covers tool calls that go through that hook, and its command-string rules can be bypassed.
  - For **browser agents** (`browser-use`, Playwright), [`BlindCdpProxy`](../src/nodes/cdp-proxy.mjs) (`--cdp-proxy-port 9223`) sits on loopback between the agent and Chrome CDP, blocking sensitive CDP domains (`Network.*`, `Storage.*`, `DOMStorage.*`, `IndexedDB.*`, `Fetch.*`, `Debugger.*`, `HeapProfiler.*`) and scrubbing any ephemeral secrets from responses.
- **Untrusted MCP metadata**: Treat third-party MCP tool names, descriptions, and page DOM text as untrusted input. OpenTiara wraps screen/DOM text in `<untrusted_screen_output>`, strips Trojan-Source bidi/homoglyphs in `< 100 LOC` `tiara-guard`, and ignores untrusted `service_hint` strings when routing automatic macOS iMessage OTPs.

---

## 2. What happens when login needs 2FA — Blind OTP vs. Blind TOTP vs. Live Takeover?

| Blocker | OpenTiara Tool | How It Works | Secret returned to model |
| :--- | :--- | :--- | :---: |
| **6-digit SMS / Email / Push Code** | `tiara_request_blind_otp` | Sidecar waits for an origin-pinned code (macOS `chat.db`, iOS Shortcuts, or Android Companion), injects straight into the exact `location.origin` DOM input, and returns `{"masked":"••••••"}`. | Not returned |
| **Authenticator App (TOTP)** | `tiara_request_blind_totp` | Generates RFC 6238 code locally from your Keychain / 1Password (`--otp`) / Bitwarden vault, pauses for `PAUSED_FOR_HUMAN` unless pre-bound in `~/.opentiara/policy.yaml`, and injects directly into DOM. **Recommended 0-second default on iOS** (no Shortcuts setup needed). | Not returned |
| **Passkey, Turnstile, CAPTCHA, App-Push** | `tiara_request_takeover` | Streams your local isolated Chrome tab to your phone for **5-second Tap & Drag/Swipe Live Takeover**. You solve the human gate directly and tap **Hand Back to Agent** — cookies and Passkeys stay on your computer. | Not returned |

> For payment workflows, combine an **issuer-enforced capped virtual card** (e.g., Stripe Issuing / Privacy.com) with OpenTiara `vault_bindings` + `tiara_request_blind_fill` (vault adapters beyond the local Keychain are experimental) — see the step-by-step recipe in [`COMPARISON.md`](COMPARISON.md#complementary-financial-guardrails-capped-virtual-cards--opentiara-blind-fill).

---

## 3. Does Phone Live Takeover work on iPhone, or only Android?

**Both iPhone and Android work out of the box with zero app installation:**

- **iPhone & Android (Zero-Install Browser PWA — experimental)**: Scan the terminal QR code (`/#pair=<code>`), add Pocket Inbox to your Home Screen, and tap **Enable Lock-Screen Push** (native VAPID Web Push). You get lock-screen wakeups, 1-tap `PAUSED_FOR_HUMAN` approvals, and 5-second Tap & Drag/Swipe Live Takeover over 5G (`--tunnel tailscale` or `--tunnel cloudflare`) with zero native app install.

---

## 4. How should I safely test OpenTiara on a real account for the first time?

1. **Run the 1-command canary leak self-check first**:
   ```bash
   npx -y opentiara doctor --leak-check
   ```
   This injects a synthetic fake password and synthetic 6-digit OTP through a local ephemeral Hub and checks that the synthetic canary does not appear in MCP JSON-RPC responses, HTTP receipts, SSE frames, or `audit.jsonl`.
2. **Start with one read-only job**: Run a read-only workflow on a live account first (e.g., checking an order status) while keeping refunds, payments, deletes, and account changes behind `PAUSED_FOR_HUMAN`.
3. **Plant a canary test order**: When testing reporting workflows, use a test order containing a fake customer name/address and verify neither string appears in the agent's final summary.
4. **Keep the gate narrow to avoid approval fatigue**: Gate only irreversible actions (money movement, deletes, external sends, OAuth grants) and configure `~/.opentiara/policy.yaml` for origin blocks, amount-based `critical` escalation, and `vault_bindings` so you never get trained into mindless click-through.

---

## 5. Windows PowerShell Setup, Chrome Launch & Shell Completions

OpenTiara runs natively on **Windows PowerShell (`pwsh` and Windows PowerShell 5.1)** with Node.js 22+ and zero external runtime dependencies:

```powershell
# 1. Verify Node.js, Chrome binary discovery, CDP status, and the synthetic canary check
npx -y opentiara doctor --json
npx -y opentiara doctor --leak-check

# 2. Launch the 2FA/Turnstile sandbox in an isolated loopback Chrome profile (no main browser restart)
npx -y opentiara harness --launch-chrome

# Optional: override Chrome/Edge binary explicitly if installed in a custom directory
$env:OPENTIARA_CHROME_BIN = "C:\Program Files\Google\Chrome\Application\chrome.exe"

# Optional: route unprefixed vault_ref lookups to Windows Credential Manager (`wincred:`)
$env:OPENTIARA_VAULT_PROVIDER = "wincred"
```

### Shell Completions (`zsh`, `bash`, `fish`, `powershell`)

```bash
# zsh (~/.zshrc)
eval "$(opentiara completion zsh)"

# bash (~/.bashrc)
eval "$(opentiara completion bash)"

# fish (~/.config/fish/config.fish)
opentiara completion fish | source
```

```powershell
# PowerShell ($PROFILE)
opentiara completion powershell | Out-String | Invoke-Expression
```

---

## 6. What is the difference between phone-signed approvals (`HHP-APPROVE-V1`) and `audit.jsonl`?

OpenTiara deliberately distinguishes two trust boundaries so you know exactly what survives a compromised desktop host:

1. **Phone-Signed Approvals (`HHP-APPROVE-V1`) — Non-repudiable against a compromised Hub**:
   - The ECDSA P-256 private key lives inside your phone's hardware keystore (StrongBox/TEE) and never touches your Mac/PC. A compromised desktop Hub cannot forge a valid `HHP-APPROVE-V1` signature over a single-use `approvalNonce`, `approvalDigest`, and `HHP-PAGE-V1` `pageStateDigest`.
2. **Hub-Local `audit.jsonl` — Tamper-evident, not immutable against a compromised host**:
   - Each entry links via SHA-256 `prevHash`, so accidental corruption or partial in-place edits fail `opentiara audit verify` immediately.
   - However, an attacker with full shell write access to your machine could rewrite or truncate `audit.jsonl` from `seq: 1` unless you anchor the head hash externally.
3. **Opt-In External Audit Anchoring (`HHP-AUDIT-ANCHOR-V1`, off by default)**:
   - Export an anchor snapshot locally or to a secondary read-only/remote volume:
     ```bash
     opentiara audit anchor --out /path/to/backup/audit-anchor.json
     opentiara audit verify --anchor /path/to/backup/audit-anchor.json
     ```
   - Or enable continuous anchoring via `~/.opentiara/policy.yaml` (`audit_anchoring.mode: per-approval | periodic`) / env vars (`OPENTIARA_AUDIT_ANCHOR_MODE`, `OPENTIARA_AUDIT_ANCHOR_FILE`, `OPENTIARA_AUDIT_ANCHOR_WEBHOOK`, `OPENTIARA_AUDIT_ANCHOR_SECRET` — HTTPS or loopback HTTP only, signed with `X-Tiara-Anchor-Signature`), or co-sign `GET /api/audit/head` from a paired device via `POST /api/audit/anchor`.
