# How OpenTiara Compares & Compatible Engines (2026)

OpenTiara is **not** another LLM or browser runtime — it is the **open-source, local-first human sidecar (`HHP v1.0`)** that enforces hard browser interception, zero-knowledge blind credential injection, sidecar-verified page-state binding, and hardware-signed `PAUSED_FOR_HUMAN` approvals alongside the coding and browser agents you already run.

---

## 2026 Landscape Comparison

| Dimension | `Claude Code /rc` (Remote Control) | `Playwright MCP --extension` | `1Password Agentic Autofill + Browserbase` | `happy-coder` | **OpenTiara (`HHP v1.0`)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Role** | Remote terminal/IDE session control for Claude Code | Connects MCP agents to your existing Chrome tabs | Commercial vault autofill inside a hosted cloud browser | Mobile client for remote coding-agent terminals | **Local-first human sidecar: blind auth, 5s Live Chrome Takeover & hard HITL brake** |
| **Hard Interception Outside the LLM** | Terminal command prompts only | Cooperative tool calls; no out-of-band click/submit freeze | Vault fill gate inside vendor cloud flow | Terminal approval prompts; no browser layer | **MCP Action Proxy (`opentiara proxy`) + Blind CDP Firewall (`--cdp-proxy-port`, `TIARA_BLIND_CDP_FROZEN`)** |
| **Passkeys, Turnstile, 2FA & Blind Fill** | Manual at desk | Shares cookies, but no blind OTP/vault injection | Hosted browser + commercial 1Password subscription | Terminal only (no Chrome DOM fill or mirror) | **Local Chrome session reuse + 0 B Blind OTP/TOTP/Fill + 5s Tap/Drag Phone Takeover** |
| **Post-Approval Integrity & Receipts** | Session transcript | Raw tool logs | Vendor audit logs | Terminal logs | **Sidecar `HHP-PAGE-V1` drift lock (`409 DOM_STATE_DRIFT`), `HHP-APPROVE-V1` P-256 signing, `HHP-RECEIPT-V1` Before/Approved/After & opt-in `HHP-AUDIT-ANCHOR-V1`** |
| **Hosting & Privacy** | Anthropic cloud relay | Local browser (no remote E2E mobile hub) | Cloud browser & commercial vault lock-in | Open-source mobile relay for terminals | **100% open-source · zero cloud · zero deps (`dependencies: {}`) · `tiara-e2e-v1` E2E encryption** |

> **Rule of thumb:** Use `Claude Code /rc` or `happy-coder` to supervise *terminal coding*. Use `Playwright MCP` or `browser-use` to *drive the browser*. Put **OpenTiara** beside them when the agent touches real logins, 2FA, Passkeys, Turnstile, or irreversible clicks.

---

## Core Supported & Compatible Engines

### Primary Target Engines (First-Class Guides & Tests)
1. **[`Claude Code`](../integrations/claude-code/README.md)** — `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect` + fail-closed `PreToolUse` safety hook.
2. **[`browser-use`](../integrations/browser-use/README.md)** — Zero-dependency Python 3 client (`opentiara_client.py`) + `tiara-cdp-proxy` blind CDP firewall.
3. **[`Playwright MCP`](../integrations/playwright-mcp/README.md)** — Side-by-side `mcp.json` or hard-wrapped via `opentiara proxy -- npx @playwright/mcp`.

### Also Compatible With (via `HHP v1.0` MCP `stdio` or Streamable HTTP `/mcp`)

| Node | Compatible Engines & Transports | Primary Role |
| :--- | :--- | :--- |
| **Coding & IDE Agents** | `Cursor`, `Windsurf`, `Codex`, `OpenClaw`, `Freefall`, `DeskDive`, `Kern` | MCP `stdio` or Streamable HTTP `/mcp` human approval & auth handoff |
| **Desktop & VM Sandboxes** | `Agent-S`, `UI-TARS`, `Bytebot` (Docker/VNC), `Cua` / `Lume` (macOS VM), `n8n` | Authenticated `POST /mcp` over `host.docker.internal:7742/mcp` |
| **Local Models (BYOK)** | `Ollama`, `Anthropic`, `OpenAI`, `Gemini`, `OpenRouter` | Zero lock-in — OpenTiara never requires a specific LLM vendor |
| **Mobile Nodes** | Phone Browser PWA (iOS/Android), `ntfy`, `Telegram`, optional Android APK, `DroidRun` | Zero-install remote approval, Live Touch Takeover, and scoped OTP relay |

---

## Complementary Financial Guardrails: Capped Virtual Cards + OpenTiara Blind Fill

OpenTiara's built-in local `SpendingLedger` scope is **intentionally frozen** as a local defense-in-depth guardrail. Local software cannot replace **issuer-enforced** spend controls — if an agent runs on a compromised machine or hits a deceptive merchant, the hard ceiling should live at your card issuer.

### Recommended Recipe (Defense in Depth)
1. **Issue a single-merchant, capped virtual card** (e.g., via Stripe Issuing, Privacy.com, or your bank's virtual card API) with a strict per-transaction and monthly hard limit.
2. **Store the card number / CVC in your local vault** (`macOS Keychain`, `op://` 1Password, `bw://` Bitwarden, `keepassxc://`, or `pass://`) — never in prompts, `.env` files, or agent memory.
3. **Pin the vault reference to the exact merchant origin** in `~/.opentiara/policy.yaml`:
   ```yaml
   critical_origins:
     - "https://checkout.merchant.example"
   hard_freeze_critical_origins: true
   strict_vault_bindings: true
   vault_bindings:
     "op://Agents/MerchantCard/number":
       - "https://checkout.merchant.example"
   ```
4. **Inject blindly & verify drift before submit**:
   - The agent calls `tiara_request_blind_fill` (0 B exposed to LLM).
   - OpenTiara captures a non-secret `HHP-PAGE-V1` snapshot (`visibleAmounts`, `primaryButtons`, `formActions`) and pauses in `PAUSED_FOR_HUMAN`.
   - You approve once on your phone (with `HHP-APPROVE-V1` P-256 signing); `verifyApprovedExecution` blocks `409 DOM_STATE_DRIFT` if checkout text/amounts mutated after approval, and the issuer enforces the hard dollar ceiling regardless of what happens next.

---

## iOS 0-Second 2FA Recipe: Prefer `tiara_request_blind_totp` Over SMS

On **iOS**, automatic background SMS forwarding requires configuring iOS Shortcuts automations, and SMS codes are inherently slower and vulnerable to SIM-swap risk. Whenever a site supports an authenticator app (RFC 6238 TOTP), **prefer `tiara_request_blind_totp` for 0-second, zero-Shortcut 2FA**:

1. Store the TOTP seed (or `op://Vault/Item` with 1Password `--otp` support / `bw://Item` / Keychain `otpauth://` URI) in your local vault.
2. Call `tiara_request_blind_totp` from your agent — OpenTiara generates the current 6-digit RFC 6238 code locally in RAM, pins `location.origin`, injects directly into the masked OTP field (with optional `auto_submit`), and wipes the code immediately (**0 B to LLM**).
3. Reserve **SMS Blind OTP** for legacy services that refuse TOTP, and **5-second Live Touch Takeover** (`tiara_request_takeover`) for Passkeys, Cloudflare Turnstile, CAPTCHAs, and bank app-push prompts.
