# How OpenTiara Compares & Compatible Engines (2026)

OpenTiara is **not** another LLM or browser runtime — it is **Little Snitch for Claude Code, OpenClaw & MCP** backed by an open-source, local-first **Human Sidecar (`HHP v1.0`)**. It stops indirect prompt injection, rogue `SKILL.md` secret theft, and MCP `tools/list` poisoning in `<0.1ms` with exact `SKILL.md:line` attribution, while providing 0-byte Blind Vault injection, Blind CDP Firewall, and hardware-signed `PAUSED_FOR_HUMAN` approvals alongside the agents you already run.

---

## 2026 Landscape Comparison

| Dimension | Manual Hooks / Containers | `Claude Code /rc` | `Playwright MCP --extension` | `1Password + Browserbase` | **OpenTiara (`v1.0.0` GA · `HHP v1.0`)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Role** | Ad-hoc regexes or heavy VM sandboxes | Remote terminal/IDE session control | Connects MCP agents to local Chrome tabs | Commercial vault inside a hosted cloud browser | **Real-time `<0.1ms` AI agent exfiltration firewall + local-first Human Sidecar** |
| **Rogue `SKILL.md` & Exfiltration Defense** | Fragile shell regexes; no symlink/homoglyph defense | Terminal prompts only; no secret-read cut | None | None for local CLI/skills | **6 linear-time `O(n)` rule sets (5-crate Pure-Rust + Node), symlink/Unicode/octal/brace/quote-split normalization, exact `SKILL.md:line` attribution + `opentiara scan` + `opentiara yolo` / `cloak`** |
| **MCP `tools/list` Poisoning Guard** | None | None | None | None | **`opentiara proxy` cuts poisoned tool descriptions (`-32003 TIARA_PROXY_TOOL_POISONING`) before LLM sees them** |
| **Bidirectional Output Secret DLP** | None | None | None | None | **12 egress rules redact leaked keys/tokens (`0 B to LLM`) + quarantine indirect prompt injection in `tools/call` responses & `PostToolUse` / `tool:post`** |
| **Interactive Little Snitch & Live Lab** | Manual YAML edits | Terminal prompts only | None | None | **1-tap Keep Blocked / Always Allow + live `SMART/STRICT/AUDIT` toggle + Web Live Attack Simulator Lab & 20-attack `opentiara demo redteam`** |
| **Hard Interception Outside the LLM** | Container boundary only | Terminal prompts only | Cooperative tool calls only | Vendor cloud vault gate | **`opentiara shield` + OpenClaw `tool:pre` + `opentiara proxy` + Blind CDP Firewall (`TIARA_BLIND_CDP_FROZEN`)** |
| **Passkeys, Turnstile, 2FA & Blind Fill** | Manual at desk | Manual at desk | Shares cookies; no blind OTP/fill | Hosted browser + paid subscription | **Local Chrome reuse + 0 B Blind OTP/TOTP/Fill + 5s Tap/Drag Phone Takeover** |
| **Post-Approval Integrity & Receipts** | None | Session transcript | Raw tool logs | Vendor audit logs | **`HHP-PAGE-V1` drift lock (`409`), `HHP-APPROVE-V1` P-256 signing, `HHP-RECEIPT-V1` & `HHP-AUDIT-ANCHOR-V1`** |
| **Hosting & Privacy** | Local | Anthropic cloud relay | Local (no E2E mobile hub) | Cloud browser & vendor lock-in | **100% Apache-2.0 · zero cloud · zero deps (`dependencies: {}`) · `tiara-e2e-v1` E2E** |

> **Rule of thumb:** Put **OpenTiara** in front of `Claude Code`, `OpenClaw`, `Cursor`, `Playwright MCP`, and `browser-use` so rogue skills/MCPs can never exfiltrate `.env`/`~/.ssh`/Chrome cookies, and real logins/2FA/Passkeys/checkouts stay 0-byte to the LLM.

---

## Core Supported & Compatible Engines

### Primary Target Engines (First-Class Guides & Tests)
1. **[`Claude Code`](../integrations/claude-code/README.md)** — `npx -y opentiara shield` (`PreToolUse` firewall across `Bash|Read|Edit|Write|Grep|Glob|WebFetch|mcp__.*`) + `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect`.
2. **[`OpenClaw`](../integrations/openclaw/README.md)** — `integrations/openclaw/opentiara-firewall-plugin.mjs` (`tool:pre` firewall plugin) + `openclaw mcp add opentiara -- npx -y opentiara mcp --auto-connect` + `opentiara scan`.
3. **[`Playwright MCP`](../integrations/playwright-mcp/README.md)** — Hard-wrapped via `opentiara connect claude-code --proxy playwright` (`opentiara proxy` + Blind CDP Proxy).
4. **[`browser-use`](../integrations/browser-use/README.md)** — Zero-dependency Python 3 client (`opentiara_client.py`) + `tiara-cdp-proxy` blind CDP firewall.

### Also Compatible With (via `HHP v1.0` MCP `stdio` or Streamable HTTP `/mcp`)

| Node | Compatible Engines & Transports | Primary Role |
| :--- | :--- | :--- |
| **Coding & IDE Agents** | `Cursor`, `Windsurf`, `Codex`, `OpenClaw`, `Freefall`, `DeskDive`, `Kern` | MCP `stdio` or Streamable HTTP `/mcp` human approval & auth handoff |
| **Desktop & VM Sandboxes** | `Agent-S`, `UI-TARS`, `Bytebot` (Docker/VNC), `Cua` / `Lume` (macOS VM), `n8n` | Authenticated `POST /mcp` over `host.docker.internal:7742/mcp` |
| **Local Models (BYOK)** | `Ollama`, `Anthropic`, `OpenAI`, `Gemini`, `OpenRouter` | Zero lock-in — OpenTiara never requires a specific LLM vendor |
| **Remote / Optional Nodes** | Zero-install Phone Browser PWA (iOS/Android), `ntfy`, `Telegram`, `Slack`, `Discord` | Zero-install remote approval, Live Touch Takeover, and scoped OTP relay |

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
