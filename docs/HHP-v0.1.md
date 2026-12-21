# Human Handoff Protocol (`HHP v0.1`)

The **Human Handoff Protocol (`HHP v0.1`)** defines how any Computer-Use, Browser, or Coding AI Agent (`Claude Code`, `Freefall`, `DeskDive`, `OpenClaw`, `browser-use`, `Playwright MCP`, `Kern`, `Codex`, etc.) delegates **the last 10% of an automated workflow**—SMS/push 2FA OTPs, local secret fills, CAPTCHAs/Passkeys/ambiguous UI picks, and irreversible approvals—to a human's paired phone without leaking credentials or screen secrets into LLM context.

---

## 1. Transports

1. **MCP `stdio` (Primary Local Transport)**
   - Command: `npx opentiara mcp` (or `node src/cli.mjs mcp`).
   - Framing: Newline-delimited UTF-8 JSON-RPC 2.0 (NDJSON).
   - `stdout` is strictly reserved for JSON-RPC 2.0 frames; all diagnostics and QR codes are written to `stderr`.
   - If a local OpenTiara Control Hub daemon is already running (`~/.opentiara/runtime.json`, `0600`), `opentiara mcp` bridges seamlessly into that daemon so multiple concurrent agents share one **Pocket Inbox**. Otherwise, it boots an in-process Control Hub automatically.

2. **Authenticated Loopback HTTP + SSE (For Python / Non-MCP Agents)**
   - Control Plane: strictly bound to loopback (`127.0.0.1` / `localhost` / `::1`) or Tailscale CGNAT (`100.64.0.0/10`), never `0.0.0.0`.
   - `POST /api/handoffs` creates a ticket (`wait: true` blocks until human resolution and returns the exact sanitized payload below).
   - `GET /api/events` streams real-time `snapshot`, `update`, and `handoff` SSE events to paired phones over Cloudflare Tunnel (`cloudflared`) or Tailscale.

---

## 2. Standard MCP Tools

### 2.1 `tiara_request_blind_otp`
Requests a single-use 4–8 digit OTP code scoped strictly to `origin` and injects it directly into the target DOM selector via loopback Chrome CDP (or simulator) without exposing the code to the LLM.

- **Input Schema:**
  - `origin` (`string`, required): Target HTTPS or loopback HTTP origin (`https://booking.example.com`).
  - `selector` (`string`, required): CSS selector for the OTP input element (`input[name="otp"]`).
  - `agent` (`string`, optional): Caller agent label (`claude-code`, `browser-use`, `freefall`).
  - `tab_url` (`string`, optional): Tab URL hint for Chrome CDP lookup.
  - `service_hint` (`string`, optional): Human-readable hint shown on the Pocket Inbox card.
  - `timeout_sec` (`number`, optional, default `120`): Challenge TTL in seconds.
- **Sanitized Return (Zero Plaintext Guarantee):**
  ```json
  {
    "status": "injected",
    "ticketId": "uuid",
    "origin": "https://booking.example.com",
    "selector": "input[name=\"otp\"]",
    "masked": "••••••"
  }
  ```
- **Security Guarantee:** Before modifying `.value` in Chrome CDP, OpenTiara atomically re-verifies `location.origin === origin` inside the target page to block mid-flight phishing redirects.

### 2.2 `tiara_request_blind_fill`
Requests a local vault credential fill (macOS Keychain, 1Password CLI, Bitwarden CLI) gated behind `PAUSED_FOR_HUMAN` approval by default.

- **Input Schema:**
  - `origin` (`string`, required)
  - `vault_ref` (`string`, required): Logical vault item identifier.
  - `selector` (`string`, required): Target CSS selector.
  - `agent` (`string`, optional)
  - `tab_url` (`string`, optional)
  - `require_approval` (`boolean`, optional, default `true`)
  - `timeout_sec` (`number`, optional, default `120`)
- **Sanitized Return:**
  ```json
  {
    "status": "filled",
    "ticketId": "uuid",
    "origin": "https://portal.example.com",
    "vaultRef": "resident-portal",
    "secretExposedToLlm": false
  }
  ```

### 2.3 `tiara_request_approval`
Hard-halts execution in `PAUSED_FOR_HUMAN` and pushes an approval card (with scoped screenshot when available) to the user's phone.

- **Input Schema:**
  - `action` (`string`, required): Machine-readable action identifier (e.g. `confirm_booking`, `checkout`, `send_email`, `deploy_prod`).
  - `summary` (`string`, required): Plain-language summary of the irreversible change.
  - `agent` (`string`, optional)
  - `origin` (`string`, optional)
  - `risk_level` (`"medium" | "high" | "critical"`, optional, default `"high"`)
  - `tab_url` (`string`, optional)
  - `timeout_sec` (`number`, optional, default `300`)
- **Sanitized Return:**
  ```json
  {
    "decision": "approved",
    "ticketId": "uuid",
    "action": "confirm_booking",
    "signedBy": "pocket_tap",
    "note": ""
  }
  ```

### 2.4 `tiara_request_takeover`
Opens a scoped **Live Touch Takeover** window (~3–4 fps JPEG frame stream from only the target Chrome tab) on the user's iPhone or Android so they can solve a CAPTCHA, Passkey prompt, or ambiguous choice in ~5 seconds and hand control back.

- **Input Schema:**
  - `reason` (`string`, required): Why human touch is needed.
  - `agent` (`string`, optional)
  - `tab_url` (`string`, optional)
  - `max_duration_sec` (`number`, optional, default `180`)
- **Sanitized Return:**
  ```json
  {
    "status": "handed_back",
    "ticketId": "uuid",
    "actionsPerformed": 3,
    "durationMs": 4820,
    "note": "",
    "sanitizedSummary": "<untrusted_screen_output>\n...\n</untrusted_screen_output>"
  }
  ```

### 2.5 `tiara_status`
Returns active handoff tickets, Chrome CDP reachability, and server health (strictly redacted; zero secrets).

---

## 3. Ticket State Machine

```text
QUEUED
  ├── tiara_request_blind_otp  ──► AWAITING_OTP     ──► COMPLETED | EXPIRED | KILLED
  ├── tiara_request_blind_fill ──► PAUSED_FOR_HUMAN ──► COMPLETED | REJECTED | EXPIRED | KILLED
  ├── tiara_request_approval   ──► PAUSED_FOR_HUMAN ──► APPROVED  | REJECTED | EXPIRED | KILLED
  └── tiara_request_takeover   ──► LIVE_TAKEOVER    ──► HANDED_BACK | EXPIRED | KILLED
```

---

## 4. Dual-Device Mobile Model (iOS & Android)

- **iOS (iPhone):** Pocket Inbox Safari PWA (`manifest.webmanifest`) works immediately over 5G (`cloudflared` or Tailscale) with native `<input autocomplete="one-time-code">` 1-tap SMS Blind OTP delivery, plus optional silent background relay via iOS Shortcuts or local macOS `~/Library/Messages/chat.db`.
- **Android:** Pocket Inbox Chrome PWA works immediately over 5G with native keyboard OTP autofill, plus an upcoming thin MIT Kotlin Companion APK (`mobile/android/`) engineered for Android 15/16 (`RECEIVE_SMS` BroadcastReceiver + guided Restricted Settings setup).

---

## 5. Non-Overridable Security Invariants

All `HHP v0.1` implementations MUST satisfy every P0 invariant in [`SECURITY.md`](../SECURITY.md):
1. **Zero Central Credential Vault & Zero Telemetry**
2. **Zero-Knowledge Blind Auth & Scoped OTP Injection** (`0` plaintext bytes in LLM output, HTTP receipts, SSE streams, or disk logs)
3. **Zero Public Port Exposure** (Loopback or Tailscale CGNAT bind only; outbound Cloudflare Tunnel for 5G)
4. **Hardcoded `PAUSED_FOR_HUMAN` Firewall**
5. **`<untrusted_screen_output>` Isolation & Atomic DOM Origin Pinning**
