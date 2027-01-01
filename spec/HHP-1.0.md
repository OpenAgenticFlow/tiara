# Human Handoff Protocol envelopes (HHP v1.0) — Internal Specification

**Status:** Stable Draft (`v1.0.0`) · **License:** Apache-2.0 · **Reference Runtimes:** OpenTiara Node.js Core (`src/`) and optional Rust workspace (`tiara-rs/`)

> **Naming:** `HHP-*` (`HHP-PAGE-V1`, `HHP-APPROVE-V1`, `HHP-RECEIPT-V1`, `HHP-1.0`) are protocol headers and envelopes used inside OpenTiara. They are **not** a separate product name; the product is **OpenTiara**.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHOULD**, and **MAY** in this document are to be interpreted as described in RFC 2119.

---

## 1. Purpose & Trust Model

The **Human Handoff Protocol (HHP v1.0)** defines a local-first, blind-by-design control plane between an **Untrusted AI Agent** (`Claude Code`, `browser-use`, `Playwright MCP`, or any MCP/HTTP caller), a **Local Hub** (`127.0.0.1` / Tailscale CGNAT `100.64.0.0/10`), and a **Paired Human Companion** (Phone Browser PWA, `ntfy`/`Telegram` push channel, or optional Android Companion APK).

### 1.1 Five Non-Overridable P0 Security Invariants
1. **Blind Secret Handling:** Plaintext passwords, SMS/push OTP codes, and raw notification bodies **MUST NOT** be returned to the model through MCP `stdout`, HTTP responses, SSE streams, push payloads, or disk logs on specified blind paths. (Implementations and integrations are tested with synthetic canaries; pattern-based DLP remains best-effort.)
2. **Hardcoded `PAUSED_FOR_HUMAN`:** Irreversible actions (`pay`, `transfer`, `checkout`, `delete_account`, `send_email`, `grant_oauth`, `confirm_booking`, etc., after Unicode NFKC + zero-width/bidi + homoglyph normalization) **MUST** halt in `PAUSED_FOR_HUMAN` and **MUST NOT** be overridable by agent flags or prompts.
3. **Zero Open Public Ports:** The Hub **MUST** bind strictly to loopback (`127.0.0.1`, `localhost`, `::1`) or Tailscale CGNAT (`100.64.0.0/10`). Chrome CDP **MUST** remain loopback-only.
4. **Sanitized Screen Observations:** Third-party DOM, OCR, or notification text returned to agents **MUST** be wrapped in `<untrusted_screen_output>...</untrusted_screen_output>` with nested/fullwidth closing tags neutralized and Trojan-Source bidirectional control characters stripped.
5. **Linear-Time Regexes & Origin Pinning:** Custom tripwire regexes **MUST** be linear-time safe (no backreferences, adjacent unbounded wildcards, nested quantifiers, or quantified alternations). Blind DOM injection **MUST** atomically verify `location.origin` matches the scoped challenge origin and reject embedded URL userinfo (`user@host`).

---

## 2. Transports

### 2.1 MCP `stdio` (Primary Local Transport)
- **Command:** `npx -y opentiara mcp` (or pure-Rust `tiara-rs mcp`).
- **Framing:** Newline-delimited UTF-8 JSON-RPC 2.0 (NDJSON). `stdout` is strictly reserved for JSON-RPC 2.0 frames; diagnostics and QR codes write to `stderr`.
- If a local Hub daemon is already running (`~/.opentiara/runtime.json`, `0600`), `opentiara mcp` attaches automatically so concurrent agents share one **Pocket Inbox**.

### 2.2 Authenticated Streamable HTTP MCP (`POST /mcp` & `DELETE /mcp`)
Agents inside Docker containers, macOS VMs, or remote workflows connect over authenticated Streamable HTTP without sharing a local `stdio` process:

```json
{
  "mcpServers": {
    "opentiara": {
      "type": "http",
      "url": "http://host.docker.internal:7742/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_OPENTIARA_PAIR_TOKEN>"
      }
    }
  }
}
```

- Requires constant-time `Authorization: Bearer <token>` (or same-origin `tiara_session` cookie).
- Issues `Mcp-Session-Id` on `initialize`, returns `202 Accepted` on notifications, supports `Accept: text/event-stream` and `application/vnd.opentiara.e2e+json` (`tiara-e2e-v1`) encrypted payloads, and works identically on both the Node.js Hub and `tiara-rs`.

### 2.3 Authenticated Loopback HTTP + SSE (Non-MCP Clients)
- `POST /api/handoffs` creates a ticket (`wait: true` blocks until human resolution and returns the sanitized payload).
- `GET /api/events` streams real-time `snapshot`, `update`, and `handoff` SSE events to paired phones over Cloudflare Tunnel (`cloudflared`) or Tailscale.

---

## 3. Standard MCP Tools & Ticket State Machine

### 3.1 `tiara_request_blind_otp`
Requests a single-use 4–8 digit OTP scoped strictly to `origin` and injects it directly into `selector` via loopback Chrome CDP with atomic `location.origin === origin` verification.
- **Inputs:** `origin` (required), `selector` (required), `agent`, `tab_url`, `service_hint`, `timeout_sec` (default `120`).
- **Sanitized Return:** `{"status":"injected","ticketId":"...","origin":"...","selector":"...","masked":"••••••"}` (secret is injected into the page, not returned).

### 3.2 `tiara_request_blind_fill`
Resolves a local secret (`vault_ref`) via the cross-platform vault router (`macOS Keychain`, `bw://`, `op://`, `secret-service://`, `wincred://`) gated behind `PAUSED_FOR_HUMAN` approval by default.
- **Inputs:** `origin` (required), `vault_ref` (required), `selector` (required), `agent`, `tab_url`, `require_approval` (default `true`), `timeout_sec` (default `120`).
- **Sanitized Return:** `{"status":"filled","ticketId":"...","origin":"...","vaultRef":"...","secretExposedToLlm":false}`.

### 3.3 `tiara_request_approval`
Hard-halts execution in `PAUSED_FOR_HUMAN` and pushes an approval card to the user's phone.
- **Inputs:** `action` (required), `summary` (required), `agent`, `origin`, `risk_level` (`medium | high | critical`), `tab_url`, `timeout_sec` (default `300`).
- **Sanitized Return:** `{"decision":"approved","ticketId":"...","action":"...","signedBy":"pocket_tap","note":""}`.

### 3.4 `tiara_request_takeover`
Opens a scoped **5-Second Live Touch Takeover** window (~3–4 fps JPEG stream of only the target Chrome tab) on the user's phone so they can clear Passkeys, Cloudflare Turnstile, App-Push (간편인증), or ambiguous UI picks and hand control back.
- **Inputs:** `reason` (required), `agent`, `tab_url`, `max_duration_sec` (default `180`).
- **Sanitized Return:** `{"status":"handed_back","ticketId":"...","actionsPerformed":3,"durationMs":4820,"note":"","sanitizedSummary":"<untrusted_screen_output>...</untrusted_screen_output>"}`.

### 3.5 `tiara_status`
Returns active handoff tickets, Chrome CDP reachability, and server health (strictly redacted; zero secrets).

### 3.6 Ticket State Machine
```text
QUEUED
  ├── tiara_request_blind_otp  ──► AWAITING_OTP     ──► COMPLETED | EXPIRED | KILLED
  ├── tiara_request_blind_fill ──► PAUSED_FOR_HUMAN ──► COMPLETED | REJECTED | EXPIRED | KILLED
  ├── tiara_request_approval   ──► PAUSED_FOR_HUMAN ──► APPROVED  | REJECTED | EXPIRED | KILLED
  └── tiara_request_takeover   ──► LIVE_TAKEOVER    ──► HANDED_BACK | EXPIRED | KILLED
```

---

## 4. Authentication, Session Rotation & CSRF Protection

- **Pairing Exchange (`POST /auth/pair`):** Exchanges a pairing token (constant-time verified, rate-limited at 10 failures / 60s) for a **rotated 256-bit `tiara_session` cookie** distinct from the pairing token.
- **Cookie Flags:** `HttpOnly; SameSite=Lax; Path=/` plus `; Secure` whenever served over TLS (`req.socket.encrypted` or `X-Forwarded-Proto: https`).
- **CSRF Guard:** Cookie-authenticated mutations (`POST`, `PUT`, `DELETE`) **MUST** reject `Sec-Fetch-Site: cross-site` and any `Origin` whose host does not match `Host` with `403`.
- **Session Lifecycle:** `POST /auth/logout` invalidates the current session; `POST /auth/revoke-sessions` revokes all active sessions.

---

## 5. Application-Layer E2E Encryption (`tiara-e2e-v1`)

To keep OTP and approval payloads unreadable at TLS-terminating relays (e.g., Cloudflare Quick Tunnel), HHP v1.0 specifies `tiara-e2e-v1`:

- **Hub Public Key Discovery (`GET /api/crypto/pubkey`):** Returns `{ protocol: "tiara-e2e-v1", curve: "P-256", keyId, pub }`, where `pub` is base64url(65-byte uncompressed SEC1 P-256 point `0x04 || X[32] || Y[32]`) and `keyId` is the first 16 hex characters of `SHA-256(pubRaw)`.
- **Envelope (`Content-Type: application/vnd.opentiara.e2e+json`):**
  1. Sender generates an ephemeral P-256 keypair `(ephPriv, epkRaw[65])`, random 16-byte `salt`, random 12-byte `iv`, and `ts` (Unix epoch ms).
  2. Computes `ss = ECDH(ephPriv, hubPubRaw)` and `aesKey = HKDF-SHA256(ikm=ss, salt=salt, info="tiara-e2e-v1:aes-256-gcm:" + keyId, len=32)`.
  3. Computes context-bound AAD: `UTF8("tiara-e2e-v1|" + METHOD + "|" + PATHNAME + "|" + ts + "|" + keyId)`.
  4. Encrypts UTF-8 JSON with `AES-256-GCM(aesKey, iv, aad)` producing `(ct, tag[16B])`.
  5. Hub **MUST** reject envelopes with `|now - ts| > 60_000 ms` (`403 E2E_STALE_TIMESTAMP`), key mismatch (`409 E2E_KEY_MISMATCH`), duplicate `(epk, iv)` within 120s (`409 E2E_REPLAY_DETECTED`), or GCM auth failure (`403 E2E_DECRYPT_FAILED`).

---

## 6. Hardware-Bound Approval Signing (`HHP-APPROVE-V1`)

- Every `PAUSED_FOR_HUMAN` ticket **MUST** include a fresh 128-bit single-use `approvalNonce`.
- **Device Key Registration (`POST /api/devices/register`):** Registers a paired device's ECDSA P-256 SPKI DER public key (`base64url`), `deviceLabel`, `hardwareBacked`, and `algorithm: "ECDSA-P256-SHA256"`. Returns `keyId = hex(SHA-256(spkiDer)[0..8])`.
- **Canonical Signing Payload:**
  ```text
  HHP-APPROVE-V1
  <ticketId>
  <origin>
  <action>
  <riskLevel>
  <approvalNonce>
  ```
- **Verification (`POST /api/handoffs/:id/approve`):** When `deviceKeyId`, `deviceSignature` (base64url ASN.1 DER), and `signedNonce` are supplied (or required for `critical` tickets), Hub **MUST** verify the ECDSA P-256 SHA-256 signature, enforce single-use nonce consumption (`409 NONCE_REPLAYED`), and attach `approvalAttestation: { verified: true, protocol, algorithm, keyId, hardwareBacked }`.

---

## 7. Blind CDP Proxy (`tiara-cdp-proxy`)

When an untrusted agent requires browser access alongside OpenTiara, it **SHOULD** connect through the loopback `tiara-cdp-proxy` (`--cdp-proxy-port 9223`) rather than raw Chrome CDP. The proxy **MUST**:
- Block credential/cookie extraction methods (`Network.getCookies`, `Network.getAllCookies`, `Storage.getCookies`, `Network.getRequestPostData`, `Network.getResponseBody`, `Fetch.enable`, `Debugger.setBreakpoint*`, `Debugger.getScriptSource`) with JSON-RPC `-32003`.
- Block `Runtime.evaluate` / `Runtime.callFunctionOn` / `Page.addScriptToEvaluateOnNewDocument` expressions reading `.value`, `password`, `otp`, `document.cookie`, `localStorage`, `sessionStorage`, `indexedDB`, or `FormData`.
- Scrub registered ephemeral blind-injected secrets from upstream CDP responses/events.

---

## 8. Conformance Verification & JSON Schema

- Normative JSON Schema: [`spec/hhp-1.0.schema.json`](hhp-1.0.schema.json)
- Black-box cross-runtime conformance suite (validating both Node.js Hub and Rust `tiara-rs` across all 7 suites including `/mcp`):

```bash
npm run conformance
```

---

## 9. MCP Elicitation Interoperability (URL & Form Mode)

OpenTiara bridges official **MCP Elicitation (`elicitation/create`)** requests bidirectionally with HHP v1.0 so human confirmations work even when the operator is away from their desktop:

1. **Upstream MCP Server → `opentiara proxy` → Phone (`PAUSED_FOR_HUMAN` / `LIVE_TAKEOVER`):**
   - In `auto` (default) or `always` mode (`--bridge-elicitation`), `opentiara proxy` augments `initialize` `capabilities.elicitation` (`{ form: {}, url: {} }`) for missing modes and routes upstream `elicitation/create` requests to the paired mobile Pocket Inbox.
   - **URL Mode** (`mode: "url"`): Validates strictly `https://` or loopback `http://` without embedded userinfo, enforces `policy.blocked_origins`, and emits `notifications/elicitation/complete` upon acceptance.
   - **Form Mode** (`mode: "form"`): Enforces flat primitive JSON Schemas (`string`, `number`, `integer`, `boolean`) and **MUST** reject any schema field requesting credentials or secrets (`password`, `otp`, `totp`, `pin`, `cvv`, `token`, `secret`, `api_key`, etc.) with JSON-RPC `-32003` (`TIARA_ELICITATION_SECRET_BLOCKED`) — preserving Invariant #1 (blind secret handling).
   - Outcomes map deterministically: `approved` / `handed_back` → `accept`, `rejected` → `decline`, `expired` / `killed` → `cancel`.
2. **OpenTiara MCP Server → Desktop Client URL Elicitation (`--elicitation-interop`):**
   - When an MCP client advertises `capabilities.elicitation.url`, OpenTiara may emit a best-effort URL Mode `elicitation/create` pointing strictly to `/#ticket=<ticketId>` (never including pairing tokens) alongside mobile push, and sends `notifications/elicitation/complete` as soon as the phone resolves the ticket.
