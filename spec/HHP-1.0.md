# Human Handoff Protocol (HHP v1.0) — Normative Specification

**Status:** Stable Draft (`v1.0.0`) · **License:** Apache-2.0 · **Reference Runtimes:** OpenTiara Node.js Core (`src/`) & OpenTiara Rust Daemon (`tiara-rs/`)

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHOULD**, and **MAY** in this document are to be interpreted as described in RFC 2119.

---

## 1. Purpose & Trust Model

The **Human Handoff Protocol (HHP v1.0)** defines a zero-knowledge, local-first control plane between an **Untrusted AI Agent** (MCP client or HTTP caller), a **Local Hub** (`127.0.0.1` / Tailscale CGNAT `100.64.0.0/10`), and a **Paired Human Companion** (Android APK, iOS/Web PWA, Telegram, ntfy).

### 1.1 Five Non-Overridable P0 Security Invariants
1. **Zero Secret Exposure to LLMs:** Plaintext passwords, SMS/push OTP codes, and raw notification bodies **MUST NOT** enter MCP `stdout`, LLM prompts, HTTP responses, SSE streams, push payloads, or disk logs.
2. **Hardcoded `PAUSED_FOR_HUMAN`:** Irreversible actions (`pay`, `transfer`, `checkout`, `delete_account`, `send_email`, `grant_oauth`, `confirm_booking`, etc., after Unicode NFKC + zero-width/bidi + homoglyph normalization) **MUST** halt in `PAUSED_FOR_HUMAN` and **MUST NOT** be overridable by agent flags or prompts.
3. **Zero Open Public Ports:** The Hub **MUST** bind strictly to loopback (`127.0.0.1`, `localhost`, `::1`) or Tailscale CGNAT (`100.64.0.0/10`). Chrome CDP **MUST** remain loopback-only.
4. **Sanitized Screen Observations:** Third-party DOM, OCR, or notification text returned to agents **MUST** be wrapped in `<untrusted_screen_output>...</untrusted_screen_output>` with nested/fullwidth closing tags neutralized and Trojan-Source bidirectional control characters stripped.
5. **Linear-Time Regexes & Origin Pinning:** Custom firewall regexes **MUST** be linear-time safe (no backreferences, adjacent unbounded wildcards, nested quantifiers, or quantified alternations). Blind DOM injection **MUST** atomically verify `location.origin` matches the scoped challenge origin and reject embedded URL userinfo (`user@host`).

---

## 2. Authentication, Session Rotation & CSRF Protection

- **Pairing Exchange (`POST /auth/pair`):** Exchanges a pairing token (constant-time verified, rate-limited at 10 failures / 60s) for a **rotated 256-bit `tiara_session` cookie** distinct from the pairing token.
- **Cookie Flags:** `HttpOnly; SameSite=Lax; Path=/` plus `; Secure` whenever served over TLS (`req.socket.encrypted` or `X-Forwarded-Proto: https`).
- **CSRF Guard:** Cookie-authenticated mutations (`POST`, `PUT`, `DELETE`) **MUST** reject `Sec-Fetch-Site: cross-site` and any `Origin` whose host does not match `Host` with `403`.
- **Session Lifecycle:** `POST /auth/logout` invalidates the current session; `POST /auth/revoke-sessions` revokes all active sessions.

---

## 3. Application-Layer E2E Encryption (`tiara-e2e-v1`)

To guarantee zero-knowledge confidentiality even across TLS-terminating tunnels (e.g., Cloudflare Quick Tunnel), HHP v1.0 specifies `tiara-e2e-v1`:

- **Hub Public Key Discovery (`GET /api/crypto/pubkey`):** Returns `{ protocol: "tiara-e2e-v1", curve: "P-256", keyId, pub }`, where `pub` is base64url(65-byte uncompressed SEC1 P-256 point `0x04 || X[32] || Y[32]`) and `keyId` is the first 16 hex characters of `SHA-256(pubRaw)`.
- **Envelope (`Content-Type: application/vnd.opentiara.e2e+json`):**
  1. Sender generates an ephemeral P-256 keypair `(ephPriv, epkRaw[65])`, random 16-byte `salt`, random 12-byte `iv`, and `ts` (Unix epoch ms).
  2. Computes `ss = ECDH(ephPriv, hubPubRaw)` and `aesKey = HKDF-SHA256(ikm=ss, salt=salt, info="tiara-e2e-v1:aes-256-gcm:" + keyId, len=32)`.
  3. Computes context-bound AAD: `UTF8("tiara-e2e-v1|" + METHOD + "|" + PATHNAME + "|" + ts + "|" + keyId)`.
  4. Encrypts UTF-8 JSON with `AES-256-GCM(aesKey, iv, aad)` producing `(ct, tag[16B])`.
  5. Hub **MUST** reject envelopes with `|now - ts| > 60_000 ms` (`403 E2E_STALE_TIMESTAMP`), key mismatch (`409 E2E_KEY_MISMATCH`), duplicate `(epk, iv)` within 120s (`409 E2E_REPLAY_DETECTED`), or GCM auth failure (`403 E2E_DECRYPT_FAILED`).

---

## 4. Hardware-Bound Approval Signing (`HHP-APPROVE-V1`)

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

## 5. Zero-Trust Blind CDP Firewall (`tiara-cdp-proxy`)

When an untrusted agent requires browser access alongside OpenTiara, it **SHOULD** connect through the loopback `tiara-cdp-proxy` rather than raw Chrome CDP. The proxy **MUST**:
- Block credential/cookie extraction methods (`Network.getCookies`, `Network.getAllCookies`, `Storage.getCookies`, `Network.getRequestPostData`, `Network.getResponseBody`, `Fetch.enable`, `Debugger.setBreakpoint*`, `Debugger.getScriptSource`) with JSON-RPC `-32003`.
- Block `Runtime.evaluate` / `Runtime.callFunctionOn` / `Page.addScriptToEvaluateOnNewDocument` expressions reading `.value`, `password`, `otp`, `document.cookie`, `localStorage`, `sessionStorage`, `indexedDB`, or `FormData`.
- Scrub registered ephemeral blind-injected secrets from upstream CDP responses/events.

---

## 6. Conformance Verification

Any HHP v1.0 implementation can be validated black-box using the official cross-runtime conformance suite:

```bash
npm run conformance
```
