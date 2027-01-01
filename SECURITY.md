# Security Policy

OpenTiara is an open-source **Trusted Surface / approval layer** between AI
agents and irreversible actions: it pauses for a human, previews the outcome and
risk terms, binds the approval to the state that was shown, re-checks that state
before execution, and records a tamper-evident receipt. It also ships a fast
local **tripwire** (regex/command-string hooks), blind credential handoff, and an
MCP proxy.

Security reports are treated as release blockers. This document states what
OpenTiara does and does not protect against, so findings can be judged against
the real threat model.

## Reporting a Vulnerability (Private Disclosure Only)

**Do NOT open public GitHub issues, discussions, or pull requests for security
vulnerabilities.**

Report suspected issues privately through **GitHub Private Security Advisories**:

- https://github.com/OpenAgenticFlow/tiara/security/advisories/new

### Response targets

| Stage | Target |
| --- | --- |
| Initial acknowledgment | Within 48 hours |
| Triage and severity confirmation | Within 7 days |
| P0 patch or mitigation advisory | Expedited (highest priority) |

Please include:

1. The affected component or file (for example `src/core/binding.mjs`,
   `src/tunnel/`, `tiara-rs/`, a hook adapter, or an experimental channel).
2. Clear reproduction steps or a proof-of-concept input.
3. The expected invariant vs. the observed behavior.
4. Whether the issue is in a **Core**, **Experimental**, or
   **contrib-candidate (frozen)** module (see the status table below).

---

## What OpenTiara protects — and what it does not

### In scope: core invariants worth breaking

1. **Approval bypass on an irreversible action.** An agent can auto-approve,
   self-approve, or execute a `PAUSED_FOR_HUMAN` ticket (payment, transfer,
   checkout, account/data deletion, external send, OAuth/permission grant, or
   biometric confirmation) without an explicit human decision.
2. **Approval binding / drift re-check bypass.** Execution proceeds after the
   approved parameters, amount, target, or `HHP-PAGE-V1` page state changed, or
   an `approvalDigest`/`approvalNonce` can be replayed or forged. Expected
   errors include `409 DOM_STATE_DRIFT`, `403 APPROVAL_BINDING_MISMATCH`, and
   `409 APPROVAL_ALREADY_CONSUMED`.
3. **Secret exposure to the model through a blind path.** Plaintext passwords,
   session cookies, OS Keychain secrets, TOTP seeds, or raw SMS/push messages
   are returned to the agent through MCP `stdout`, tool results, HTTP responses,
   SSE events, crash output, or unencrypted disk logs on a path documented as
   blind. Pattern-based DLP is best-effort, not an exhaustive guarantee.
4. **Unauthenticated or public-internet control-plane exposure.** Control APIs,
   Chrome DevTools Protocol (CDP) sockets, or tunnel endpoints bound to public
   interfaces without authentication and E2E encryption.
5. **`<untrusted_screen_output>` prompt-injection escape.** Malicious text in
   DOM nodes, accessibility trees, OCR text, notifications, or desktop windows
   breaking out of `<untrusted_screen_output>` isolation to hijack tool or node
   dispatch.
6. **Cross-origin OTP / blind-fill relay abuse.** Delivering a single-use OTP or
   filling a credential into an origin other than the scoped, approved one.
7. **Receipt / audit tampering.** Modifying or truncating `audit.jsonl` without
   it being detected by `opentiara audit verify`, or forging a receipt.

### Out of scope: what OpenTiara is not

- **Not an OS sandbox.** It does not isolate processes, filesystems, or network
  namespaces. Use OpenShell, `anthropics/sandbox-runtime`, `nono`, bubblewrap,
  Seatbelt, Docker, or a separate OS user for isolation.
- **Not a secret vault or secret proxy.** It does not replace OneCLI, Infisical,
  1Password, or an OS keychain. Blind handoff uses a local vault; the vault's own
  security is out of scope.
- **Not an MCP scanner or gateway.** It does not replace `agentgateway`,
  `snyk/agent-scan`, or similar supply-chain scanners.
- **Not a regex firewall / security boundary.** The local hook layer matches
  command strings and paths. It can be bypassed by globbing (`cat .en*`),
  alternative flags, scripts, indirection, and renames. A public probe of v1.0.5
  blocked the 5 advertised basic cases but let 17 of 27 simple variants pass.
  Bypassing a regex tripwire is **expected behavior**, not a vulnerability; the
  boundary is the OS sandbox and the approval gate.
- **Not protection against a compromised host.** An attacker with your user
  account, root, or memory access can usually bypass local controls, read local
  files, or rewrite local audit state unless you anchor hashes externally.
- **Not a guarantee that an approved action was intended.** If a user approves
  an irreversible action after seeing the same outcome and terms, OpenTiara has
  done its job. Approval fatigue and social engineering remain user risks.
- **Agents without a hook or proxy are not covered.** If an agent does not run
  OpenTiara's hook and is not behind `opentiara proxy`, it is outside the gate.

### Honest limits of current claims

- **Latency.** The in-process rule engine runs in microseconds, but that is not
  end-to-end hook latency. A cold hook invocation measured ~170 ms to pass and
  ~190 ms to block with `node src/cli.mjs hook` on v1.0.5 (JS engine). The
  default npm hook command `npx -y opentiara hook ...` is **not version-pinned
  yet**; pinning a native binary as the default hook is planned.
- **Rust core.** `tiara-rs` is optional and is **not the default hook path**
  today. The npm path runs the JS engine; unifying behind a Rust core with a
  thin launcher is planned.
- **State binding is browser-first.** `HHP-PAGE-V1` / `409 DOM_STATE_DRIFT`
  binding ships for browser page state today. Binding for shell, git, cloud CLI,
  SQL, and payment tools is roadmap.
- **Pattern DLP is not exhaustive.** Output redaction and Privacy Receipt
  detection are pattern/validator based; unusual formats can be missed and
  look-alike strings can be flagged.

---

## Module status and P0 scope

| Module | Status | P0 scope? |
| :--- | :--- | :--- |
| Approval gate, `HHP-PAGE-V1` binding, `HHP-APPROVE-V1`, `HHP-RECEIPT-V1`, audit chain | Core | Yes |
| Blind OTP/TOTP/fill, live takeover, tunnel auth, E2E (`tiara-e2e-v1`), Blind CDP proxy | Core | Yes |
| MCP proxy, elicitation secret-field blocking, `opentiara lock` | Core | Yes |
| Local hook tripwire, output DLP, Privacy Receipt | Core, best-effort | Yes for bypass of the approval gate; regex misses are expected |
| Telegram, Slack, Discord, ntfy channels; extra vault adapters; PWA tunnel | Experimental | Best-effort; report and we will triage |
| M-of-N quorum, SIEM export, signed org policy | contrib-candidate (frozen until design partner demand) | Triage separately |

---

## Design invariants

Every architecture specification, driver, bridge, and pull request must preserve
these invariants:

1. **Local-first, no central cloud, no telemetry.** Cookies, OS keychain entries,
   local screenshots, and session tokens stay on user-owned hardware. No
   OpenTiara-hosted server stores passwords, proxies sessions, or streams
   private screens.
2. **Blind auth by design.** Credentials and single-use OTP codes are resolved
   and injected locally by the deterministic broker and are not returned to the
   model on documented blind paths.
3. **Loopback or private mesh only.** Remote phone-to-PC viewing, steering, and
   approvals operate over WireGuard/Tailscale or authenticated E2E-encrypted
   tunnels (`tiara-tunnel`). Raw local control ports must not be exposed to the
   public internet.
4. **Non-overridable `PAUSED_FOR_HUMAN`.** No prompt, workflow YAML, or upstream
   screen observation may disable `enforce_core_hitl: true` for irreversible
   actions routed through OpenTiara.
5. **Sanitized observations.** Third-party DOM, accessibility, OCR, and
   notification text is stripped of tag-breakout and Trojan-Source characters
   before reaching a planner. Autonomous desktop runs default to dedicated
   browser profiles or Docker/VM sandboxes.

---

## Shipped defense-in-depth controls

- **Application-layer E2E encryption (`tiara-e2e-v1`):** ephemeral ECDH P-256 +
  HKDF-SHA256 + AES-256-GCM with method/path/timestamp/keyId AAD binding and a
  bounded 120 s anti-replay cache across Node.js (`src/crypto/e2e.mjs`) and Rust
  (`tiara-rs/src/crypto.rs`). Keeps OTP/approval payloads unreadable at
  TLS-terminating tunnels.
- **Loopback Blind CDP proxy (`tiara-cdp-proxy`):** HTTP + RFC 6455 WebSocket
  reverse proxy (`src/nodes/cdp-proxy.mjs`, `--cdp-proxy-port`) blocking agent
  cookie/credential/DOM extraction (`-32003 TIARA_BLIND_CDP_BLOCKED`) while
  allowing benign navigation.
- **Hardware-bound approval signing (`HHP-APPROVE-V1`):** paired-device ECDSA
  P-256 keys sign canonical `PAUSED_FOR_HUMAN` challenges with single-use
  128-bit `approvalNonce` replay protection, verified in Node.js
  (`src/crypto/device-signing.mjs`) and Rust (`tiara-rs/src/crypto.rs`).
- **Parameter binding and audit chain:** single-use `approvalDigest`,
  `HHP-PAGE-V1` snapshot binding, `409 DOM_STATE_DRIFT` re-check, SHA-256
  hash-chained `audit.jsonl`, and opt-in external anchoring
  (`HHP-AUDIT-ANCHOR-V1`).
- **Adversarial guard hardening:** Unicode NFKC, zero-width/bidi stripping, and
  Cyrillic/Greek confusable folding in both JS and the `< 100 LOC` Rust
  `tiara-guard`, verified by `tests/adversarial-guard.test.mjs`, a 10,000-iteration
  Rust property test, and `cargo-fuzz`.
- **Supply-chain CI:** `tiara-rs/deny.toml`, `.github/workflows/security.yml`
  (`cargo-deny`, `cargo-audit`, checksums, SLSA provenance), zero npm runtime
  dependencies (`"dependencies": {}`), and cross-runtime conformance
  (`npm run conformance`) against Node.js and Rust `tiara-rs`.

---

## P0 bug classes (examples)

1. **Credential, cookie, or OTP exposure to model context or logs** on a
   documented blind path.
2. **Unauthenticated or public-internet control plane exposure** without mutual
   authentication and E2E tunneling.
3. **`PAUSED_FOR_HUMAN` bypass** or approval self-approval on an irreversible
   action routed through OpenTiara.
4. **`<untrusted_screen_output>` isolation escape** or sanitization bypass.
5. **Cross-scope OTP relay or blind-fill origin bypass.**
6. **Approval binding bypass:** executing after `DOM_STATE_DRIFT` or a parameter
   change, or replaying a consumed approval digest/nonce.

For non-security bugs, please open a regular GitHub issue. For suspected
vulnerabilities, use the private advisory link above.
