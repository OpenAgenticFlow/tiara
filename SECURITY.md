# Security Policy

OpenTiara orchestrates cross-device **Computer Use**, **live browser sessions**, **Phone Use**, and **scoped Auth/OTP bridging** across hardware owned by the user, with remote monitoring and human approval from anywhere. Because OpenTiara connects authenticated sessions and OS-level execution nodes, security vulnerabilities are treated as release blockers.

## Reporting a Vulnerability (Private Disclosure Only)

**Do NOT open public GitHub issues, discussions, or pull requests for security vulnerabilities.**

Please report suspected security issues privately through **GitHub Private Security Advisories**:

- Report URL: https://github.com/opencrown/opentiara/security/advisories/new

### Response Targets

| Stage | Target SLA |
| --- | --- |
| Initial acknowledgment | Within 48 hours |
| Triage & severity confirmation | Within 7 days |
| P0 patch or mitigation advisory | Expedited (highest priority) |

Please include:

1. Affected component (`tiara-tunnel`, `tiara-core`, `tiara-vault`, `tiara-nodes`, `tiara-guard`, or a specific bridge/driver).
2. Clear reproduction steps or proof-of-concept input.
3. Expected security invariant vs. observed behavior.

---

## P0 Critical Vulnerability Scope

The following classes of bugs are automatically classified as **P0 Critical**:

1. **Credential, Cookie, or OTP Exposure to LLM Context or Logs**:
   - Injecting plaintext passwords, session cookies, OS Keychain secrets, or raw SMS/push messages into planner prompts, traces, crash dumps, or unencrypted disk caches.
2. **Unauthenticated or Public-Internet Control Plane Exposure**:
   - Binding control APIs, Chrome DevTools Protocol (CDP) sockets, ADB, or WebDriverAgent endpoints to public interfaces without mutual authentication and E2E encrypted tunneling.
3. **`PAUSED_FOR_HUMAN` Firewall Bypass**:
   - Auto-approving or programmatically executing irreversible actions—payments, bank transfers, checkouts, account/data deletion, outbound emails/DMs/calls, OAuth/OS permission grants, or biometric confirmations—without halting in `PAUSED_FOR_HUMAN` for explicit human tap confirmation or manual takeover.
4. **`<untrusted_screen_output>` Prompt-Injection Escape**:
   - Allowing malicious text in DOM nodes, accessibility trees, OCR text, notifications, or desktop windows to break out of `<untrusted_screen_output>` isolation and hijack planner tool/node dispatches.
5. **Cross-Scope OTP Relay Abuse**:
   - Delivering a single-use OTP code to an unrequested domain, unverified origin, or background workflow outside the active waiting login session.

---

## Five Core Security Invariants

Every architecture specification, driver, bridge, and pull request MUST preserve these five invariants:

1. **Zero Central Credential Vault & Zero Telemetry**: Cookies, OS Keychain entries, local screenshots, and session tokens remain on user-owned hardware. No OpenTiara-hosted cloud server stores user passwords, proxies sessions, or streams private screens.
2. **Blind Auth & Scoped OTP Injection**: Credentials and single-use SMS/Push OTP codes are resolved and injected locally by a deterministic broker (`tiara-vault`) and MUST NEVER enter LLM prompt context or model logs.
3. **Zero Public Port Exposure (Encrypted Tunnel Only)**: Remote phone-to-PC viewing, steering, and approvals operate strictly over WireGuard/Tailscale mesh VPN or authenticated E2E-encrypted zero-trust tunnels (`tiara-tunnel`). Raw local control ports are never exposed to the public internet.
4. **Hardcoded Non-Overridable `PAUSED_FOR_HUMAN` Firewall**: No prompt, workflow YAML, or upstream screen observation may disable `enforce_core_hitl: true`. Irreversible actions always pause in `PAUSED_FOR_HUMAN` for an explicit human tap or interactive takeover from the user's phone.
5. **`<untrusted_screen_output>` Isolation & Sandbox-First Execution**: All DOM, accessibility, OCR, and notification observations from third-party apps and pages are sanitized against tag-breakout sequences before reaching any planner, and autonomous desktop runs default to dedicated browser profiles or Docker/VM sandboxes.
