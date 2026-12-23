<p align="center">
  <img src="docs/assets/opentiara-icon.png" width="76" alt="OpenTiara">
</p>

<h1 align="center">OpenTiara</h1>

<p align="center">
  <strong>Zero-Knowledge Human Sidecar (<code>HHP v1.0</code> · MCP) for AI Agents</strong><br>
  <em>AI drives 90% of the browser. Your phone clears Passkeys, Turnstile, 2FA &amp; irreversible checkouts — with <strong>0 secret bytes to LLMs</strong>, <strong>hard CDP/MCP interception</strong>, and <strong>hardware P-256 receipts</strong>.</em>
</p>

<p align="center">
  <a href="#try-it-in-30-seconds"><img src="https://img.shields.io/badge/version-v0.6.1%20%C2%B7%20Node%2022%20%2B%20Rust%20tiara--rs-141413?style=flat-square" alt="Version: v0.6.1"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2563EB?style=flat-square" alt="License: Apache-2.0"></a>
  <a href="spec/HHP-1.0.md"><img src="https://img.shields.io/badge/protocol-HHP%20v1.0%20%2B%20MCP-D97706?style=flat-square" alt="Protocol: HHP v1.0 + MCP"></a>
  <a href="docs/WHAT_LEAVES_YOUR_MACHINE.md"><img src="https://img.shields.io/badge/deps-0%20npm%20deps%20%7C%200%20B%20to%20LLM-15803D?style=flat-square" alt="0 npm deps | 0 B to LLM"></a>
  <a href="tiara-rs/crates/tiara-guard/src/lib.rs"><img src="https://img.shields.io/badge/rust%20guard-97--LOC%20tiara--guard-B45309?style=flat-square" alt="97-LOC Rust tiara-guard"></a>
  <a href="mobile/android/README.md"><img src="https://img.shields.io/badge/Android%20APK-3.4%20MB%20Compose-15803D?style=flat-square" alt="Android Companion 3.4 MB"></a>
  <a href="https://mcpservers.org/servers/openkeep/opentiara"><img src="https://mcpservers.org/badge.svg" alt="Listed on mcpservers.org"></a>
</p>

<p align="center">
  <a href="#try-it-in-30-seconds">Try in 30s</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#security-model">Security Model</a> ·
  <a href="#hhp-v10-mcp-tools--real-world-web-blockers">MCP Tools</a> ·
  <a href="#where-opentiara-fits">Compare</a> ·
  <a href="#live-sidecar-studio--mobile-companion">Studio &amp; Mobile</a> ·
  <a href="#integrations--pure-rust-daemon">Integrations &amp; Rust</a>
</p>

<p align="center">
  <img src="docs/assets/opentiara-launch-motion.gif" alt="OpenTiara Studio Launch Cut: MacBook Desktop Hub pauses in PAUSED_FOR_HUMAN, phone signs with Hardware ECDSA P-256, zero-leak handoff completes with 0 B to LLM" width="760"><br>
  <sub><strong>Studio Launch Cut · Real Desktop Hub + Android Companion</strong> — <code>PAUSED_FOR_HUMAN</code> · Hardware ECDSA P-256 · <code>0 B</code> to LLM</sub><br>
  <em>Watch: <a href="docs/assets/opentiara-demo-15s.mp4"><strong>15s Studio Launch Cut (1080p 16:9)</strong></a> · <a href="docs/assets/opentiara-demo-9x16.mp4">12s Mobile Cut (9:16)</a> · <a href="docs/assets/opentiara-hero-banner.png">2K Studio Hero</a> · <a href="docs/assets/opentiara-demo.mp4">21s Full Walkthrough</a> (<a href="docs/LAUNCH_DEMO.md">demo kit</a>)</em>
</p>

<details>
<summary>Watch the 15s commute story overview (GIF)</summary>
<p align="center">
  <img src="docs/assets/opentiara-story-demo.gif" alt="OpenTiara story: AI agent runs on your MacBook at home, pauses at 2FA on the commute, you approve from your phone in 5s with 0 B to the LLM" width="640">
</p>
</details>

---

## Try It in 30 Seconds

Zero `git clone`, zero `node_modules` (`"dependencies": {}`), zero cloud account, and zero mobile app install required (Node.js 22+):

```bash
# 1. Guided 30s setup (auto-wires Claude Code, Cursor, VS Code, Antigravity & 5 more; prints QR)
npx -y opentiara

# 2. Prove the 0-byte leak invariant locally in 2 seconds (synthetic canary OTP + password self-test)
npx -y opentiara doctor --leak-check
```

```text
OpenTiara v0.6.1 Doctor
  Chrome / CDP       : Auto-detects loopback CDP or zero-CDP MV3 Chrome Extension
  5G Tunnels         : Tailscale (100.x) | Cloudflare Named / Quick Tunnel (tiara-e2e-v1)
  Vaults             : Keychain · 1Password · Bitwarden · KeePassXC · pass · Secret Service · WinCred
  Detected AI Agents : Claude Code, VS Code, Cursor, Codex CLI, Gemini CLI, Antigravity
  Zero-Leak Canary   : PASS (0 bytes leaked across MCP, HTTP, SSE & audit log)
```

**1-Click IDE & Package Manager Install:**  
[<img src="https://img.shields.io/badge/Cursor-Install%20MCP-111827?style=flat-square" alt="Install in Cursor">](cursor://anysphere.cursor-deeplink/mcp/install?name=opentiara&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIm9wZW50aWFyYSIsIm1jcCIsIi0tYXV0by1jb25uZWN0Il19)
[<img src="https://img.shields.io/badge/VS%20Code-Install%20MCP-007ACC?style=flat-square" alt="Install in VS Code">](https://insiders.vscode.dev/redirect/mcp/install?name=opentiara&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22opentiara%22%2C%22mcp%22%2C%22--auto-connect%22%5D%7D)
· **Claude Code**: `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect` (Plugin: `/plugin marketplace add openkeep/opentiara` → `/plugin install opentiara@openkeep`)  
· **Homebrew**: `brew tap openkeep/tap && brew install opentiara` (or `tiara-rs`) · **Rust Guard**: `cargo add tiara-guard` · **MCP Registry**: [`io.github.openkeep/opentiara`](server.json)

---

## How It Works

OpenTiara puts an enforceable **zero-knowledge trust boundary** outside the LLM so secrets never enter prompts, untrusted agents cannot scrape cookies over CDP, and irreversible clicks require phone-signed confirmation:

```mermaid
flowchart LR
    subgraph A["Untrusted AI Agent (90%)"]
        Agent["Claude Code · browser-use · Playwright MCP · Cursor · Ollama"]
    end

    subgraph H["Local Sidecar Hub (127.0.0.1 · 0 Public Ports · 0 npm Deps / Rust tiara-rs)"]
        Proxy["opentiara proxy & tiara-cdp-proxy (-32003 Blind CDP Firewall)"]
        Guard["tiara-guard (97-LOC PAUSED_FOR_HUMAN + HHP-PAGE-V1 Drift Lock)"]
        Vault["tiara-vault (zeroize RAM · Origin-Pinned Blind OTP / TOTP / Fill)"]
        Chrome["Local Chrome (Loopback CDP or Zero-CDP MV3 Extension)"]
    end

    subgraph P["Your Phone (Last 10%)"]
        Phone["Zero-Install PWA (VAPID Push) · 3.4 MB Android APK (StrongBox P-256) · ntfy / Telegram / Slack / Discord"]
    end

    Agent -->|"MCP stdio / Blind CDP (-32003)"| Proxy
    Proxy --> Guard
    Guard -.->|"0 B Secret (masked only)"| Agent
    Guard --> Vault
    Vault -->|"Direct Blind DOM Fill (0 B to LLM)"| Chrome
    Proxy -->|"Allowed Nav Only"| Chrome
    Guard <-->|"tiara-e2e-v1 (ECDH P-256 + AES-256-GCM) over Tailscale / cloudflared"| Phone
```

### What the Agent Actually Sees on the Wire (`HHP v1.0`)

```jsonc
// 1. Blind 2FA: Sidecar atomically verifies location.origin, injects from RAM, and wipes buffer
→ tiara_request_blind_otp({ "origin": "https://checkout.example", "selector": "#otp" })
← { "status": "injected", "origin": "https://checkout.example", "masked": "••••••", "secretExposedToLlm": false }

// 2. Irreversible Action: Sidecar snapshots DOM totals/buttons (HHP-PAGE-V1) & halts in PAUSED_FOR_HUMAN
→ tiara_request_approval({ "action": "checkout", "origin": "https://checkout.example", "summary": "Pay $142.00" })
← { "decision": "approved", "signedBy": "android_keystore_p256", "approvalDigest": "sha256:9f3c..." }

// 3. Pre-Commit Drift Lock: Re-checks live DOM right before click — blocks TOCTOU price/button swaps
→ tiara_verify_execution({ "ticketId": "tkt_...", "approvalDigest": "sha256:9f3c..." })
← { "verified": true } // or 409 DOM_STATE_DRIFT if page totals or form actions mutated after approval
```

---

## Security Model

Built to survive **prompt injection**, **rogue browser tool calls**, **TOCTOU checkout tampering**, and **TLS-terminating tunnel edges**:

| Threat | OpenTiara Control | Cryptographic / Runtime Guarantee |
| :--- | :--- | :--- |
| **Prompt-injected agent scrapes OTP or cookies via CDP** | **Blind CDP Firewall (`tiara-cdp-proxy`)** | Loopback HTTP/WS allowlist proxy blocks `Network.getCookies`, `Fetch.*`, `Debugger.*`, `DOMStorage.*`, and secret `Runtime.evaluate` reads (`-32003 TIARA_BLIND_CDP_BLOCKED`) |
| **Rogue agent clicks Pay / Delete without asking** | **Hard Browser Interceptor (`opentiara proxy`)** | Transparent MCP stdio wrapper + CDP `critical_origins` click/submit hard freeze (`TIARA_BLIND_CDP_FROZEN`) enforced outside LLM prompts |
| **Page mutates price or target after phone approval (TOCTOU)** | **Page-State Binding (`HHP-PAGE-V1`)** | Sidecar captures non-secret DOM amounts, buttons & form actions pre-approval; live DOM re-check aborts on `409 DOM_STATE_DRIFT` |
| **Tunnel edge inspects OTP or approval payload** | **App-Layer E2E (`tiara-e2e-v1`)** | Ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM + method/path/ts AAD + 120s replay cache across Node, Rust & Android — `0` plaintext bytes even across Cloudflare Quick Tunnels |
| **Compromised desktop forges a human approval** | **Hardware Signing (`HHP-APPROVE-V1`)** | Android Keystore StrongBox/TEE ECDSA P-256 signs canonical challenge + single-use 128-bit `approvalNonce` + `approvalDigest` |
| **Unicode / homoglyph bypass of safety rules** | **`< 100 LOC` `tiara-guard` & Fuzzing** | **97-line** Rust crate (CI-enforced) with NFKC, zero-width/bidi & Cyrillic/Greek folding, linear-time regex guard, 10k-iter proptest & `cargo-fuzz` |
| **Post-run audit log tampered locally** | **Verifiable Receipts & Anchoring** | `HHP-RECEIPT-V1` (Before/Approved/After) + SHA-256 `audit.jsonl` (`opentiara audit verify`) + opt-in `HHP-AUDIT-ANCHOR-V1` webhook/phone co-signed anchoring |

**Verifiable Engineering Posture:**
- **Zero runtime dependencies** (`"dependencies": {}`, CI-enforced), **zero central cloud**, **zero telemetry** ([`docs/WHAT_LEAVES_YOUR_MACHINE.md`](docs/WHAT_LEAVES_YOUR_MACHINE.md)).
- **39 Node test suites (~139 tests)** + **7 black-box `HHP v1.0` conformance suites** (`npm run conformance`) across Node & Rust + **12/12 defensive security audit findings resolved** ([`security/SECURITY_AUDIT_LOG.md`](security/SECURITY_AUDIT_LOG.md)).
- **OS Sandboxes & SLSA Supply Chain**: macOS Seatbelt ([`security/sandbox/opentiara-macos.sb`](security/sandbox/opentiara-macos.sb)), hardened Linux `systemd` ([`security/sandbox/opentiara.service`](security/sandbox/opentiara.service)), `cargo-deny`, `cargo-audit`, and SLSA build provenance.

---

## HHP v1.0 MCP Tools & Real-World Web Blockers

OpenTiara exposes **8 standard MCP tools** over `stdio` JSON-RPC 2.0 and Streamable HTTP (`POST /mcp`), specified in [`spec/HHP-1.0.md`](spec/HHP-1.0.md):

| Tool | Purpose | Zero-Leak / Safety Guarantee |
| :--- | :--- | :--- |
| `tiara_request_blind_otp` | Origin-pinned SMS / push OTP injection | Atomic `location.origin` check; returns strictly `{"masked":"••••••"}` |
| `tiara_request_blind_totp` | Instant RFC 6238 TOTP generation & DOM fill | Computed in ephemeral RAM & wiped; **0-second iOS 2FA** without Shortcuts |
| `tiara_request_blind_fill` | Local vault password / card fill | Pulls from local vault in RAM; gated behind `PAUSED_FOR_HUMAN` by default |
| `tiara_request_takeover` | 5-second live phone Chrome touch mirror | `10–15 fps` adaptive binary stream of *only* that tab; returns `<untrusted_screen_output>` |
| `tiara_request_approval` | Hard-halt irreversible action (`PAUSED_FOR_HUMAN`) | Captures `HHP-PAGE-V1` state; requires phone tap / `HHP-APPROVE-V1` P-256 signature |
| `tiara_verify_execution` | Pre-commit authorization & drift check | Consumes single-use `approvalDigest`; blocks `409 DOM_STATE_DRIFT` |
| `tiara_record_outcome` | Post-action verification & receipt seal | Seals `HHP-RECEIPT-V1` (Before/Approved/After) into SHA-256 `audit.jsonl` |
| `tiara_status` | Active handoffs, CDP & Hub health | Strictly redacted; zero secrets |

- **Passkeys, Turnstile & Drag/Swipe Takeover**: Reuse your isolated local Chrome (`--launch-chrome` / `--auto-connect`) or the **Zero-CDP Chrome MV3 Extension** ([`extensions/chrome/`](extensions/chrome/README.md), `opentiara extension manifest`) to clear human gates from your phone in **5s** with cookies kept local ([`workflows/passkey-turnstile-takeover.yaml`](workflows/passkey-turnstile-takeover.yaml)).
- **7 Local Vault Backends**: `macOS Keychain`, `1Password (op://)`, `Bitwarden (bw://)`, `KeePassXC`, `pass`, `Linux Secret Service`, and `Windows CredMan`.
- **Declarative Policy & Spending Guardrails**: Enforce [`policy.yaml`](src/core/policy.mjs) rules (`opentiara policy check`) — origin denylists (`403 POLICY_DENIED`), `critical_origins` hard freeze, amount-based escalation, probation tiers, and capped virtual-card recipes ([`docs/COMPARISON.md`](docs/COMPARISON.md)).

---

## Where OpenTiara Fits

| Dimension | `Claude Code /rc` | `Playwright MCP` | `1Password + Browserbase` | `happy-coder` | **OpenTiara (`HHP v1.0`)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Role** | Remote terminal/IDE session control | Drives local Chrome tabs via MCP | Hosted cloud browser + commercial vault | Mobile client for coding terminals | **Local-first Human Sidecar: blind auth, 5s Live Takeover & hard HITL brake** |
| **Hard Interception Outside LLM** | Terminal prompts only | Cooperative tool calls only | Vendor cloud vault gate | Terminal prompts only | **MCP Action Proxy (`opentiara proxy`) + Blind CDP Firewall (`-32003` / `FROZEN`)** |
| **Passkeys, Turnstile & Blind 2FA** | Manual at desk | Shares cookies; no blind OTP/fill | Cloud browser + paid subscription | Terminal only | **Local Chrome reuse + 0 B Blind OTP/TOTP/Fill + 5s Tap/Drag Phone Takeover** |
| **Post-Approval Integrity** | Session transcript | Raw tool logs | Vendor audit logs | Terminal logs | **`HHP-PAGE-V1` drift lock (`409`), P-256 signing, `HHP-RECEIPT-V1` & `HHP-AUDIT-ANCHOR-V1`** |
| **Privacy & Hosting** | Anthropic cloud relay | Local (no E2E mobile hub) | Cloud browser & vendor lock-in | Open-source terminal relay | **100% Apache-2.0 · 0 cloud · 0 npm deps · `tiara-e2e-v1` E2E encryption** |

> **Rule of thumb:** Use `Claude Code /rc` or `happy-coder` to supervise *terminal coding*. Use `Playwright MCP` or `browser-use` to *drive the browser*. Put **OpenTiara** beside them when the agent touches real logins, 2FA, Passkeys, Turnstile, or irreversible clicks. ([Full comparison & recipes →](docs/COMPARISON.md))

---

## Live Sidecar Studio & Mobile Companion

<p align="center">
  <img src="docs/assets/opentiara-desktop-studio.png" alt="OpenTiara Split-Brain Live Sidecar Studio — AI Agent MCP Wire (0 B to LLM), Chrome Viewport, and Pocket Inbox" width="100%">
</p>

Start in **under 30 seconds** with your phone browser PWA (zero install), or use the **3.4 MB Jetpack Compose Android Companion** for background Blind-OTP relay and StrongBox hardware signing:

<table>
  <tr>
    <td width="25%" align="center">
      <img src="docs/assets/android-companion-welcome.png" alt="OpenTiara Android — Welcome Onboarding & Interactive Demo" width="100%"><br>
      <sub><strong>Welcome &amp; Offline Demo</strong><br>Try approvals &amp; 2FA without a PC</sub>
    </td>
    <td width="25%" align="center">
      <img src="docs/assets/android-companion-home-idle.png" alt="OpenTiara Android — Calm Home & Live Chrome Preview Card" width="100%"><br>
      <sub><strong>Live Chrome Preview</strong><br>1-tap browser mirror on Home</sub>
    </td>
    <td width="25%" align="center">
      <img src="docs/assets/android-companion-approval.png" alt="OpenTiara Android — 1-Tap Hardware ECDSA P-256 Approval Card" width="100%"><br>
      <sub><strong>1-Tap Approval Gate</strong><br>StrongBox P-256 · 0 B to LLM</sub>
    </td>
    <td width="25%" align="center">
      <img src="docs/assets/android-companion-pair-shield.png" alt="OpenTiara Android — Shield Vault with Hardware Key & Blind 2FA" width="100%"><br>
      <sub><strong>Shield &amp; Vault Controls</strong><br>Keystore P-256, Blind 2FA &amp; Biometrics</sub>
    </td>
  </tr>
</table>

| Tier | Channel | Setup | Best For |
| :---: | :--- | :--- | :--- |
| **1 (Default)** | **iPhone Safari & Android Chrome PWA** | Scan QR → tap **Enable Lock-Screen Push** (zero-dep VAPID) | **Zero app install** on iOS 16.4+ & Android: lock-screen push, 5s Tap/Drag Takeover, 1-tap `PAUSED_FOR_HUMAN` |
| **2 (Optional)** | **`ntfy` / Telegram / Slack / Discord** | Set `OPENTIARA_NTFY_TOPIC`, Telegram, Slack, or Discord env vars | Instant push alerts + HMAC-signed remote Approve/Reject |
| **3 (Native)** | **Android Companion APK / iOS** | [`mobile/android/`](mobile/android/README.md) (3.4 MB Compose) or [`mobile/ios/`](mobile/ios/) | Background SMS/Notification Blind-OTP, Offline Demo, Biometrics & Dynamic Island |

Full mobile setup guide: [`docs/MOBILE_ONBOARDING.md`](docs/MOBILE_ONBOARDING.md).

---

## Integrations & Pure-Rust Daemon

| Agent | Transport | Setup |
| :--- | :--- | :--- |
| **Claude Code** | MCP `stdio` + fail-closed `PreToolUse` Hook | `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect` · [`integrations/claude-code/`](integrations/claude-code/README.md) |
| **`browser-use` (Python)** | Zero-dep Python 3 client + Blind CDP Proxy (`--cdp-proxy-port 9223`) | [`integrations/browser-use/`](integrations/browser-use/README.md) |
| **Playwright MCP** | Side-by-side or hard-wrapped via `opentiara proxy -- npx @playwright/mcp` | [`integrations/playwright-mcp/`](integrations/playwright-mcp/README.md) |

Also auto-wires **Antigravity, Cursor, VS Code, Windsurf, Codex CLI, Gemini CLI, Docker/VM (`POST /mcp`) & Ollama** (`opentiara connect --all`) — see [`integrations/README.md`](integrations/README.md).

### Pure-Rust Daemon (`tiara-rs`) & `< 100 LOC` `tiara-guard`

Prefer a single static `musl` binary with `zeroize` in-RAM secret wiping and a 97-line auditable safety gate?

```bash
brew tap openkeep/tap && brew install tiara-rs   # or: cargo add tiara-guard
tiara-rs serve --host 127.0.0.1 --port 7742      # HTTP/SSE Hub + tiara-e2e-v1 + HHP-APPROVE-V1
tiara-rs mcp --cdp-url http://127.0.0.1:9222     # stdio HHP v1.0 MCP server
```

---

## Docs, Roadmap & License

- **Specs & Architecture**: [`spec/HHP-1.0.md`](spec/HHP-1.0.md) · [`spec/hhp-1.0.schema.json`](spec/hhp-1.0.schema.json) · [`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md) · [`docs/WHAT_LEAVES_YOUR_MACHINE.md`](docs/WHAT_LEAVES_YOUR_MACHINE.md) · [`docs/FAQ.md`](docs/FAQ.md) · [`SECURITY.md`](SECURITY.md)
- **Milestones**: `v0.1`–`v0.6` *Shipped* · **`v0.7`** *Active* ([GitHub Milestones](https://github.com/openkeep/opentiara/milestones))
- **Contribute**: Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and claim a [`good first issue`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
- **License**: **Apache-2.0** ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)) · Report security bugs privately via [GitHub Security Advisories](https://github.com/openkeep/opentiara/security/advisories/new)
