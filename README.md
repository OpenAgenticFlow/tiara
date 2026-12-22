# OpenTiara — The Open-Source Human Sidecar (MCP) for Every Computer-Use Agent

<p align="center">
  <img src="docs/assets/opentiara-hero-banner.png" alt="OpenTiara v0.4 — AI handles 90%. Your phone handles the last 10%. Open-Source Human Sidecar (MCP)" width="100%">
</p>

<p align="center">
  <a href="#quickstart"><img src="https://img.shields.io/badge/status-v0.4%20%C2%B7%20Human%20Sidecar%20%2B%20MCP%20%2B%20tiara--rs-0EA5E9?style=flat-square" alt="Status: v0.4 Human Sidecar + MCP + tiara-rs"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2563EB?style=flat-square" alt="License: Apache-2.0"></a>
  <a href="docs/HHP-v0.1.md"><img src="https://img.shields.io/badge/protocol-HHP%20v0.1%20%2B%20MCP-8B5CF6?style=flat-square" alt="Protocol: HHP v0.1 + MCP"></a>
  <a href="docs/WHAT_LEAVES_YOUR_MACHINE.md"><img src="https://img.shields.io/badge/security-zero--dep%20%7C%20blind%20OTP%20%7C%20zero%20telemetry-059669?style=flat-square" alt="Zero-Dep | Blind OTP | Zero Telemetry"></a>
</p>

<p align="center">
  <a href="#concept-demo">Concept Demo</a> ·
  <a href="#highlights">Highlights</a> ·
  <a href="#why-opentiara">Why OpenTiara</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#supported-nodes-and-engines">Supported Nodes and Engines</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#declarative-workflow-spec">Workflow Spec</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="#security-and-licensing">Security and Licensing</a>
</p>

---

**Your AI agents handle 90% of the work, then die at OTP, CAPTCHA, Passkey, or Checkout.**

**OpenTiara** is the zero-dependency, open-source **Human Sidecar & MCP server (`opentiara mcp`)** for every Computer-Use, Browser, and Coding Agent (`Claude Code`, `Freefall`, `DeskDive`, `OpenClaw`, `browser-use`, `Playwright MCP`, `Kern`, `OpenAI Skydive`). Instead of replacing your favorite agent, OpenTiara plugs in via the **Human Handoff Protocol ([`HHP v0.1`](docs/HHP-v0.1.md))** and wakes your **iPhone or Android** *only* for the last 10%: **Zero-Knowledge Blind SMS OTP**, **5-Second Live Chrome Touch Takeover**, and **hardcoded `PAUSED_FOR_HUMAN`** approvals over **Cloudflare Tunnel (`cloudflared`)** or **Tailscale**.

> [!IMPORTANT]
> **Zero-Trust Auth & Human-in-the-Loop Boundary**
>
> OpenTiara has **zero external runtime dependencies**, **zero central cloud**, and **zero telemetry** (see [`docs/WHAT_LEAVES_YOUR_MACHINE.md`](docs/WHAT_LEAVES_YOUR_MACHINE.md)). Credentials and single-use SMS OTPs are injected locally with atomic DOM origin pinning (`tiara-vault`) and **never** enter LLM prompts, MCP `stdout`, or SSE logs. Irreversible actions always halt in hardcoded **`PAUSED_FOR_HUMAN`** for explicit phone confirmation (see [`SECURITY.md`](SECURITY.md)).

---

## Concept Demo

<p align="center">
  <a href="docs/assets/opentiara-demo.mp4">
    <img src="docs/assets/opentiara-demo.webp" alt="OpenTiara Concept Demo — Real MacBook Pro + iPhone Remote Control across 4 everyday tasks: 01 Hotel Rebooking + Blind SMS OTP, 02 Home MacBook PDFs → Portal Upload, 03 Budget Sheet + Gmail Draft, 04 Live MacBook Touch Takeover" width="100%">
  </a>
</p>

<p align="center">
  <em>21-second live-app walkthrough recorded directly from the running <strong>OpenTiara Pocket Inbox &amp; Live Sidecar Studio</strong> (<strong>720p animated WebP</strong> inline preview): <strong>AI Agent MCP Wire (<code>0 B secret to LLM</code>)</strong> · <strong>MacBook Chrome Mirror</strong> · <strong>Pocket Inbox</strong> across <strong>01 Hotel Rebooking + Blind SMS OTP + 403 Block Proof</strong> and <strong>04 5-Second Live Touch Takeover</strong>.<br>
  Click the preview for crisp <strong>1080p 30 fps H.264</strong> (<a href="docs/assets/opentiara-demo.mp4"><code>16:9 widescreen</code></a>) or watch the <a href="docs/assets/opentiara-demo-9x16.mp4"><code>9:16 vertical</code></a> mobile cut.</em>
</p>

---

## Highlights

- 🌐 **Unified cross-device fabric** — Chain **live Chrome tabs**, **Desktop Computer Use** (macOS / Windows / Linux), and **Android / iOS Phone Use** inside one workflow instead of brittle single-app scripts.
- 🔐 **Blind Auth & Scoped OTP Bridge** — Reuse local Chrome profiles and OS Keychain credentials, and automatically route single-use SMS or push OTP codes from your phone straight into the waiting login form without the LLM ever seeing the secret.
- 📱 **Pocket Command Deck from anywhere** — Inspect live step timelines, screenshots, console logs, and a one-tap kill switch from your phone over **Tailscale / WireGuard** or **Cloudflare Zero Trust**—with zero open public ports.
- ✋ **Hardcoded `PAUSED_FOR_HUMAN` & instant Takeover** — Any checkout, bank transfer, outbound email/DM, deletion, OAuth grant, or Face ID / passkey prompt freezes and pushes an approval or interactive takeover card to your phone.
- 🔌 **Pluggable agent engines, zero lock-in** — Bring **`OpenClaw`**, **`browser-use`**, **Chrome DevTools MCP (`--autoConnect`)**, **Playwright MCP**, **`Agent-S`**, **`UI-TARS`**, **`Bytebot`**, **`Cua`/`Lume`**, **`DroidRun`**, or 100% local **`Ollama`** behind one declarative contract.
- 🛡️ **Local-first, sandboxable & BYOK** — Run desktop agents inside isolated Chrome profiles, Docker/VNC (`Bytebot`), or macOS VMs (`Cua` / `Lume`) with your own model keys and zero OpenTiara backend.

---

## Why OpenTiara

Real-time local copilots and open-source Computer Use engines have matured rapidly—yet the **away-from-desk control plane** remains fragmented or closed:

<table width="100%">
  <thead>
    <tr>
      <th width="15%" align="left" valign="bottom">Dimension</th>
      <th width="18%" align="center" valign="top">
        <img src="docs/assets/logos/openai-skydive.png" width="38" height="38" alt="OpenAI Skydive"><br>
        <strong>OpenAI Skydive</strong><br>
        <sub><em>ChatGPT macOS</em></sub>
      </th>
      <th width="18%" align="center" valign="top">
        <img src="docs/assets/logos/claude-color.svg" width="36" height="36" alt="Anthropic Claude"><br>
        <strong>Anthropic Cowork</strong><br>
        <sub><em>(ex-Dispatch)</em></sub>
      </th>
      <th width="24%" align="center" valign="top">
        <img src="docs/assets/logos/openclaw.png" width="22" height="22" alt="OpenClaw">&nbsp;<img src="docs/assets/logos/browser-use.png" width="22" height="22" alt="browser-use">&nbsp;<img src="docs/assets/logos/chrome.svg" width="22" height="22" alt="Chrome MCP">&nbsp;<img src="docs/assets/logos/ui-tars.png" width="22" height="22" alt="UI-TARS">&nbsp;<img src="docs/assets/logos/cua.png" width="22" height="22" alt="Cua"><br>
        <strong>Open-Source Engines</strong><br>
        <sub><code>OpenClaw</code> · <code>browser-use</code> · <code>Chrome MCP</code> · <code>UI-TARS</code> · <code>Cua</code></sub>
      </th>
      <th width="25%" align="center" valign="top">
        <img src="docs/assets/opentiara-icon.png" width="38" height="38" alt="OpenTiara"><br>
        <strong>OpenTiara</strong><br>
        <sub><em>Local-First Control Plane</em></sub>
      </th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td align="left" valign="top">🎯 <strong>Primary Role</strong></td>
      <td align="left" valign="top">Local Mac real-time voice &amp; live video copilot</td>
      <td align="left" valign="top">Cloud &amp; desktop workspace (<code>Dispatch</code> retired)</td>
      <td align="left" valign="top">Local browser / OS execution &amp; chat bot runners</td>
      <td align="left" valign="top">✅ <strong>Remote control plane, blind auth &amp; HITL hub</strong> over local engines</td>
    </tr>
    <tr>
      <td align="left" valign="top">📱 <strong>Phone → PC<br>Remote Control</strong></td>
      <td align="left" valign="top">❌ None built-in<br><sub><em>(Mac → iPhone only via iPhone Mirroring)</em></sub></td>
      <td align="left" valign="top">⚠️ QR <code>Dispatch</code> bridge retired in favor of Cowork</td>
      <td align="left" valign="top">⚠️ Text commands &amp; static screenshots via messaging bots</td>
      <td align="left" valign="top">✅ <strong>Live MacBook &amp; Chrome mirror</strong> + 1-tap Touch Takeover anywhere</td>
    </tr>
    <tr>
      <td align="left" valign="top">💻 <strong>Live Chrome,<br>Files &amp; Apps</strong></td>
      <td align="left" valign="top">✅ Real-time local Mac desktop voice/text control</td>
      <td align="left" valign="top">✅ Desktop Cowork + cloud browser</td>
      <td align="left" valign="top">✅ CDP <code>--autoConnect</code>, Playwright MCP, VLM, Docker/VM</td>
      <td align="left" valign="top">✅ <strong>Unifies all of them</strong> behind one auditable <code>opentiara/v0.1</code> spec</td>
    </tr>
    <tr>
      <td align="left" valign="top">🔐 <strong>SMS OTP &amp;<br>Blind Auth</strong></td>
      <td align="left" valign="top">❌ None</td>
      <td align="left" valign="top">❌ None</td>
      <td align="left" valign="top">⚠️ Manual entry or risky plaintext chat prompt relay</td>
      <td align="left" valign="top">✅ <strong>Deterministic Blind OTP Bridge</strong><br><sub><em>LLM &amp; logs never see codes or secrets</em></sub></td>
    </tr>
    <tr>
      <td align="left" valign="top">🛡️ <strong>Privacy, Cost<br>&amp; Safety Brake</strong></td>
      <td align="left" valign="top">Live screen streamed to OpenAI cloud · <code>Pro $100–500/mo</code></td>
      <td align="left" valign="top">Closed Anthropic cloud · vendor lock-in</td>
      <td align="left" valign="top">Local-first &amp; BYOK, but fragmented security &amp; UX</td>
      <td align="left" valign="top">✅ <strong>100% open-source · E2E Tailscale / CF Access</strong> · hardcoded <code>PAUSED_FOR_HUMAN</code></td>
    </tr>
  </tbody>
</table>

### Core Value: The Missing Control Plane, Not Another Model

- **Local execution engines already exist — remote trust and control do not.** Tools like `OpenClaw`, `browser-use`, Chrome DevTools MCP (`--autoConnect`), `UI-TARS`, `Agent-S`, and `Cua`/`Bytebot` already drive local tabs and OS windows well. OpenTiara wraps these engines cleanly instead of rebuilding yet another VLM.
- **Bridging the away-from-desk gap.** Copilot products like OpenAI `Skydive` optimize for sitting at your Mac talking at high speed (with live screen video sent to OpenAI cloud), while Anthropic recently retired `Claude Dispatch` (its dedicated phone-to-Mac QR remote bridge). OpenTiara restores true pocket-to-PC remote control in the open—pairing real-time viewport streaming with instant touch takeover over your own Tailscale or Cloudflare Zero Trust tunnel.
- **Zero-knowledge Auth & OTP + Non-overridable Human Brake.** Piping verification codes or unvalidated DOM text through general messaging bots mixes secrets with untrusted prompt input. OpenTiara isolates every read inside `<untrusted_screen_output>`, injects SMS/push OTPs directly via `tiara-vault` without exposing them to LLMs or SSE streams, and freezes irreversible actions in hardcoded `PAUSED_FOR_HUMAN`.

---

## How It Works

<p align="center">
  <img src="docs/assets/opentiara-ux-flow.png" alt="OpenTiara 4 real-life everyday tasks: 01 Hotel Rebooking & 2FA Verification, 02 Upload Desktop Documents While Out, 03 Update Budget & Draft Gmail Reply, 04 Clinic Form & Live Time-Slot Pick" width="100%">
</p>

OpenTiara separates **planning**, **blind credential/OTP injection**, **cross-device execution**, and **human approval** so your MacBook, Chrome, and phone collaborate cleanly even while you are away from your desk:

1. **`TRAVEL + BLIND SMS OTP`** — *Hotel rebooking on the move*: From your phone, ask OpenTiara to move your Kyoto reservation in your logged-in MacBook Chrome → when the site asks for 2FA, Android `NotificationListener` / iOS Shortcuts intercepts the 6-digit SMS code (`492817`), hides it from the AI prompt, and fills it directly into Chrome via `tiara-vault` → freezes in **`PAUSED_FOR_HUMAN`** until you tap **Approve** on your phone.
2. **`HOME MACBOOK PDFs → PORTAL UPLOAD`** — *Grabbing local documents while out*: At a clinic, bank, or café, OpenTiara pulls `Signed_Lease_2026.pdf` and `Paystub_March.pdf` from your home MacBook Desktop (`Finder`) and uploads them into the Chrome Resident Portal → holds before final submission until you tap **Approve & Submit**.
3. **`SPREADSHEET + GMAIL ON THE GO`** — *Editing a MacBook file and drafting email*: Updates `March_Budget.xlsx` on your MacBook (`Travel: $520 → $640`, total `$3,840`), exports `March_Budget.pdf`, and drafts the Gmail reply to Alex in Chrome with the PDF attached → freezes on the **Send** button for your one-tap approval.
4. **`LIVE MACBOOK TOUCH TAKEOVER`** — *Clinic forms & interactive picks*: Auto-fills routine fields on a bright clinic appointment form in Chrome, then expands a live interactive MacBook screen mirror on your phone when human judgment is needed—tap **Thu 10:30 AM** directly from your pocket while the MacBook cursor clicks in sync.

---

## Quickstart

Run the **zero-dependency OpenTiara `v0.4` Human Sidecar & Pocket Inbox** (Node.js 22+ only — zero `node_modules`, zero central server, zero telemetry), or install the companion **pure-Rust `tiara-rs` daemon** and **Android Companion APK**:

```bash
# 1-line Quickstart (npm / npx — zero external dependencies)
npx opentiara start --auto-connect --tunnel cloudflare

# Or plug directly into Claude Code in 1 line
claude mcp add opentiara -- npx opentiara mcp --auto-connect

# Pure-Rust daemon (Homebrew) & <100 LOC Rust guard crate (crates.io)
brew install --formula packaging/homebrew/tiara-rs.rb
cargo add tiara-guard

# Or run directly from source
git clone https://github.com/openkeep/opentiara.git && cd opentiara
npm test && npm run validate
npm start -- --auto-connect --tunnel cloudflare --imessage-otp
```

- **Prebuilt Binaries & Android APK**: Download signed/unsigned `opentiara-android-v*.apk`, static Linux `musl` & macOS `aarch64` `tiara-rs` tarballs, and SLSA provenance (`SHA256SUMS.txt`) from [GitHub Releases](https://github.com/openkeep/opentiara/releases).
- **Streamable HTTP `/mcp` (Docker / VM / Remote Agents)**: Both the Node.js Hub and Rust `tiara-rs` expose authenticated `POST /mcp` & `DELETE /mcp` (`Mcp-Session-Id`, SSE, and `tiara-e2e-v1`) alongside `stdio` MCP.
- **Cross-Platform Secret Vaults (`providers/vault-router/`)**: Unified `vault_ref` routing for **macOS Keychain**, **Bitwarden CLI (`bw://`)**, **1Password CLI (`op://`)**, **Linux Secret Service (`secret-service://`)**, and **Windows Credential Manager (`wincred://`)** — always gated behind `PAUSED_FOR_HUMAN` with 0-byte LLM leakage.
- **Drop-In Agent Integrations (`integrations/`)**: Includes a fail-closed **Claude Code `PreToolUse` safety hook** (`integrations/claude-code/`), a zero-dependency **`browser-use` Python client** (`integrations/browser-use/`), and ready-to-paste configs for Cursor, Freefall, DeskDive, OpenClaw, Playwright MCP, and Kern.
- **Zero-Flag Chrome `--autoConnect`**: Pass `--auto-connect` (or `OPENTIARA_CHROME_AUTOCONNECT=1`) to discover running local Chromium `DevToolsActivePort` sessions automatically while preserving strict loopback & atomic `location.origin` pinning.

Scan the printed terminal QR code with the **OpenTiara Android Companion (`mobile/android/`)**, **iPhone (Safari PWA)**, or **Android (Chrome PWA)** to open your encrypted **Pocket Inbox** over 5G or Wi-Fi (or run `npm start` for loopback `127.0.0.1:7742` / `--host <100.x.y.z>` with `tailscale serve` HTTPS).

### Providers & Mobile Push Channels (`v0.3`)

- **macOS `chat.db` Scoped Blind SMS OTP (`providers/otp-imessage-macos/`)**: Opt in via `--imessage-otp` or `OPENTIARA_IMESSAGE_OTP=1`. Queries `~/Library/Messages/chat.db` read-only via `/usr/bin/sqlite3 -readonly -json` **only** while an `AWAITING_OTP` challenge is active, matches origin/service tokens, and never logs or exposes raw SMS text or digits.
- **macOS Keychain Blind Fill (`providers/vault-keychain-macos/`)**: Wired automatically into `tiara_request_blind_fill` (`secretResolver`) via `/usr/bin/security -w` in ephemeral RAM, with deterministic non-macOS and missing-item handling.
- **`ntfy` Push & Remote Approval (`channels/ntfy-push/`)**: Configure `OPENTIARA_NTFY_TOPIC` (plus optional `OPENTIARA_NTFY_URL`, `OPENTIARA_NTFY_TOKEN`, `OPENTIARA_NTFY_PRIORITY`, `OPENTIARA_PUBLIC_URL`, `OPENTIARA_CALLBACK_SECRET`). Publishes UTF-8 JSON alerts with `/#ticket=<id>` deep links and HMAC-SHA256 signed Approve/Reject actions (`POST /api/channels/ntfy/action`)—zero OTPs, passwords, or `pairToken` in push payloads.
- **`Telegram` HITL Bot (`channels/telegram-hitl/`)**: Configure `OPENTIARA_TELEGRAM_BOT_TOKEN` and `OPENTIARA_TELEGRAM_CHAT_ID` (plus optional `OPENTIARA_TELEGRAM_API_URL`, `OPENTIARA_PUBLIC_URL`, `OPENTIARA_CALLBACK_SECRET`). Enforces strict `allowedChatId` isolation, `<= 64`-byte HMAC-signed `callback_data`, `/status` / `/approve` / `/reject`, and zero-leak outbound alerts.

### Android Companion APK (`mobile/android/`)

OpenTiara ships a thin Apache-2.0 Kotlin Companion (`dev.opentiara.companion`) for Android 9–16 (API 28–36) featuring:
- **QR Camera Pairing & Inline Manual Fallback** (`QrScanActivity.kt`, `MainActivity.kt`)
- **Android Keystore AES-256-GCM Token Encryption** (`OtpConfigStore.kt`, zero plaintext tokens in `SharedPreferences`)
- **`RECEIVE_SMS` + `NotificationListenerService` Blind-OTP Relay** with live permission/connection status badges and zero-leak `logcat` discipline
- **Embedded Origin-Pinned Pocket Inbox WebView & Chrome Takeover** (`PocketInboxActivity.kt`) with actionable error recovery banners
- **HTTPS Transport Guard**: Remote connections require `https://` (`tailscale serve` or `--tunnel cloudflare`), while `http://127.0.0.1:<port>` works over USB `adb reverse`.

```bash
# Test, lint, and build debug + unsigned release APKs (Java 17 + Android API 35)
./mobile/android/gradlew -p mobile/android testDebugUnitTest lintDebug assembleDebug assembleRelease --no-daemon

# Optional: run end-to-end verification against a USB Android device or emulator
node scripts/e2e-android-device.mjs
```

### Pure-Rust Daemon (`tiara-rs`)

Build and run the standalone pure-Rust daemon with a `zeroize`-backed RAM vault and a `< 100 LOC` `tiara-guard` crate:

```bash
# Enforce < 100 LOC guard invariant & run Rust tests (including zeroize memory wiping)
test "$(wc -l < tiara-rs/crates/tiara-guard/src/lib.rs)" -lt 100
cargo test --manifest-path tiara-rs/Cargo.toml

# Build optimized release binary (add --target x86_64-unknown-linux-musl on Linux for static binary)
cargo build --release --manifest-path tiara-rs/Cargo.toml

# Run Rust HTTP/SSE daemon, stdio MCP server, or guard policy check
./tiara-rs/target/release/tiara-rs serve --host 127.0.0.1 --port 7742
./tiara-rs/target/release/tiara-rs mcp --cdp-url http://127.0.0.1:9222
./tiara-rs/target/release/tiara-rs guard-check --action confirm_booking
```

### Plug Into Claude Code, Freefall, DeskDive, OpenClaw, or Cursor (1 Line)

OpenTiara exposes the 4 standard [`HHP v0.1`](docs/HHP-v0.1.md) MCP tools (`tiara_request_blind_otp`, `tiara_request_blind_fill`, `tiara_request_approval`, `tiara_request_takeover`) plus `tiara_status` over `stdio` JSON-RPC 2.0:

```bash
# Attach directly to Claude Code (shares your running Pocket Inbox automatically)
claude mcp add opentiara -- node /path/to/opentiara/src/cli.mjs mcp
```

Generic `mcp.json` entry for `Freefall`, `DeskDive`, `OpenClaw`, or `Cursor`:

```json
{
  "mcpServers": {
    "opentiara": {
      "command": "node",
      "args": ["/path/to/opentiara/src/cli.mjs", "mcp"]
    }
  }
}
```

### 60-Second Real Chrome Test (Zero Risk Sandbox)

Test real Chrome CDP **Blind OTP injection**, **5-second Live Touch Takeover**, and **`PAUSED_FOR_HUMAN`** safely on your own iPhone or Android using the built-in loopback harness:

```bash
# Terminal 1: launch the local 2FA + Takeover + Checkout sandbox (127.0.0.1:7743)
npm run harness

# Terminal 2 (macOS): open isolated Chrome with loopback CDP and visit http://127.0.0.1:7743
/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome \
  --remote-debugging-port=9222 \
  --user-data-dir="$HOME/.opentiara-chrome-profile" \
  http://127.0.0.1:7743
```

### Test the Blind SMS OTP Webhook

While a handoff or workflow is paused in `AWAITING_OTP`, inject an origin-scoped SMS code without the plaintext OTP ever entering MCP `stdout`, LLM prompts, or SSE logs:

```bash
curl -X POST http://127.0.0.1:7742/api/otp/webhook \
  -H "Authorization: Bearer <YOUR_PAIR_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"origin":"https://booking.example.com","message":"Your Kyoto Grand Hotel verification code is 492817","source":"ios_shortcut"}'
```

*(Sending a mismatched origin such as `https://evil.example.com` is blocked immediately with `403 OTP_ORIGIN_MISMATCH`, and Chrome CDP atomically re-verifies `location.origin` right before injecting.)*

---

## Supported Nodes and Engines

OpenTiara acts as the **orchestration, tunnel, and auth layer** over existing open-source and BYOK Computer Use / Phone Use runtimes:

### Execution Nodes & Pluggable Engines

| Node | Target Surface | Compatible Engines & Transports | Primary Role |
| --- | --- | --- | --- |
| **Live Browser Node** | Chrome, Brave, Edge | CDP (`--autoConnect`), Chrome DevTools MCP, Playwright MCP, `browser-use` | Authenticated web portals, multi-tab flows, DOM/AX-tree extraction |
| **Desktop Node** | macOS, Windows, Linux | `OpenClaw`, `Agent-S`, `UI-TARS`, Qwen `open-computer-use`, `Bytebot` (Docker/VNC), `Cua` / `Lume` (macOS VM) | Local files, spreadsheets, native desktop apps, isolated sandbox runs |
| **Android Node** | Physical phone / Emulator | `AccessibilityService`, Wireless ADB, `DroidRun` / `Mobile-Use`, Scoped `NotificationListener` | Mobile-only app workflows & deterministic SMS/push OTP bridging |
| **iOS Node** | iPhone / iPad | Pocket Command Deck (live timeline & HITL tap), iOS Shortcuts webhook OTP relay, App Intents, optional Mac `WebDriverAgent` bridge | Remote approvals anywhere, OTP forwarding & bridged mobile flows |

### Secure Remote Transport & Auth Layer

| Layer | Technology | Security Model |
| --- | --- | --- |
| **Mesh Tunnel *(Recommended)*** | **Tailscale / WireGuard** | Private `100.x.y.z` overlay network; zero ports exposed to the public internet; device-level ACLs |
| **Zero-Trust Web Access** | **Cloudflare Tunnel + Access** | Outbound `cloudflared` tunnel gated by SSO, Passkey, or email OTP—no VPN client required on phone |
| **Local Session & Keychain** | **Isolated Chrome Profiles + OS Keychain** | Deterministic local form autofill (`blind_auth`); raw passwords never enter LLM context |
| **Scoped OTP Bridge** | **Android Listener / iOS Shortcuts / Mac Messages** | Pattern-matched single-use codes routed exclusively to the active `awaiting_otp` origin |

---

## Architecture

<p align="center">
  <img src="docs/assets/opentiara-architecture.png" alt="OpenTiara Architecture & Zero-Knowledge Trust Boundary" width="100%">
</p>

### Live Sidecar Studio &amp; Android Companion (Real-Device Verified)

<p align="center">
  <img src="docs/assets/opentiara-desktop-studio.png" alt="OpenTiara Split-Brain Live Sidecar Studio — AI Agent MCP Wire (0 B to LLM), MacBook Chrome Viewport, and Pocket Inbox PAUSED_FOR_HUMAN" width="100%">
</p>

Verified end-to-end on physical **Samsung Galaxy `SM-S947N` (Android 17)** with real Chrome CDP, macOS Keychain, `tiara-e2e-v1` E2E encryption, and hardware-backed Android Keystore ECDSA P-256 (`hw=true`) approval signing:

<table width="100%">
  <tr>
    <td width="33%" align="center" valign="top">
      <img src="docs/assets/android-companion-approval.png" alt="OpenTiara Android Companion — Native PAUSED_FOR_HUMAN Approval Card" width="100%"><br>
      <sub><strong>1-Tap Hardware-Signed Approval</strong><br>Floating header · segmented track · <code>PAUSED_FOR_HUMAN</code></sub>
    </td>
    <td width="33%" align="center" valign="top">
      <img src="docs/assets/android-companion-takeover.png" alt="OpenTiara Pocket Inbox — 5s Live Chrome Touch Takeover" width="100%"><br>
      <sub><strong>5-Second Live Chrome Takeover</strong><br>Blind Vault + Blind OTP verified · live DOM touch mirror</sub>
    </td>
    <td width="33%" align="center" valign="top">
      <img src="docs/assets/android-companion-pair-shield.png" alt="OpenTiara Android Companion — Pair & Shield" width="100%"><br>
      <sub><strong>Pair &amp; Zero-Trust Shield</strong><br>QR pairing · Keystore AES-256-GCM · Blind-OTP shield</sub>
    </td>
  </tr>
</table>

### Defense-in-Depth Security Architecture ([`HHP v1.0`](spec/HHP-1.0.md))

| Layer | Implementation | Guarantee |
| :--- | :--- | :--- |
| **App-Layer E2E (`tiara-e2e-v1`)** | `src/crypto/e2e.mjs` · `tiara-rs/src/crypto.rs` · `TiaraE2eCrypto.kt` | Ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM + AAD + anti-replay; 0 plaintext bytes even across Cloudflare Edge |
| **Blind CDP Firewall (`tiara-cdp-proxy`)** | `src/nodes/cdp-proxy.mjs` (`--cdp-proxy-port`) | Blocks agent `Runtime.evaluate` secret reads, `Network.getCookies`, `Fetch.enable`, and `Debugger.*` (`-32003`) |
| **Hardware-Signed Approvals (`HHP-APPROVE-V1`)** | `src/crypto/device-signing.mjs` · `DeviceApprovalSigner.kt` | Android Keystore StrongBox/TEE ECDSA P-256 signatures over single-use `approvalNonce` |
| **Hardened `< 100 LOC` Guard & Fuzzing** | `tiara-rs/crates/tiara-guard/` · `tests/adversarial-guard.test.mjs` | Unicode NFKC, zero-width/bidi & homoglyph defense + 10k-iter property fuzzing + `cargo-fuzz` |
| **OS Sandboxing & SLSA CI** | `security/sandbox/` · `.github/workflows/security.yml` | macOS Seatbelt + Linux `systemd` firewall + `cargo-deny` + `cargo-audit` + SLSA provenance |
| **Cross-Runtime Conformance** | `spec/HHP-1.0.md` · `scripts/hhp-conformance.mjs` | Identical black-box HHP v1.0 verification against both Node.js Hub and Rust `tiara-rs` in CI |

<details>
<summary>View text Mermaid diagram</summary>

```mermaid
flowchart TD
    Phone["Pocket Command Deck (iOS / Android / Web)"] <-->|"E2E Encrypted (Tailscale / WireGuard / CF Access)"| Tunnel["Layer 1: tiara-tunnel (Zero Public Ports)"]
    Tunnel <--> Core["Layer 2: tiara-core (Cross-Device Orchestrator & BYOK / Ollama Planner)"]
    Core <--> Guard["Layer 5: tiara-guard (PAUSED_FOR_HUMAN & untrusted_screen_output Firewall)"]
    Core <--> Vault["Layer 3: tiara-vault (Blind Auth, Chrome Profile & Scoped OTP Broker)"]
    Guard --> Nodes["Layer 4: tiara-nodes (Pluggable Drivers)"]
    Vault -.->|"Blind Autofill / Scoped OTP (Never Sent to LLM)"| Nodes
    Nodes --> Browser["Live Browser Node (CDP / browser-use / MCP)"]
    Nodes --> Desktop["Desktop Node (Agent-S / UI-TARS / Bytebot / Cua VM)"]
    Nodes --> Mobile["Phone Nodes (Android A11y / DroidRun / iOS Shortcuts & WDA)"]
```

</details>

OpenTiara enforces five architectural boundaries from day one:

- **Layer 1 · `tiara-tunnel` (Encrypted Remote Control Plane)** — Exposes timeline streams, pause/resume controls, and kill switches exclusively over WireGuard/Tailscale mesh peers or Zero-Trust authenticated tunnels.
- **Layer 2 · `tiara-core` (Cross-Device Workflow Orchestrator)** — Coordinates multi-device DAG steps across PC, browser, and phone nodes using your BYOK planner (Anthropic, OpenAI, Gemini, OpenRouter) or local **Ollama**.
- **Layer 3 · `tiara-vault` (Blind Auth & Scoped OTP Broker)** — Maps login prompts to local OS Keychain entries, isolated Chrome profiles, and scoped single-use OTP events without leaking secrets into model prompts or logs.
- **Layer 4 · `tiara-nodes` (Pluggable Execution Drivers)** — Speaks standard protocols (CDP, MCP, OS Accessibility trees, VNC/VM, ADB, `WebDriverAgent`) so you can swap Computer Use or Phone Use backends freely.
- **Layer 5 · `tiara-guard` (`PAUSED_FOR_HUMAN` Firewall)** — Sanitizes all DOM, accessibility, OCR, and notification text inside `<untrusted_screen_output>` tags and hard-stops irreversible actions for human approval or live takeover.

### Declarative Workflow Spec

OpenTiara workflows (`opentiara/v0.1`) declare execution nodes, blind auth/OTP bindings, and non-overridable human checkpoints in one auditable YAML file:

```yaml
api_version: "opentiara/v0.1"
kind: "CrossDeviceWorkflow"
metadata:
  id: "monthly-vendor-expense-sync"
  name: "Vendor Portal Invoice Sync & Approval"
remote_control:
  transport: "tailscale" # tailscale | wireguard | cloudflare_access
  stream_screenshots: true
  pocket_notifications: true
nodes:
  browser:
    engine: "chrome_cdp" # chrome_cdp | browser_use | mcp
    profile: "work-automation-isolated"
  desktop:
    engine: "agent_s" # agent_s | ui_tars | bytebot_docker | cua_vm
    sandbox: "workspace_scoped"
  mobile_otp:
    source: "android_notification_otp" # android_notification_otp | ios_shortcut_webhook | mac_messages
auth_bridge:
  credential_store: "os_keychain"
  blind_otp: true
  expose_secrets_to_llm: false
  otp_origin_allowlist: ["https://portal.vendor.example"]
hitl_guard:
  enforce_core_hitl: true
  pause_state: "PAUSED_FOR_HUMAN"
  blocked_action_patterns:
    - "(?i)\\b(pay|wire|transfer|checkout|delete|submit_final|grant_oauth)\\b"
```

---

## Roadmap & Issue Tracking (GitHub-First)

OpenTiara manages active milestones, feature proposals, and contributor tasks directly on **GitHub** so external developers can track progress and claim work cleanly:

- **Milestones**: [View all GitHub Milestones](https://github.com/openkeep/opentiara/milestones)
  - **`v0.1` · Local MVP & Spec** — *Shipped*
  - **`v0.2` · Human Sidecar MCP + 5G Pocket Inbox** — *Shipped*
  - **`v0.3` · Real Providers, Alert Channels, `tiara-rs` & Android Companion** — *Shipped*
  - **`v0.4` · Portability, Cross-Platform Vaults, Drop-in Integrations & Distribution** — *Shipped*
  - **`v0.5` · Native OS Capture, iOS Companion & Multi-Device Mesh** — [Active Milestone](https://github.com/openkeep/opentiara/milestones)
- **Jump In by Track**:
  - [`good first issue`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) · [`help wanted`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22)
  - [`track:provider`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22track%3Aprovider%22) · [`track:channel`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22track%3Achannel%22) · [`track:integration`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22track%3Aintegration%22) · [`track:distribution`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22track%3Adistribution%22) · [`track:core-rust`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22track%3Acore-rust%22) · [`track:mobile-android`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22track%3Amobile-android%22) · [`track:mobile-ios`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22track%3Amobile-ios%22) · [`security`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22security%22)

---

## Contributing

OpenTiara is built so external developers can ship focused PRs in under an hour across 3 extension tracks (`providers/`, `channels/`, `integrations/`, plus `mobile/android/`). Read [`CONTRIBUTING.md`](CONTRIBUTING.md), [`docs/HHP-v0.1.md`](docs/HHP-v0.1.md), and [`docs/WHAT_LEAVES_YOUR_MACHINE.md`](docs/WHAT_LEAVES_YOUR_MACHINE.md), then pick any [`good first issue`](https://github.com/openkeep/opentiara/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) that preserves [`SECURITY.md`](SECURITY.md).

---

## Security and Licensing

- **License**: All source code, specifications, tooling, and documentation in this repository are licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)).
- **Vulnerability Disclosure**: Do **not** file public issues for security bugs—report privately via [GitHub Security Advisories](https://github.com/openkeep/opentiara/security/advisories/new) ([`SECURITY.md`](SECURITY.md)).
- **Trademarks & Non-Affiliation**: Independent community open-source project; not affiliated with Anthropic, OpenAI, Google, Apple, Meta, Tailscale, Cloudflare, ByteDance, OpenClaw, Browser Use, Simular, Bytebot, Cua, DroidRun, or Minitap. All product names and trademarks belong to their respective owners.
