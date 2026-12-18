# OpenTiara — Securely automate your PC, Chrome & Phone from anywhere

<p align="center">
  <img src="docs/assets/opentiara-hero-banner.png" alt="OpenTiara — Control your PC, Chrome & Phone securely from anywhere" width="100%">
</p>

<p align="center">
  <a href="#quickstart"><img src="https://img.shields.io/badge/status-v0.1%20MVP%20%C2%B7%20runnable-0EA5E9?style=flat-square" alt="Status: v0.1 MVP runnable"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2563EB?style=flat-square" alt="License: Apache-2.0"></a>
  <a href="#declarative-workflow-spec"><img src="https://img.shields.io/badge/spec-opentiara%2Fv0.1-8B5CF6?style=flat-square" alt="Spec opentiara/v0.1"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-local--first%20%7C%20blind%20auth%20%7C%20zero%20telemetry-059669?style=flat-square" alt="Local-First | Blind Auth | Zero Telemetry"></a>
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

Real-world workflows never stay inside a single browser tab. Your work lives across **logged-in Chrome profiles**, **local desktop files and apps**, and **SMS/push 2FA codes or mobile-only apps on your phone**. Cloud browser agents stall the moment they hit corporate SSO, local files, or phone OTPs; local Chrome extensions keep you chained to your desk and drop the ball the second a task steps outside the browser.

**OpenTiara** is a **local-first, cross-device automation and remote command hub** (the desktop-and-mobile execution companion to [**OpenCrown**](https://github.com/opencrown/opencrown)). It wraps best-in-class Computer Use, live browser CDP, and Phone Use engines on hardware you own, bridges authentication and SMS/push OTPs **blindly without ever exposing secrets to an LLM**, and lets you watch live timelines, steer execution, and tap-approve sensitive actions from your phone anywhere over **WireGuard / Tailscale** or **Zero-Trust encrypted tunnels**.

> [!IMPORTANT]
> **Zero-Trust Auth & Human-in-the-Loop Boundary**
>
> OpenTiara never stores passwords in a central cloud and never streams raw credentials or SMS messages into LLM prompts. Credentials and single-use OTPs are injected locally by a deterministic broker (`tiara-vault`), remote control runs strictly over E2E-encrypted tunnels (`tiara-tunnel`), and every payment, transfer, account change, external send, or biometric check halts in hardcoded **`PAUSED_FOR_HUMAN`** for an explicit phone tap or live takeover (see [`SECURITY.md`](SECURITY.md)).

---

## Concept Demo

<p align="center">
  <a href="docs/assets/opentiara-demo.mp4">
    <img src="docs/assets/opentiara-demo.webp" alt="OpenTiara Concept Demo — Real MacBook Pro + iPhone Remote Control across 4 everyday tasks: 01 Hotel Rebooking + Blind SMS OTP, 02 Home MacBook PDFs → Portal Upload, 03 Budget Sheet + Gmail Draft, 04 Live MacBook Touch Takeover" width="100%">
  </a>
</p>

<p align="center">
  <em>28-second cross-device concept demo (<strong>1080p 24 fps TrueColor</strong> inline preview) showing a real <strong>MacBook Pro</strong> (light-mode macOS Finder, Spreadsheet, Calendar &amp; Chrome) securely controlled from your <strong>iPhone</strong> across 4 everyday tasks: <strong>01 Hotel Rebooking + Blind SMS OTP</strong> · <strong>02 Home MacBook PDFs → Portal Upload</strong> · <strong>03 Budget Sheet + Gmail Draft</strong> · <strong>04 Live MacBook Touch Takeover</strong>.<br>
  Click the preview for full <strong>1440p QHD 30 fps H.264</strong> (<a href="docs/assets/opentiara-demo.mp4"><code>16:9 widescreen</code></a>) or watch the <a href="docs/assets/opentiara-demo-9x16.mp4"><code>9:16 vertical</code></a> QHD cut.</em>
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
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logos/openai-dark.svg">
          <img src="docs/assets/logos/openai-light.svg" width="36" height="36" alt="OpenAI">
        </picture><br>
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
        <img src="docs/assets/opentiara-icon.png" width="36" height="36" alt="OpenTiara"><br>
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

Run the **zero-dependency OpenTiara `v0.1` local MVP** (Node.js 22+ only — zero `node_modules`, zero central server, zero telemetry):

```bash
git clone https://github.com/opencrown/opentiara.git
cd opentiara

# 1. Run security invariant, blind OTP vault, and E2E tunnel tests
npm test

# 2. Validate workflows/*.yaml against SECURITY.md invariants
npm run validate

# 3. Start the local Hub + Pocket Command Deck (bound strictly to 127.0.0.1:7742)
npm start
```

### Open the Pocket Command Deck From Your Phone (Zero Public Ports)

- **Via Tailscale / WireGuard mesh**: pass your `100.x.y.z` Tailscale IP cleanly (`tiara-tunnel` refuses public `0.0.0.0` binds):
  ```bash
  npm start -- --host 100.x.y.z --port 7742
  ```
- **Via Cloudflare Zero Trust Tunnel**: keep OpenTiara on loopback and expose an authenticated outbound tunnel:
  ```bash
  cloudflared tunnel --url http://127.0.0.1:7742
  ```

Open the printed `?pair=<token>` URL on your phone to pair immediately, watch the live MacBook / Chrome mirror over SSE, trigger any of the 4 workflows in [`workflows/`](workflows/), tap directly during `TAKEOVER`, and approve/reject `PAUSED_FOR_HUMAN` gates.

### Attach Live Local Chrome (Optional — Simulator Works Out of the Box)

If Chrome is not launched with remote debugging, OpenTiara runs cleanly in deterministic simulator mode. To drive live logged-in tabs over loopback Chrome DevTools Protocol (CDP):

```bash
# macOS: launch Chrome with an isolated automation profile (loopback CDP only)
/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome \
  --remote-debugging-port=9222 \
  --user-data-dir="$HOME/.opentiara-chrome-profile"

# Inspect discoverable Chrome tabs from OpenTiara
npm run cdp-tabs
```

### Test the Blind SMS OTP Webhook

While a run is paused in `AWAITING_OTP` (for example, Workflow `01 · Hotel Rebooking + Blind SMS OTP`), inject an origin-scoped SMS code without the plaintext OTP ever entering timeline state, LLM prompts, or SSE logs:

```bash
curl -X POST http://127.0.0.1:7742/api/otp/webhook \
  -H "Authorization: Bearer <YOUR_PAIR_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"origin":"https://booking.example.com","message":"Your Kyoto Grand Hotel verification code is 492817","source":"ios_shortcut"}'
```

*(Sending a mismatched origin such as `https://evil.example.com` is blocked immediately with `403 OTP_ORIGIN_MISMATCH`.)*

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

## Roadmap

| Milestone | Scope & Deliverables | Status |
| --- | --- | --- |
| **`v0.1` · Local MVP & Spec** | Threat model (`SECURITY.md`), zero-dependency 5-layer runtime (`src/`), `opentiara/v0.1` workflows (`workflows/`), Blind OTP Vault, Chrome CDP + Simulator, `PAUSED_FOR_HUMAN` firewall, and Pocket Command Deck UI | **Shipped (Local MVP)** |
| **`v0.2` · OpenClaw / `browser-use` Drivers + Android OTP** | Native `OpenClaw` / `browser-use` / Chrome MCP `--autoConnect` external node adapters, Tailscale native ACL discovery, and Android `NotificationListener` companion | **Next** |
| **`v0.3` · Desktop Sandboxes + iOS Bridge** | `Bytebot` Docker & `Cua`/`Lume` macOS VM desktop runners (`Agent-S` / `UI-TARS`), Cloudflare Zero Trust mode, and iOS Shortcuts OTP + Takeover handoff | Planned |
| **`v0.4` · Full Phone Use & Recipe Hub** | End-to-end `DroidRun` / `Mobile-Use` / optional `WebDriverAgent` mobile execution and shareable community workflow recipes | Planned |

---

## Ecosystem

OpenTiara lives alongside its sibling project in [`github.com/opencrown`](https://github.com/opencrown):

| Project | Focus | Relationship |
| --- | --- | --- |
| [**OpenCrown**](https://github.com/opencrown/opencrown) | On-device mobile council orchestrating Personal AI Agents already on your phone (`DELEGATE` / `RACE` / `CHAIN`) | **Brain / Council** for Personal AI Agents |
| **OpenTiara** | Cross-device PC, Chrome & Phone automation hub with blind Auth/OTP bridging and secure remote control | **Hands / Command Hub** across your PC, Browser & Phone |

---

## Contributing

OpenTiara is in active early design (`v0.1`). Contributions that preserve the five security invariants in [`SECURITY.md`](SECURITY.md) are warmly welcomed:

- **Architecture & Spec RFCs**: Propose schema improvements for `opentiara/v0.1`, threat-model edge cases, or pocket HITL UX flows.
- **Node Drivers**: Adapters for `browser-use`, Chrome DevTools MCP, `Agent-S`, `UI-TARS`, `Bytebot`, `Cua`, `DroidRun`, or `Mobile-Use`.
- **Blind Auth & OTP Bridges**: Scoped, non-LLM extractors for OS Keychains, Android `NotificationListener`, iOS Shortcuts, and macOS Messages.
- **Sandbox Profiles**: Hardened Docker/VNC and macOS/Linux VM templates for zero-blast-radius Desktop Computer Use.

---

## Security and Licensing

- **License**: All source code, specifications, tooling, and documentation in this repository are licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)).
- **Vulnerability Disclosure**: Do **not** file public issues for security bugs—report privately via [GitHub Security Advisories](https://github.com/opencrown/opentiara/security/advisories/new) ([`SECURITY.md`](SECURITY.md)).
- **Trademarks & Non-Affiliation**: Independent community open-source project; not affiliated with Anthropic, OpenAI, Google, Apple, Meta, Tailscale, Cloudflare, ByteDance, OpenClaw, Browser Use, Simular, Bytebot, Cua, DroidRun, or Minitap. All product names and trademarks belong to their respective owners.
