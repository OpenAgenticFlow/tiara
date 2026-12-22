# How OpenTiara Compares & Compatible Engines

OpenTiara is **not** another model or computer-use runtime — it is the **open-source remote control plane, blind auth bridge, and hardcoded human safety brake (`HHP v1.0`)** that sits cleanly beside your favorite agent.

---

## Landscape Comparison

<table width="100%">
  <thead>
    <tr>
      <th width="15%" align="left" valign="bottom">Dimension</th>
      <th width="18%" align="center" valign="top">
        <img src="assets/logos/openai-skydive.png" width="38" height="38" alt="OpenAI Skydive"><br>
        <strong>OpenAI Skydive</strong><br>
        <sub><em>ChatGPT macOS</em></sub>
      </th>
      <th width="18%" align="center" valign="top">
        <img src="assets/logos/claude-color.svg" width="36" height="36" alt="Anthropic Claude"><br>
        <strong>Anthropic Cowork</strong><br>
        <sub><em>(ex-Dispatch)</em></sub>
      </th>
      <th width="24%" align="center" valign="top">
        <img src="assets/logos/openclaw.png" width="22" height="22" alt="OpenClaw">&nbsp;<img src="assets/logos/browser-use.png" width="22" height="22" alt="browser-use">&nbsp;<img src="assets/logos/chrome.svg" width="22" height="22" alt="Chrome MCP">&nbsp;<img src="assets/logos/ui-tars.png" width="22" height="22" alt="UI-TARS">&nbsp;<img src="assets/logos/cua.png" width="22" height="22" alt="Cua"><br>
        <strong>Open-Source Engines</strong><br>
        <sub><code>OpenClaw</code> · <code>browser-use</code> · <code>Chrome MCP</code> · <code>UI-TARS</code> · <code>Cua</code></sub>
      </th>
      <th width="25%" align="center" valign="top">
        <img src="assets/opentiara-icon.png" width="38" height="38" alt="OpenTiara"><br>
        <strong>OpenTiara</strong><br>
        <sub><em>Local-First Control Plane</em></sub>
      </th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td align="left" valign="top"><strong>Primary Role</strong></td>
      <td align="left" valign="top">Local Mac real-time voice &amp; live video copilot</td>
      <td align="left" valign="top">Cloud &amp; desktop workspace (<code>Dispatch</code> retired)</td>
      <td align="left" valign="top">Local browser / OS execution &amp; chat bot runners</td>
      <td align="left" valign="top"><strong>Remote control plane, blind auth &amp; HITL hub</strong> over local engines</td>
    </tr>
    <tr>
      <td align="left" valign="top"><strong>Phone → PC Remote Control</strong></td>
      <td align="left" valign="top">None built-in</td>
      <td align="left" valign="top">QR <code>Dispatch</code> bridge retired in favor of Cowork</td>
      <td align="left" valign="top">Text commands &amp; static screenshots via messaging bots</td>
      <td align="left" valign="top"><strong>Live Chrome mirror + 5s Touch Takeover</strong> in phone browser PWA</td>
    </tr>
    <tr>
      <td align="left" valign="top"><strong>Passkeys, Turnstile &amp; 2FA</strong></td>
      <td align="left" valign="top">Manual at desk</td>
      <td align="left" valign="top">Cloud browser only</td>
      <td align="left" valign="top">Manual or fragile prompt relay</td>
      <td align="left" valign="top"><strong>Local Chrome session reuse + 5s Touch Takeover + Blind OTP</strong></td>
    </tr>
    <tr>
      <td align="left" valign="top"><strong>Privacy &amp; Safety Brake</strong></td>
      <td align="left" valign="top">Live screen streamed to OpenAI cloud</td>
      <td align="left" valign="top">Closed Anthropic cloud · vendor lock-in</td>
      <td align="left" valign="top">Local-first &amp; BYOK, fragmented security</td>
      <td align="left" valign="top"><strong>100% open-source · <code>tiara-e2e-v1</code> · hardcoded <code>PAUSED_FOR_HUMAN</code></strong></td>
    </tr>
  </tbody>
</table>

---

## Core Supported & Compatible Engines

### Primary Target Engines (First-Class Guides & Tests)
1. **[`Claude Code`](../integrations/claude-code/README.md)** — `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect` + fail-closed `PreToolUse` safety hook.
2. **[`browser-use`](../integrations/browser-use/README.md)** — Zero-dependency Python 3 client (`opentiara_client.py`) + `tiara-cdp-proxy` blind CDP firewall.
3. **[`Playwright MCP`](../integrations/playwright-mcp/README.md)** — Side-by-side `mcp.json` sharing one isolated local Chrome profile.

### Also Compatible With (via `HHP v1.0` MCP `stdio` or Streamable HTTP `/mcp`)

| Node | Compatible Engines & Transports | Primary Role |
| :--- | :--- | :--- |
| **Coding & IDE Agents** | `Cursor`, `Windsurf`, `Codex`, `OpenClaw`, `Freefall`, `DeskDive`, `Kern` | MCP `stdio` or Streamable HTTP `/mcp` human approval & auth handoff |
| **Desktop & VM Sandboxes** | `Agent-S`, `UI-TARS`, `Bytebot` (Docker/VNC), `Cua` / `Lume` (macOS VM), `n8n` | Authenticated `POST /mcp` over `host.docker.internal:7742/mcp` |
| **Local Models (BYOK)** | `Ollama`, `Anthropic`, `OpenAI`, `Gemini`, `OpenRouter` | Zero lock-in — OpenTiara never requires a specific LLM vendor |
| **Mobile Nodes** | Phone Browser PWA (iOS/Android), `ntfy`, `Telegram`, optional Android APK, `DroidRun` | Zero-install remote approval, Live Touch Takeover, and scoped OTP relay |
