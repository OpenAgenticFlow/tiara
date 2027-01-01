# OpenTiara × Playwright MCP

Run **Playwright MCP** and **OpenTiara MCP (`HHP v1.0`)** side-by-side against the same isolated local Chrome profile (`--launch-chrome` / `--auto-connect`). Playwright handles the 90% routine DOM steps; OpenTiara wakes your phone browser PWA only for **Passkeys, Cloudflare Turnstile, App-Push / SMS 2FA, and irreversible `PAUSED_FOR_HUMAN` approvals**.

## 1. Launch Isolated Loopback Chrome + Pocket Inbox

```bash
npx -y opentiara start --launch-chrome --tunnel cloudflare
```

## 2. Add Both Servers to `mcp.json` (Zero-Trust Blind CDP Proxy)

Copy [`mcp.example.json`](mcp.example.json) into your IDE/agent `mcp.json` so Playwright connects through OpenTiara's loopback **Blind CDP Proxy** (`127.0.0.1:9223`):

```json
{
  "mcpServers": {
    "playwright": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@latest", "--cdp-endpoint", "http://127.0.0.1:9223"]
    },
    "opentiara": {
      "command": "npx",
      "args": ["-y", "opentiara", "mcp", "--auto-connect", "--cdp-proxy-port", "9223"]
    }
  }
}
```

## 2b. Hard Interception Mode (`opentiara proxy`, Recommended for Checkout / Admin Flows)

Auto-configure both OpenTiara MCP (`--cdp-proxy-port 9223`) and Playwright MCP wrapped by `opentiara proxy` in one command:

```bash
npx -y opentiara connect cursor --proxy playwright
# Or Claude Code / VS Code / all detected agents:
npx -y opentiara connect claude-code --proxy playwright
npx -y opentiara connect --list-presets
```

Or add manually to `mcp.json` so destructive/critical browser tool calls (`browser_click`, `browser_submit`, `browser_evaluate`, etc.) are hard-intercepted at the protocol layer — even if a prompt-injected model tries to skip `tiara_request_approval`:

```json
{
  "mcpServers": {
    "playwright": {
      "command": "npx",
      "args": [
        "-y",
        "opentiara",
        "proxy",
        "--",
        "npx",
        "-y",
        "@playwright/mcp@latest",
        "--cdp-endpoint",
        "http://127.0.0.1:9223"
      ]
    }
  }
}
```

## 3. Run the Synthetic Canary E2E Demo Script

```bash
# Instant zero-config self-test (mock CDP + OpenTiara Hub + Blind CDP Proxy + synthetic OTP canary check)
node integrations/playwright-mcp/demo-playwright-opentiara.mjs --self-test

# Or run live against `npx -y opentiara harness --launch-chrome` + `opentiara start --cdp-proxy-port 9223`
node integrations/playwright-mcp/demo-playwright-opentiara.mjs
```

> [!TIP]
> Pointing Playwright's `--cdp-endpoint` to `http://127.0.0.1:9223` blocks `Network.getCookies`, `Storage.*`, and `document.cookie` / password `.value` reads (`-32003 TIARA_BLIND_CDP_BLOCKED`) while letting routine DOM navigation work uninterrupted.
