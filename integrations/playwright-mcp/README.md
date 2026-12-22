# OpenTiara × Playwright MCP

Run **Playwright MCP** and **OpenTiara MCP (`HHP v1.0`)** side-by-side against the same isolated local Chrome profile (`--launch-chrome` / `--auto-connect`). Playwright handles the 90% routine DOM steps; OpenTiara wakes your phone browser PWA only for **Passkeys, Cloudflare Turnstile, App-Push / SMS 2FA, and irreversible `PAUSED_FOR_HUMAN` approvals**.

## 1. Launch Isolated Loopback Chrome + Pocket Inbox

```bash
npx -y opentiara start --launch-chrome --tunnel cloudflare
```

## 2. Add Both Servers to `mcp.json`

```json
{
  "mcpServers": {
    "playwright": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@latest", "--cdp-endpoint", "http://127.0.0.1:9222"]
    },
    "opentiara": {
      "command": "npx",
      "args": ["-y", "opentiara", "mcp", "--auto-connect"]
    }
  }
}
```

> [!TIP]
> For maximum zero-trust isolation (preventing Playwright from reading `document.cookie` or `.value` of blind-filled inputs), start OpenTiara with `--cdp-proxy-port 9223` and point `--cdp-endpoint` to `http://127.0.0.1:9223`.
