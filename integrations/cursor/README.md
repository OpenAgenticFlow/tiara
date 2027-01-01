# OpenTiara × Cursor

Connect **Cursor** to OpenTiara MCP (`HHP v1.0`) so Cursor's agent pauses for **Passkeys, Cloudflare Turnstile, blind SMS/TOTP 2FA, and irreversible approvals** — on blind paths the secret is injected into the page rather than returned to Cursor's context.

## 1. One-Command Auto-Configuration

```bash
npx -y opentiara connect cursor
```

This safely updates `~/.cursor/mcp.json` (creating a `.bak` backup first) without clobbering existing MCP servers.

## 2. Manual `.cursor/mcp.json` (with Blind CDP Proxy Isolation)

Copy [`mcp.example.json`](mcp.example.json) into `~/.cursor/mcp.json` (or `.cursor/mcp.json` in your workspace) to pair OpenTiara with Playwright MCP behind OpenTiara's loopback **Blind CDP Proxy** (`127.0.0.1:9223`):

```json
{
  "mcpServers": {
    "opentiara": {
      "command": "npx",
      "args": ["-y", "opentiara", "mcp", "--auto-connect", "--cdp-proxy-port", "9223"]
    },
    "playwright": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@latest", "--cdp-endpoint", "http://127.0.0.1:9223"]
    }
  }
}
```

## 3. Test Live in 10 Seconds

```bash
# Launch the local 2FA / Passkey / Turnstile sandbox in an isolated loopback Chrome
npx -y opentiara harness --launch-chrome

# Verify the synthetic canary end-to-end across MCP, HTTP, SSE & audit log
npx -y opentiara doctor --leak-check
```
