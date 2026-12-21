# OpenTiara Agent Integrations

OpenTiara plugs into any Computer-Use, Browser, or Coding Agent via **MCP stdio**, **Authenticated Streamable HTTP (`/mcp`)**, or **HHP v1.0 HTTP (`POST /api/handoffs`)**:

| Agent / Framework | Recommended Transport | Guide / Entrypoint |
| :--- | :--- | :--- |
| **Claude Code** | MCP stdio + `PreToolUse` Hook | `claude mcp add opentiara -- npx opentiara mcp` · [`integrations/claude-code/`](claude-code/README.md) |
| **`browser-use` (Python)** | Python Client + Blind CDP Proxy (`--cdp-proxy-port 9223`) | [`integrations/browser-use/`](browser-use/README.md) |
| **Cursor / Windsurf** | MCP stdio | `{"mcpServers":{"opentiara":{"command":"npx","args":["opentiara","mcp"]}}}` |
| **Docker / Bytebot / Cua / n8n** | Streamable HTTP (`POST /mcp`) | `http://host.docker.internal:7742/mcp` with `Authorization: Bearer <token>` (see [`docs/HHP-v0.1.md`](../docs/HHP-v0.1.md)) |
| **Freefall / DeskDive / OpenClaw / Kern / Playwright MCP** | MCP stdio or Streamable HTTP `/mcp` | Standard 5 HHP tools (`tiara_request_blind_otp`, `tiara_request_blind_fill`, `tiara_request_approval`, `tiara_request_takeover`, `tiara_status`) |
