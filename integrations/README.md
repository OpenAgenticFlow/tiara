# OpenTiara Agent Integrations (`HHP v1.0`)

OpenTiara plugs into Computer-Use, Browser, and Coding Agents via **MCP `stdio`**, **Authenticated Streamable HTTP (`/mcp`)**, or **HHP v1.0 HTTP (`POST /api/handoffs`)** (see [`spec/HHP-1.0.md`](../spec/HHP-1.0.md)). Hook support, events, and gaps across the 9 coding agents are in [`docs/compatibility.md`](../docs/compatibility.md).

---

## Primary Supported Engines (3)

| Engine | Recommended Transport | Quick Setup |
| :--- | :--- | :--- |
| **Claude Code** | MCP `stdio` + fail-closed `PreToolUse` Hook | `claude mcp add opentiara -- npx -y opentiara mcp --auto-connect` · [`integrations/claude-code/`](claude-code/README.md) |
| **`browser-use` (Python)** | Zero-dep Python 3 Client + Blind CDP Proxy (`--cdp-proxy-port 9223`) | [`integrations/browser-use/`](browser-use/README.md) |
| **Playwright MCP** | Side-by-side MCP `stdio` sharing isolated local Chrome CDP | [`integrations/playwright-mcp/`](playwright-mcp/README.md) |

---

## Also Compatible With

Any MCP or HTTP agent speaks the same 5 standard **`HHP v1.0`** tools (`tiara_request_blind_otp`, `tiara_request_blind_fill`, `tiara_request_approval`, `tiara_request_takeover`, `tiara_status`):

| Agent / Runtime | Transport | Entrypoint |
| :--- | :--- | :--- |
| **Cursor / Windsurf / VS Code / Claude Desktop / Codex CLI / Cline / Gemini CLI** | MCP `stdio` | Run `npx -y opentiara connect --all` (auto-configures all 9 detected clients) · [`integrations/cursor/`](cursor/README.md) |
| **Docker / Bytebot / Cua / n8n** | Streamable HTTP (`POST /mcp`) | `http://host.docker.internal:7742/mcp` with `Authorization: Bearer <token>` (see [`spec/HHP-1.0.md`](../spec/HHP-1.0.md)) |
| **OpenClaw / Freefall / DeskDive / Kern** | MCP `stdio` or Streamable HTTP `/mcp` | `npx -y opentiara mcp --auto-connect` |
