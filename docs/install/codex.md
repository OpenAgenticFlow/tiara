[← Back to README](../../README.md) · [⚡ Interactive installer ↗](../install.html)

<table align="center">
<tr>
<td align="center"><a href="claude-code.md"><img src="../assets/agents/claude-code.svg" width="22" height="22" alt=""><br><sub><b>Claude Code</b></sub></a></td>
<td align="center"><a href="antigravity.md"><img src="../assets/agents/antigravity.svg" width="22" height="22" alt=""><br><sub><b>Antigravity</b></sub></a></td>
<td align="center"><a href="codex.md"><img src="../assets/agents/codex.svg" width="22" height="22" alt=""><br><sub><b>▸ Codex</b></sub></a></td>
<td align="center"><a href="gemini-cli.md"><img src="../assets/agents/gemini-cli.svg" width="22" height="22" alt=""><br><sub><b>Gemini CLI</b></sub></a></td>
<td align="center"><a href="cursor.md"><img src="../assets/agents/cursor.svg" width="22" height="22" alt=""><br><sub><b>Cursor</b></sub></a></td>
<td align="center"><a href="windsurf.md"><img src="../assets/agents/windsurf.svg" width="22" height="22" alt=""><br><sub><b>Windsurf</b></sub></a></td>
<td align="center"><a href="github-copilot.md"><img src="../assets/agents/github-copilot.svg" width="22" height="22" alt=""><br><sub><b>Copilot</b></sub></a></td>
<td align="center"><a href="cline.md"><img src="../assets/agents/cline.svg" width="22" height="22" alt=""><br><sub><b>Cline</b></sub></a></td>
<td align="center"><a href="openclaw.md"><img src="../assets/agents/openclaw.svg" width="22" height="22" alt=""><br><sub><b>OpenClaw</b></sub></a></td>
</tr>
</table>

---

## Install OpenTiara for OpenAI Codex CLI

<img src="../assets/agents/codex.svg" width="40" height="40" align="absmiddle" alt=""> OpenTiara writes the Codex `PreToolUse` hook to `~/.codex/hooks.json` and the MCP entry to `~/.codex/config.toml` under `[mcp_servers.opentiara]`.

### 1 · Paste this into Codex

```text
Read https://raw.githubusercontent.com/OpenAgenticFlow/tiara/main/docs/AGENT_SETUP.md and set up OpenTiara for OpenAI Codex CLI here, following it exactly: wire the Codex PreToolUse hook in ~/.codex/hooks.json with `npx -y opentiara shield --agent codex`, run `setup --dry-run`, ask once, then `setup --yes --demo`, `opentiara doctor`, `opentiara shield status`, `opentiara open`.
```

**No URL fetch?** `npx -y opentiara shield --agent codex` → `npx -y opentiara doctor` → `npx -y opentiara shield status` → `npx -y opentiara open`

### 2 · What gets installed

| Setting | Codex |
| :--- | :--- |
| **Agent id** | `codex` |
| **Hook file** | `~/.codex/hooks.json` |
| **Hook events** | `PreToolUse` |
| **Project scope** | `.codex/hooks.json` (`--workspace <dir>`) |
| **MCP entry** | `~/.codex/config.toml` section `[mcp_servers.opentiara]` |
| **One-line install** | `npx -y opentiara shield --agent codex` |
| **Verify** | `npx -y opentiara shield status` → `codex` ACTIVE |
| **Remove** | `npx -y opentiara shield uninstall --agent codex` |
| **After installing** | Start a new Codex CLI session so its hooks reload. |

### 3 · Good to know

- Codex TOML MCP servers are not auto-wrapped by `setup`. If you use other Codex MCP servers, wrap them by hand: command `npx`, args `-y`, `opentiara`, `proxy`, `--server-name`, `<name>`, `--`, then the original command and args.
- Codex hooks still guard Codex's own shell and file tools either way.
- Every config OpenTiara changes gets a `<file>.bak` backup next to it; hooks are updated in place and other hooks/settings are left alone.

---

<sub><b>Full playbook:</b> <a href="../AGENT_SETUP.md">docs/AGENT_SETUP.md</a> · <b>Integration details:</b> <a href="../../integrations/universal/README.md">integrations/universal/README.md</a> · <a href="../../README.md">← Back to README</a></sub>
