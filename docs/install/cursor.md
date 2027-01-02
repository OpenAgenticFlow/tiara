[← Back to README](../../README.md) · [⚡ Interactive installer ↗](../install.html)

<table align="center">
<tr>
<td align="center"><a href="claude-code.md"><img src="../assets/agents/claude-code.svg" width="22" height="22" alt=""><br><sub><b>Claude Code</b></sub></a></td>
<td align="center"><a href="antigravity.md"><img src="../assets/agents/antigravity.svg" width="22" height="22" alt=""><br><sub><b>Antigravity</b></sub></a></td>
<td align="center"><a href="codex.md"><img src="../assets/agents/codex.svg" width="22" height="22" alt=""><br><sub><b>Codex</b></sub></a></td>
<td align="center"><a href="gemini-cli.md"><img src="../assets/agents/gemini-cli.svg" width="22" height="22" alt=""><br><sub><b>Gemini CLI</b></sub></a></td>
<td align="center"><a href="cursor.md"><img src="../assets/agents/cursor.svg" width="22" height="22" alt=""><br><sub><b>▸ Cursor</b></sub></a></td>
<td align="center"><a href="windsurf.md"><img src="../assets/agents/windsurf.svg" width="22" height="22" alt=""><br><sub><b>Windsurf</b></sub></a></td>
<td align="center"><a href="github-copilot.md"><img src="../assets/agents/github-copilot.svg" width="22" height="22" alt=""><br><sub><b>Copilot</b></sub></a></td>
<td align="center"><a href="cline.md"><img src="../assets/agents/cline.svg" width="22" height="22" alt=""><br><sub><b>Cline</b></sub></a></td>
<td align="center"><a href="openclaw.md"><img src="../assets/agents/openclaw.svg" width="22" height="22" alt=""><br><sub><b>OpenClaw</b></sub></a></td>
</tr>
</table>

---

## Install OpenVeto for Cursor

<img src="../assets/agents/cursor.svg" width="40" height="40" align="absmiddle" alt=""> OpenVeto writes version 1 hooks to `~/.cursor/hooks.json` — `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution` and `preToolUse` — with `failClosed: true`, and the MCP entry to `~/.cursor/mcp.json`.

### 1 · Paste this into Cursor

```text
Read https://raw.githubusercontent.com/OpenAgenticFlow/openveto/main/docs/AGENT_SETUP.md and set up OpenVeto for Cursor here, following it exactly: wire the Cursor hooks in ~/.cursor/hooks.json (beforeShellExecution, beforeReadFile, beforeMCPExecution, preToolUse) with `npx -y openveto shield --agent cursor`, run `setup --dry-run`, ask once, then `setup --yes --demo`, `openveto doctor`, `openveto shield status`, `openveto open`.
```

**No URL fetch?** `npx -y openveto shield --agent cursor` → `npx -y openveto doctor` → `npx -y openveto shield status` → `npx -y openveto open`

### 2 · What gets installed

| Setting | Cursor |
| :--- | :--- |
| **Agent id** | `cursor` |
| **Hook file** | `~/.cursor/hooks.json` (version 1) |
| **Hook events** | `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution`, `preToolUse` (`failClosed: true`) |
| **Project scope** | `.cursor/hooks.json` (`--workspace <dir>`) |
| **MCP entry** | `~/.cursor/mcp.json` |
| **One-line install** | `npx -y openveto shield --agent cursor` |
| **Verify** | `npx -y openveto shield status` → `cursor` ACTIVE |
| **Remove** | `npx -y openveto shield uninstall --agent cursor` |
| **After installing** | Reload the Cursor window. |

### 3 · Good to know

- `failClosed: true` means a hook failure blocks the action instead of silently allowing it.
- Project scope (`--workspace <dir>`) writes `.cursor/hooks.json` inside the project.
- Every config OpenVeto changes gets a `<file>.bak` backup next to it; hooks are updated in place and other hooks/settings are left alone.

---

<sub><b>Full playbook:</b> <a href="../AGENT_SETUP.md">docs/AGENT_SETUP.md</a> · <b>Integration details:</b> <a href="../../integrations/cursor/README.md">integrations/cursor/README.md</a> · <a href="../../README.md">← Back to README</a></sub>
