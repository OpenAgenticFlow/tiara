[← Back to README](../../README.md) · [⚡ Interactive installer ↗](../install.html)

<table align="center">
<tr>
<td align="center"><a href="claude-code.md"><img src="../assets/agents/claude-code.svg" width="22" height="22" alt=""><br><sub><b>Claude Code</b></sub></a></td>
<td align="center"><a href="antigravity.md"><img src="../assets/agents/antigravity.svg" width="22" height="22" alt=""><br><sub><b>Antigravity</b></sub></a></td>
<td align="center"><a href="codex.md"><img src="../assets/agents/codex.svg" width="22" height="22" alt=""><br><sub><b>Codex</b></sub></a></td>
<td align="center"><a href="gemini-cli.md"><img src="../assets/agents/gemini-cli.svg" width="22" height="22" alt=""><br><sub><b>Gemini CLI</b></sub></a></td>
<td align="center"><a href="cursor.md"><img src="../assets/agents/cursor.svg" width="22" height="22" alt=""><br><sub><b>Cursor</b></sub></a></td>
<td align="center"><a href="windsurf.md"><img src="../assets/agents/windsurf.svg" width="22" height="22" alt=""><br><sub><b>Windsurf</b></sub></a></td>
<td align="center"><a href="github-copilot.md"><img src="../assets/agents/github-copilot.svg" width="22" height="22" alt=""><br><sub><b>Copilot</b></sub></a></td>
<td align="center"><a href="cline.md"><img src="../assets/agents/cline.svg" width="22" height="22" alt=""><br><sub><b>▸ Cline</b></sub></a></td>
<td align="center"><a href="openclaw.md"><img src="../assets/agents/openclaw.svg" width="22" height="22" alt=""><br><sub><b>OpenClaw</b></sub></a></td>
</tr>
</table>

---

## Install OpenTiara for Cline

<img src="../assets/agents/cline.svg" width="40" height="40" align="absmiddle" alt=""> OpenTiara installs an executable `PreToolUse` hook script at `~/Documents/Cline/Hooks/PreToolUse` (marked `# opentiara-firewall-managed`) and registers its MCP server in Cline's `cline_mcp_settings.json`.

### 1 · Paste this into Cline

```text
Read https://raw.githubusercontent.com/OpenAgenticFlow/tiara/main/docs/AGENT_SETUP.md and set up OpenTiara for Cline here, following it exactly: wire the Cline PreToolUse hook at ~/Documents/Cline/Hooks/PreToolUse with `npx -y opentiara shield --agent cline`, run `setup --dry-run`, ask once, then `setup --yes --demo`, `opentiara doctor`, `opentiara shield status`, `opentiara open`.
```

**No URL fetch?** `npx -y opentiara shield --agent cline` → `npx -y opentiara doctor` → `npx -y opentiara shield status` → `npx -y opentiara open`

### 2 · What gets installed

| Setting | Cline |
| :--- | :--- |
| **Agent id** | `cline` |
| **Hook file** | `~/Documents/Cline/Hooks/PreToolUse` (executable script) |
| **Hook events** | `PreToolUse` |
| **Project scope** | `.clinerules/hooks/PreToolUse` (`--workspace <dir>`) |
| **MCP entry** | `<appData>/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` |
| **One-line install** | `npx -y opentiara shield --agent cline` |
| **Verify** | `npx -y opentiara shield status` → `cline` ACTIVE |
| **Remove** | `npx -y opentiara shield uninstall --agent cline` |
| **After installing** | Reload the Cline panel so its hook reloads. |

### 3 · Good to know

- `<appData>` is `~/Library/Application Support` (macOS), `%APPDATA%` (Windows), or `$XDG_CONFIG_HOME` / `~/.config` (Linux).
- The hook is a script file, not a JSON setting — OpenTiara owns it through the `# opentiara-firewall-managed` marker and restores any `.bak` next to it.
- Every config OpenTiara changes gets a `<file>.bak` backup next to it; hooks are updated in place and other hooks/settings are left alone.

---

<sub><b>Full playbook:</b> <a href="../AGENT_SETUP.md">docs/AGENT_SETUP.md</a> · <b>Integration details:</b> <a href="../../integrations/universal/README.md">integrations/universal/README.md</a> · <a href="../../README.md">← Back to README</a></sub>
