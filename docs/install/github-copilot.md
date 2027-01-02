[← Back to README](../../README.md) · [⚡ Interactive installer ↗](../install.html)

<table align="center">
<tr>
<td align="center"><a href="claude-code.md"><img src="../assets/agents/claude-code.svg" width="22" height="22" alt=""><br><sub><b>Claude Code</b></sub></a></td>
<td align="center"><a href="antigravity.md"><img src="../assets/agents/antigravity.svg" width="22" height="22" alt=""><br><sub><b>Antigravity</b></sub></a></td>
<td align="center"><a href="codex.md"><img src="../assets/agents/codex.svg" width="22" height="22" alt=""><br><sub><b>Codex</b></sub></a></td>
<td align="center"><a href="gemini-cli.md"><img src="../assets/agents/gemini-cli.svg" width="22" height="22" alt=""><br><sub><b>Gemini CLI</b></sub></a></td>
<td align="center"><a href="cursor.md"><img src="../assets/agents/cursor.svg" width="22" height="22" alt=""><br><sub><b>Cursor</b></sub></a></td>
<td align="center"><a href="windsurf.md"><img src="../assets/agents/windsurf.svg" width="22" height="22" alt=""><br><sub><b>Windsurf</b></sub></a></td>
<td align="center"><a href="github-copilot.md"><img src="../assets/agents/github-copilot.svg" width="22" height="22" alt=""><br><sub><b>▸ Copilot</b></sub></a></td>
<td align="center"><a href="cline.md"><img src="../assets/agents/cline.svg" width="22" height="22" alt=""><br><sub><b>Cline</b></sub></a></td>
<td align="center"><a href="openclaw.md"><img src="../assets/agents/openclaw.svg" width="22" height="22" alt=""><br><sub><b>OpenClaw</b></sub></a></td>
</tr>
</table>

---

## Install OpenVeto for GitHub Copilot / VS Code

<img src="../assets/agents/github-copilot.svg" width="40" height="40" align="absmiddle" alt=""> OpenVeto writes `preToolUse` and `postToolUse` hooks to `~/.copilot/hooks/openveto-firewall.json` and registers its MCP server in VS Code's `mcp.json` — the agent id is `vscode` (alias `copilot`).

### 1 · Paste this into Copilot

```text
Read https://raw.githubusercontent.com/OpenAgenticFlow/openveto/main/docs/AGENT_SETUP.md and set up OpenVeto for GitHub Copilot / VS Code here, following it exactly: wire the Copilot preToolUse + postToolUse hooks in ~/.copilot/hooks/openveto-firewall.json with `npx -y openveto shield --agent copilot`, run `setup --dry-run`, ask once, then `setup --yes --demo`, `openveto doctor`, `openveto shield status`, `openveto open`.
```

**No URL fetch?** `npx -y openveto shield --agent copilot` → `npx -y openveto doctor` → `npx -y openveto shield status` → `npx -y openveto open`

### 2 · What gets installed

| Setting | Copilot |
| :--- | :--- |
| **Agent id** | `copilot` |
| **Hook file** | `~/.copilot/hooks/openveto-firewall.json` |
| **Hook events** | `preToolUse` + `postToolUse` |
| **Project scope** | `.github/hooks/openveto-firewall.json` (`--workspace <dir>`) |
| **MCP entry** | `<appData>/Code/User/mcp.json` (root key `servers`, `type: stdio`) |
| **One-line install** | `npx -y openveto shield --agent copilot` |
| **Verify** | `npx -y openveto shield status` → `copilot` ACTIVE |
| **Remove** | `npx -y openveto shield uninstall --agent copilot` |
| **After installing** | Reload the VS Code window so its hooks reload. |

### 3 · Good to know

- `<appData>` is `~/Library/Application Support` (macOS), `%APPDATA%` (Windows), or `$XDG_CONFIG_HOME` / `~/.config` (Linux).
- The agent id is `vscode`; `copilot` is accepted as an alias.
- Every config OpenVeto changes gets a `<file>.bak` backup next to it; hooks are updated in place and other hooks/settings are left alone.

---

<sub><b>Full playbook:</b> <a href="../AGENT_SETUP.md">docs/AGENT_SETUP.md</a> · <b>Integration details:</b> <a href="../../integrations/universal/README.md">integrations/universal/README.md</a> · <a href="../../README.md">← Back to README</a></sub>
