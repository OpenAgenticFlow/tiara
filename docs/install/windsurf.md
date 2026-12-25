[← Back to README](../../README.md) · [⚡ Interactive installer ↗](../install.html)

<table align="center">
<tr>
<td align="center"><a href="claude-code.md"><img src="../assets/agents/claude-code.svg" width="22" height="22" alt=""><br><sub><b>Claude Code</b></sub></a></td>
<td align="center"><a href="antigravity.md"><img src="../assets/agents/antigravity.svg" width="22" height="22" alt=""><br><sub><b>Antigravity</b></sub></a></td>
<td align="center"><a href="codex.md"><img src="../assets/agents/codex.svg" width="22" height="22" alt=""><br><sub><b>Codex</b></sub></a></td>
<td align="center"><a href="gemini-cli.md"><img src="../assets/agents/gemini-cli.svg" width="22" height="22" alt=""><br><sub><b>Gemini CLI</b></sub></a></td>
<td align="center"><a href="cursor.md"><img src="../assets/agents/cursor.svg" width="22" height="22" alt=""><br><sub><b>Cursor</b></sub></a></td>
<td align="center"><a href="windsurf.md"><img src="../assets/agents/windsurf.svg" width="22" height="22" alt=""><br><sub><b>▸ Windsurf</b></sub></a></td>
<td align="center"><a href="github-copilot.md"><img src="../assets/agents/github-copilot.svg" width="22" height="22" alt=""><br><sub><b>Copilot</b></sub></a></td>
<td align="center"><a href="cline.md"><img src="../assets/agents/cline.svg" width="22" height="22" alt=""><br><sub><b>Cline</b></sub></a></td>
<td align="center"><a href="openclaw.md"><img src="../assets/agents/openclaw.svg" width="22" height="22" alt=""><br><sub><b>OpenClaw</b></sub></a></td>
</tr>
</table>

---

## Install OpenTiara for Windsurf (Cascade)

<img src="../assets/agents/windsurf.svg" width="40" height="40" align="absmiddle" alt=""> OpenTiara writes `pre_run_command`, `pre_read_code`, `pre_write_code` and `pre_mcp_tool_use` hooks to `~/.codeium/windsurf/hooks.json` with `show_output: true`, and the MCP entry to `~/.codeium/windsurf/mcp_config.json`.

### 1 · Paste this into Windsurf

```text
Read https://raw.githubusercontent.com/OpenAgenticFlow/tiara/main/docs/AGENT_SETUP.md and set up OpenTiara for Windsurf (Cascade) here, following it exactly: wire the Windsurf hooks in ~/.codeium/windsurf/hooks.json (pre_run_command, pre_read_code, pre_write_code, pre_mcp_tool_use) with `npx -y opentiara shield --agent windsurf`, run `setup --dry-run`, ask once, then `setup --yes --demo`, `opentiara doctor`, `opentiara shield status`, `opentiara open`.
```

**No URL fetch?** `npx -y opentiara shield --agent windsurf` → `npx -y opentiara doctor` → `npx -y opentiara shield status` → `npx -y opentiara open`

### 2 · What gets installed

| Setting | Windsurf |
| :--- | :--- |
| **Agent id** | `windsurf` |
| **Hook file** | `~/.codeium/windsurf/hooks.json` |
| **Hook events** | `pre_run_command`, `pre_read_code`, `pre_write_code`, `pre_mcp_tool_use` (`show_output: true`) |
| **Project scope** | `.windsurf/hooks.json` (`--workspace <dir>`) |
| **MCP entry** | `~/.codeium/windsurf/mcp_config.json` |
| **One-line install** | `npx -y opentiara shield --agent windsurf` |
| **Verify** | `npx -y opentiara shield status` → `windsurf` ACTIVE |
| **Remove** | `npx -y opentiara shield uninstall --agent windsurf` |
| **After installing** | Reload the Windsurf window so its hooks reload. |

### 3 · Good to know

- `show_output: true` prints the block reason in the Cascade tool output.
- Project scope (`--workspace <dir>`) writes `.windsurf/hooks.json` inside the project.
- Every config OpenTiara changes gets a `<file>.bak` backup next to it; hooks are updated in place and other hooks/settings are left alone.

---

<sub><b>Full playbook:</b> <a href="../AGENT_SETUP.md">docs/AGENT_SETUP.md</a> · <b>Integration details:</b> <a href="../../integrations/universal/README.md">integrations/universal/README.md</a> · <a href="../../README.md">← Back to README</a></sub>
