[← Back to README](../../README.md) · [⚡ Interactive installer ↗](../install.html)

<table align="center">
<tr>
<td align="center"><a href="claude-code.md"><img src="../assets/agents/claude-code.svg" width="22" height="22" alt=""><br><sub><b>Claude Code</b></sub></a></td>
<td align="center"><a href="antigravity.md"><img src="../assets/agents/antigravity.svg" width="22" height="22" alt=""><br><sub><b>Antigravity</b></sub></a></td>
<td align="center"><a href="codex.md"><img src="../assets/agents/codex.svg" width="22" height="22" alt=""><br><sub><b>Codex</b></sub></a></td>
<td align="center"><a href="gemini-cli.md"><img src="../assets/agents/gemini-cli.svg" width="22" height="22" alt=""><br><sub><b>▸ Gemini CLI</b></sub></a></td>
<td align="center"><a href="cursor.md"><img src="../assets/agents/cursor.svg" width="22" height="22" alt=""><br><sub><b>Cursor</b></sub></a></td>
<td align="center"><a href="windsurf.md"><img src="../assets/agents/windsurf.svg" width="22" height="22" alt=""><br><sub><b>Windsurf</b></sub></a></td>
<td align="center"><a href="github-copilot.md"><img src="../assets/agents/github-copilot.svg" width="22" height="22" alt=""><br><sub><b>Copilot</b></sub></a></td>
<td align="center"><a href="cline.md"><img src="../assets/agents/cline.svg" width="22" height="22" alt=""><br><sub><b>Cline</b></sub></a></td>
<td align="center"><a href="openclaw.md"><img src="../assets/agents/openclaw.svg" width="22" height="22" alt=""><br><sub><b>OpenClaw</b></sub></a></td>
</tr>
</table>

---

## Install OpenTiara for Gemini CLI

<img src="../assets/agents/gemini-cli.svg" width="40" height="40" align="absmiddle" alt=""> OpenTiara writes `BeforeTool` and `AfterTool` DLP hooks plus the MCP entry into `~/.gemini/settings.json`.

### 1 · Paste this into Gemini CLI

```text
Read https://raw.githubusercontent.com/OpenAgenticFlow/tiara/main/docs/AGENT_SETUP.md and set up OpenTiara for Gemini CLI here, following it exactly: wire the Gemini CLI BeforeTool + AfterTool DLP hooks in ~/.gemini/settings.json with `npx -y opentiara shield --agent gemini-cli`, run `setup --dry-run`, ask once, then `setup --yes --demo`, `opentiara doctor`, `opentiara shield status`, `opentiara open`.
```

**No URL fetch?** `npx -y opentiara shield --agent gemini-cli` → `npx -y opentiara doctor` → `npx -y opentiara shield status` → `npx -y opentiara open`

### 2 · What gets installed

| Setting | Gemini CLI |
| :--- | :--- |
| **Agent id** | `gemini-cli` |
| **Hook file** | `~/.gemini/settings.json` |
| **Hook events** | `BeforeTool` + `AfterTool` DLP |
| **Project scope** | `.gemini/settings.json` (`--workspace <dir>`) |
| **MCP entry** | `~/.gemini/settings.json` |
| **One-line install** | `npx -y opentiara shield --agent gemini-cli` |
| **Verify** | `npx -y opentiara shield status` → `gemini-cli` ACTIVE |
| **Remove** | `npx -y opentiara shield uninstall --agent gemini-cli` |
| **After installing** | Start a new Gemini CLI session so its hooks reload. |

### 3 · Good to know

- `BeforeTool` blocks a risky tool call before it runs; `AfterTool` is the output-DLP pass on the way back into the model.
- Project scope (`--workspace <dir>`) writes `.gemini/settings.json` inside the project instead of the user-level file.
- Every config OpenTiara changes gets a `<file>.bak` backup next to it; hooks are updated in place and other hooks/settings are left alone.

---

<sub><b>Full playbook:</b> <a href="../AGENT_SETUP.md">docs/AGENT_SETUP.md</a> · <b>Integration details:</b> <a href="../../integrations/universal/README.md">integrations/universal/README.md</a> · <a href="../../README.md">← Back to README</a></sub>
