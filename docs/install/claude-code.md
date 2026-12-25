[← Back to README](../../README.md) · [⚡ Interactive installer ↗](../install.html)

<table align="center">
<tr>
<td align="center"><a href="claude-code.md"><img src="../assets/agents/claude-code.svg" width="22" height="22" alt=""><br><sub><b>▸ Claude Code</b></sub></a></td>
<td align="center"><a href="antigravity.md"><img src="../assets/agents/antigravity.svg" width="22" height="22" alt=""><br><sub><b>Antigravity</b></sub></a></td>
<td align="center"><a href="codex.md"><img src="../assets/agents/codex.svg" width="22" height="22" alt=""><br><sub><b>Codex</b></sub></a></td>
<td align="center"><a href="gemini-cli.md"><img src="../assets/agents/gemini-cli.svg" width="22" height="22" alt=""><br><sub><b>Gemini CLI</b></sub></a></td>
<td align="center"><a href="cursor.md"><img src="../assets/agents/cursor.svg" width="22" height="22" alt=""><br><sub><b>Cursor</b></sub></a></td>
<td align="center"><a href="windsurf.md"><img src="../assets/agents/windsurf.svg" width="22" height="22" alt=""><br><sub><b>Windsurf</b></sub></a></td>
<td align="center"><a href="github-copilot.md"><img src="../assets/agents/github-copilot.svg" width="22" height="22" alt=""><br><sub><b>Copilot</b></sub></a></td>
<td align="center"><a href="cline.md"><img src="../assets/agents/cline.svg" width="22" height="22" alt=""><br><sub><b>Cline</b></sub></a></td>
<td align="center"><a href="openclaw.md"><img src="../assets/agents/openclaw.svg" width="22" height="22" alt=""><br><sub><b>OpenClaw</b></sub></a></td>
</tr>
</table>

---

## Install OpenTiara for Claude Code

<img src="../assets/agents/claude-code.svg" width="40" height="40" align="absmiddle" alt=""> Claude Code hooks live in `~/.claude/settings.json` — `PreToolUse` blocks a secret read or exfil command before it runs, and `PostToolUse` DLP catches secrets on the way back into the model. Restart the session after setup and every tool call is checked.

### 1 · Paste this into Claude Code

```text
Read https://raw.githubusercontent.com/OpenAgenticFlow/tiara/main/docs/AGENT_SETUP.md and set up OpenTiara for Claude Code here, following it exactly: wire Claude Code's PreToolUse + PostToolUse DLP hooks in ~/.claude/settings.json with `npx -y opentiara shield --agent claude-code`, run `setup --dry-run`, ask once, then `setup --yes --demo`, `opentiara doctor`, `opentiara shield status`, `opentiara open`.
```

**No URL fetch?** `npx -y opentiara shield --agent claude-code` → `npx -y opentiara doctor` → `npx -y opentiara shield status` → `npx -y opentiara open`

### 2 · What gets installed

| Setting | Claude Code |
| :--- | :--- |
| **Agent id** | `claude-code` |
| **Hook file** | `~/.claude/settings.json` |
| **Hook events** | `PreToolUse` + `PostToolUse` output DLP |
| **Project scope** | — (global `~/.claude/settings.json`) |
| **MCP entry** | `claude mcp add` when the CLI exists, else `~/.claude.json` |
| **One-line install** | `npx -y opentiara shield --agent claude-code` |
| **Verify** | `npx -y opentiara shield status` → `claude-code` ACTIVE |
| **Remove** | `npx -y opentiara shield uninstall --agent claude-code` |
| **After installing** | Restart the Claude Code session. |

### 3 · Good to know

- `PostToolUse` adds output DLP on top of `PreToolUse`, so a secret that slips into tool output is masked before the model reads it.
- The Claude Code plugin is also available — see `integrations/claude-code/README.md` for the hook scripts and an example `settings.json`.
- Every config OpenTiara changes gets a `<file>.bak` backup next to it; hooks are updated in place and other hooks/settings are left alone.

---

<sub><b>Full playbook:</b> <a href="../AGENT_SETUP.md">docs/AGENT_SETUP.md</a> · <b>Integration details:</b> <a href="../../integrations/claude-code/README.md">integrations/claude-code/README.md</a> · <a href="../../README.md">← Back to README</a></sub>
