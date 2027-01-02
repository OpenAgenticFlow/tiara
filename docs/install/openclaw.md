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
<td align="center"><a href="cline.md"><img src="../assets/agents/cline.svg" width="22" height="22" alt=""><br><sub><b>Cline</b></sub></a></td>
<td align="center"><a href="openclaw.md"><img src="../assets/agents/openclaw.svg" width="22" height="22" alt=""><br><sub><b>▸ OpenClaw</b></sub></a></td>
</tr>
</table>

---

## Install OpenVeto for OpenClaw

<img src="../assets/agents/openclaw.svg" width="40" height="40" align="absmiddle" alt=""> OpenVeto registers its native JS plugin `openveto-firewall` in `~/.openclaw/plugins.json` on `tool:pre` + `tool:post`, and adds the MCP server with `openclaw mcp add` (or `~/.openclaw/mcp.json`).

### 1 · Paste this into OpenClaw

```text
Read https://raw.githubusercontent.com/OpenAgenticFlow/openveto/main/docs/AGENT_SETUP.md and set up OpenVeto for OpenClaw here, following it exactly: register the openveto-firewall plugin (tool:pre + tool:post) in ~/.openclaw/plugins.json with `npx -y openveto shield --agent openclaw`, run `setup --dry-run`, ask once, then `setup --yes --demo`, `openveto doctor`, `openveto shield status`, `openveto open`.
```

**No URL fetch?** `npx -y openveto shield --agent openclaw` → `npx -y openveto doctor` → `npx -y openveto shield status` → `npx -y openveto open`

### 2 · What gets installed

| Setting | OpenClaw |
| :--- | :--- |
| **Agent id** | `openclaw` |
| **Hook file** | `~/.openclaw/plugins.json` |
| **Hook events** | `tool:pre` + `tool:post` plugin + `SKILL.md` scanner |
| **Project scope** | — (global `~/.openclaw/plugins.json`) |
| **MCP entry** | `openclaw mcp add` when the CLI exists, else `~/.openclaw/mcp.json` |
| **One-line install** | `npx -y openveto shield --agent openclaw` |
| **Verify** | `npx -y openveto shield status` → `openclaw` ACTIVE |
| **Remove** | `npx -y openveto shield uninstall --agent openclaw` |
| **After installing** | Restart the OpenClaw session so its plugin reloads. |

### 3 · Good to know

- The plugin is a native JS file (`integrations/openclaw/openveto-firewall-plugin.mjs`) that also scans `SKILL.md` files.
- `tool:pre` blocks a risky call before it runs; `tool:post` is the output-DLP pass.
- Every config OpenVeto changes gets a `<file>.bak` backup next to it; hooks are updated in place and other hooks/settings are left alone.

---

<sub><b>Full playbook:</b> <a href="../AGENT_SETUP.md">docs/AGENT_SETUP.md</a> · <b>Integration details:</b> <a href="../../integrations/openclaw/README.md">integrations/openclaw/README.md</a> · <a href="../../README.md">← Back to README</a></sub>
