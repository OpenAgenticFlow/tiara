# OpenTiara Universal Multi-Agent Hooks

One zero-dependency hook layer for **9 major AI coding & agent ecosystems**: a fast local regex tripwire with `SKILL.md:line` attribution and output DLP. The rule engine runs in microseconds; a real cold-start hook process measured ~170 ms pass / ~190 ms block on the v1.0.5 JS path. Regex/command-string rules can be bypassed and are **not a security boundary**.

See [docs/compatibility.md](../../docs/compatibility.md) for the support/gap matrix and the current `Agent Hooks v0.8` alignment status.

| Agent | Global Config Path | Project / Workspace Path | Hook Events | Wire Contract |
| --- | --- | --- | --- | --- |
| **Antigravity** | `~/.gemini/config/hooks.json` | `.agents/hooks.json` | `PreToolUse` | Exit `0` + `{"decision":"deny","reason":"..."}` |
| **Claude Code** | `~/.claude/settings.json` | — | `PreToolUse`, `PostToolUse` | Pre: Exit `2` / Post: `{"decision":"block",...}` |
| **OpenAI Codex CLI** | `~/.codex/hooks.json` | `.codex/hooks.json` | `PreToolUse` | Exit `0` + `{"decision":"block","reason":"..."}` |
| **Gemini CLI** | `~/.gemini/settings.json` | `.gemini/settings.json` | `BeforeTool`, `AfterTool` | Exit `0` + `{"decision":"deny","reason":"..."}` |
| **Cursor** | `~/.cursor/hooks.json` | `.cursor/hooks.json` | `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution`, `preToolUse` | Exit `0` + `{"permission":"deny",...}` (`failClosed: true`) |
| **Windsurf (Cascade)** | `~/.codeium/windsurf/hooks.json` | `.windsurf/hooks.json` | `pre_run_command`, `pre_read_code`, `pre_write_code`, `pre_mcp_tool_use` | Exit `2` + stderr (`show_output: true`) |
| **GitHub Copilot / VS Code** | `~/.copilot/hooks/opentiara-firewall.json` | `.github/hooks/opentiara-firewall.json` | `preToolUse`, `postToolUse` | Exit `0` + `{"permissionDecision":"deny",...}` |
| **Cline** | `~/Documents/Cline/Hooks/PreToolUse` | `.clinerules/hooks/PreToolUse` | `PreToolUse` (executable, no extension) | Exit `0` + `{"cancel":true,"errorMessage":"..."}` |
| **OpenClaw** | `~/.openclaw/plugins.json` | — | `tool:pre`, `tool:post` | Native JS plugin |

## Quick Install

```bash
# Install for a single agent globally
npx -y opentiara shield --agent antigravity
npx -y opentiara shield --agent codex
npx -y opentiara shield --agent gemini-cli
npx -y opentiara shield --agent cursor
npx -y opentiara shield --agent windsurf
npx -y opentiara shield --agent copilot
npx -y opentiara shield --agent cline

# Install scoped to a single workspace/project folder
npx -y opentiara shield --agent antigravity --workspace ./my-project

# Install across ALL detected agents + wrap 3rd-party MCP servers
npx -y opentiara shield --all

# Check status across all 9 agents
npx -y opentiara shield status
```
