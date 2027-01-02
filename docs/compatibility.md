# Agent Compatibility & Hook Conformance

OpenTiara connects to coding agents in two ways:

1. **Lifecycle hooks** that invoke `opentiara hook <agent> --event pre|post`
   (the local tripwire plus approval/DLP checks), and
2. **MCP** through `opentiara mcp` or `opentiara proxy`, which works with any
   MCP client.

This page records what each adapter actually writes on disk, which events it
uses, the wire contract it implements, and where the gaps are. It is the source
for the **2027 pillar 2** work: aligning these adapters with the `Agent Hooks
v0.8` specification (published December 2026) and adding conformance tests.
Formal `Agent Hooks v0.8` conformance is **not done yet** — the table below is
the current native-hook implementation, not a certified conformance result.

> The local regex/hook layer is a **fast tripwire**. Regex and command-string
> rules can be bypassed (globbing, alternative flags, scripts) and are not a
> security boundary. True process/file isolation belongs in an OS sandbox. See
> [SECURITY.md](../SECURITY.md) for the threat model.

## Hook support across the 9 coding agents

| Agent | Global hook config | Project scope | Hook events | Wire contract | Gaps noted in this repo |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `~/.claude/settings.json` | `.claude/settings.json` | `PreToolUse`, `PostToolUse` (output DLP) | Pre: exit `2`; Post: `{"decision":"block",...}` | PreToolUse is fail-closed if rejected, expired, malformed, or Hub offline. No hard sandbox. |
| **Antigravity** | `~/.gemini/config/hooks.json` | `.agents/hooks.json` | `PreToolUse` | Exit `0` + `{"decision":"deny","reason":"..."}` | No post-tool DLP event in this adapter. |
| **OpenAI Codex CLI** | `~/.codex/hooks.json` | `.codex/hooks.json` | `PreToolUse` | Exit `0` + `{"decision":"block","reason":"..."}` | MCP servers in `config.toml` are not auto-wrapped by `setup`; wrap them manually with `opentiara proxy`. No post-tool DLP event. |
| **Gemini CLI** | `~/.gemini/settings.json` | `.gemini/settings.json` | `BeforeTool`, `AfterTool` | Exit `0` + `{"decision":"deny","reason":"..."}` | — |
| **Cursor** | `~/.cursor/hooks.json` | `.cursor/hooks.json` | `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution`, `preToolUse` | Exit `0` + `{"permission":"deny",...}` with `failClosed: true` | Hook schema is Cursor version 1; no post-tool DLP event in this adapter. |
| **Windsurf (Cascade)** | `~/.codeium/windsurf/hooks.json` | `.windsurf/hooks.json` | `pre_run_command`, `pre_read_code`, `pre_write_code`, `pre_mcp_tool_use` | Exit `2` + stderr (`show_output: true`) | No post-tool DLP event documented. |
| **GitHub Copilot / VS Code** | `~/.copilot/hooks/opentiara-firewall.json` | `.github/hooks/opentiara-firewall.json` | `preToolUse`, `postToolUse` | Exit `0` + `{"permissionDecision":"deny",...}` | Agent id is `vscode` (alias `copilot`). |
| **Cline** | `~/Documents/Cline/Hooks/PreToolUse` | `.clinerules/hooks/PreToolUse` | `PreToolUse` (executable script) | Exit `0` + `{"cancel":true,"errorMessage":"..."}` | Script file rather than JSON setting; no post-tool DLP event. |
| **OpenClaw** | `~/.openclaw/plugins.json` | — | `tool:pre`, `tool:post` | Native JS plugin (`opentiara-firewall`) | Also runs the `SKILL.md` scanner. |

**MCP-only / no lifecycle hooks**

- **Claude Desktop** (`claude-desktop`): MCP only; no hook events.
- **Playwright MCP** and **browser-use**: connected through `opentiara proxy`
  and the loopback Blind CDP proxy (`--cdp-proxy-port 9223`) rather than
  lifecycle hooks.
- Any MCP or HTTP agent can use the standard MCP tools
  (`tiara_request_approval`, `tiara_request_blind_otp`,
  `tiara_request_blind_totp`, `tiara_request_blind_fill`,
  `tiara_request_takeover`, `tiara_verify_execution`, `tiara_record_outcome`,
  `tiara_status`) without a lifecycle hook.

## Hook command and runtime status

- **Native Rust default when installed (`v1.1.0+`):** When `tiara-rs` is present
  (e.g. `~/.opentiara/bin/tiara-rs` or Homebrew `tiara-rs`), `setup` and `shield`
  automatically wire the native binary (`tiara-rs hook <agent> --event pre|post`)
  with loopback Hub escalation for `require_approval` decisions (`~5–9 ms` cold
  start). When `tiara-rs` is not installed, OpenTiara transparently falls back to
  the zero-dependency Node.js hook (`~44–170 ms` cold start).
- **Agent Hooks v0.8 interceptor (`v1.1.0+`):** `opentiara hook agent-hooks`
  (and `import { createHooksHandler } from "opentiara/interop"`) evaluates
  `agent-hooks/0.8` JSON envelopes over stdin/stdout with `jcs-sha256` context
  identity and approval-seam resolution. Formal host CTK certification remains
  roadmap.

## Install and verify

```bash
npx -y opentiara connect --list          # detect agents on this machine
npx -y opentiara shield --agent <id>     # arm one agent
npx -y opentiara shield status           # check all detected agents
npx -y opentiara shield uninstall --all --unwrap-mcp
```

Agent ids: `claude-code`, `antigravity`, `codex`, `gemini-cli`, `cursor`,
`windsurf`, `copilot`, `cline`, `openclaw`. Full step-by-step setup lives in
[docs/AGENT_SETUP.md](AGENT_SETUP.md); per-agent install pages are under
[docs/install/](install/).
