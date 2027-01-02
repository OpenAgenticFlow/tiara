# Agent Compatibility & Hook Conformance

OpenVeto connects to coding agents in two ways:

1. **Lifecycle hooks** that invoke `openveto hook <agent> --event pre|post`
   (the local tripwire plus approval/DLP checks), and
2. **MCP** through `openveto mcp` or `openveto proxy`, which works with any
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
| **OpenAI Codex CLI** | `~/.codex/hooks.json` | `.codex/hooks.json` | `PreToolUse` | Exit `0` + `{"decision":"block","reason":"..."}` | MCP servers in `config.toml` are not auto-wrapped by `setup`; wrap them manually with `openveto proxy`. No post-tool DLP event. |
| **Gemini CLI** | `~/.gemini/settings.json` | `.gemini/settings.json` | `BeforeTool`, `AfterTool` | Exit `0` + `{"decision":"deny","reason":"..."}` | — |
| **Cursor** | `~/.cursor/hooks.json` | `.cursor/hooks.json` | `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution`, `preToolUse` | Exit `0` + `{"permission":"deny",...}` with `failClosed: true` | Hook schema is Cursor version 1; no post-tool DLP event in this adapter. |
| **Windsurf (Cascade)** | `~/.codeium/windsurf/hooks.json` | `.windsurf/hooks.json` | `pre_run_command`, `pre_read_code`, `pre_write_code`, `pre_mcp_tool_use` | Exit `2` + stderr (`show_output: true`) | No post-tool DLP event documented. |
| **GitHub Copilot / VS Code** | `~/.copilot/hooks/openveto-firewall.json` | `.github/hooks/openveto-firewall.json` | `preToolUse`, `postToolUse` | Exit `0` + `{"permissionDecision":"deny",...}` | Agent id is `vscode` (alias `copilot`). |
| **Cline** | `~/Documents/Cline/Hooks/PreToolUse` | `.clinerules/hooks/PreToolUse` | `PreToolUse` (executable script) | Exit `0` + `{"cancel":true,"errorMessage":"..."}` | Script file rather than JSON setting; no post-tool DLP event. |
| **OpenClaw** | `~/.openclaw/plugins.json` | — | `tool:pre`, `tool:post` | Native JS plugin (`openveto-firewall`) | Also runs the `SKILL.md` scanner. |

**MCP-only / no lifecycle hooks**

- **Claude Desktop** (`claude-desktop`): MCP only; no hook events.
- **Playwright MCP** and **browser-use**: connected through `openveto proxy`
  and the loopback Blind CDP proxy (`--cdp-proxy-port 9223`) rather than
  lifecycle hooks.
- Any MCP or HTTP agent can use the standard MCP tools
  (`veto_request_approval`, `veto_request_blind_otp`,
  `veto_request_blind_totp`, `veto_request_blind_fill`,
  `veto_request_takeover`, `veto_verify_execution`, `veto_record_outcome`,
  `veto_status`) without a lifecycle hook.

## Hook command and runtime status

- **Native Rust default when installed (`v1.1.0+`):** When `veto-rs` is present
  (e.g. `~/.openveto/bin/veto-rs` or Homebrew `veto-rs`), `setup` and `shield`
  automatically wire the native binary (`veto-rs hook <agent> --event pre|post`)
  with loopback Hub escalation for `require_approval` decisions (`~5–9 ms` cold
  start). When `veto-rs` is not installed, OpenVeto transparently falls back to
  the zero-dependency Node.js hook (`~44–170 ms` cold start).
- **Agent Hooks v0.8 interceptor (`v1.1.0+`):** `openveto hook agent-hooks`
  (and `import { createHooksHandler } from "openveto/interop"`) evaluates
  `agent-hooks/0.8` JSON envelopes over stdin/stdout with `jcs-sha256` context
  identity and approval-seam resolution. Formal host CTK certification remains
  roadmap.

## Install and verify

```bash
npx -y openveto connect --list          # detect agents on this machine
npx -y openveto shield --agent <id>     # arm one agent
npx -y openveto shield status           # check all detected agents
npx -y openveto shield uninstall --all --unwrap-mcp
```

Agent ids: `claude-code`, `antigravity`, `codex`, `gemini-cli`, `cursor`,
`windsurf`, `copilot`, `cline`, `openclaw`. Full step-by-step setup lives in
[docs/AGENT_SETUP.md](AGENT_SETUP.md); per-agent install pages are under
[docs/install/](install/).
