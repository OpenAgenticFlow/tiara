# OpenTiara × Claude Code (`MCP` + `PreToolUse` Safety Hook)

1. **Attach OpenTiara MCP in 1 line** (shares your running Pocket Inbox automatically):

```bash
claude mcp add opentiara -- npx -y opentiara mcp --auto-connect
```

2. **Optional `PreToolUse` Safety Hook** (`pre-tool-use-hook.mjs`): routes destructive Claude Code actions (`rm -rf`, `git push --force`, `git reset --hard`, `kubectl delete`, `terraform destroy`, `DROP TABLE`, plus the P0 irreversible keywords in `src/guard/index.mjs`) to OpenTiara `PAUSED_FOR_HUMAN` — exit `2` if rejected, expired, malformed, or if the Hub is offline. It only covers tool calls that pass through this hook, and its command-string rules are a regex tripwire that can be bypassed; it is not an OS sandbox.

## Hook Setup

1. Start OpenTiara Hub (`npx -y opentiara start --auto-connect --tunnel cloudflare`).
2. Copy `settings.example.json` into `~/.claude/settings.json` (or your project's `.claude/settings.json`) and update `/path/to/opentiara` to your local clone path.
3. Benign reads, edits, and tests pass; the in-process rule check is microseconds, while a real cold hook process measured ~170 ms on the v1.0.5 JS path. Destructive commands pause for an explicit human approval in the Desktop Console or optional phone browser.
