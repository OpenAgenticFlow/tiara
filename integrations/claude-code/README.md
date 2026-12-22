# OpenTiara × Claude Code (`MCP` + `PreToolUse` Safety Hook)

1. **Attach OpenTiara MCP in 1 line** (shares your running Pocket Inbox automatically):

```bash
claude mcp add opentiara -- npx -y opentiara mcp --auto-connect
```

2. **Optional `PreToolUse` Safety Hook** (`pre-tool-use-hook.mjs`): Automatically routes destructive Claude Code actions (`rm -rf`, `git push --force`, `git reset --hard`, `kubectl delete`, `terraform destroy`, `DROP TABLE`, plus all P0 irreversible keywords in `src/guard/index.mjs`) to your phone via OpenTiara `PAUSED_FOR_HUMAN` — **fail-closed** if rejected or if Hub is offline.

## Hook Setup

1. Start OpenTiara Hub (`npx -y opentiara start --auto-connect --tunnel cloudflare`).
2. Copy `settings.example.json` into `~/.claude/settings.json` (or your project's `.claude/settings.json`) and update `/path/to/opentiara` to your local clone path.
3. Benign reads, edits, and tests pass in `< 5 ms`; destructive commands pause until you tap **Approve & Continue** in your phone browser PWA.
