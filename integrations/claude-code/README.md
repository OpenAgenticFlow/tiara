# OpenTiara × Claude Code `PreToolUse` Safety Hook

Automatically routes destructive Claude Code actions (`rm -rf`, `git push --force`, `git reset --hard`, `kubectl delete`, `terraform destroy`, `DROP TABLE`, plus all P0 irreversible keywords in `src/guard/index.mjs`) to your phone via OpenTiara `PAUSED_FOR_HUMAN` — **fail-closed** if rejected or if Hub is offline.

## Setup

1. Start OpenTiara Hub (`opentiara start --tunnel cloudflare`).
2. Copy `settings.example.json` into `~/.claude/settings.json` (or your project's `.claude/settings.json`) and update `/path/to/opentiara` to your local clone path.
3. Benign reads, edits, and tests pass in `< 5 ms`; destructive commands pause until you tap **Approve & Continue** on your phone.
