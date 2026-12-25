/** `opentiara --help` usage text. */

export function printHelp() {
  console.log(`OpenTiara CLI — Little Snitch for Claude Code, OpenClaw & MCP

Usage:
  opentiara          (30-second interactive setup wizard in a terminal)
  opentiara shield   [status|uninstall] [--all] [--agent <id[,id2]>] [--workspace <dir>] [--wrap-mcp|--unwrap-mcp] [--mode smart|strict|audit] [--dry-run] [--json]
  opentiara hook     <agent> [--event pre|post]
  opentiara allow    <path|domain|tool> <value> | --remove <kind> <value> | --list [--policy <file>] [--json]
  opentiara scan     [path...] [--no-defaults] [--json]
  opentiara lock     [list|approve|reset] [server|--all] [--path <mcp-lock.json>] [--json]
  opentiara yolo     [--cloak] [--loopback-only] [--allow-dotenv] [--allow-path <dir>] [--dry-run] [--self-test] [--json] -- <cmd> [args...]
  opentiara cloak    [env|status|test] [--shell zsh|bash|fish|pwsh] [--hub-url http://127.0.0.1:7742] [--json]
  opentiara score    [path] [--badge] [--fail-under A+|A|B|C|D|0-100] [--json] [--no-color]
  opentiara open     [--ticket <id>] [--view live|firewall|studio] [--hub-url http://127.0.0.1:7742] [--token <TOKEN>] [--no-open] [--json]
  opentiara menubar  [start|stop|status|build|install|uninstall] [--rebuild] [--dry-run] [--json]
  opentiara watch    [--hub-url http://127.0.0.1:7742] [--token <TOKEN>] [--no-color]
  opentiara demo     [firewall|redteam|onboarding] [--fast] [--json]
  opentiara setup    [--yes] [--dry-run] [--mode smart|strict|audit] [--demo|--skip-demo] [--no-service] [--no-menubar] [--no-open] [--mobile] [--json]
  opentiara start    [--persistent-pair] [--launch-chrome] [--auto-connect] [--keep-awake] [--host 127.0.0.1] [--port 7742] [--cdp-url http://127.0.0.1:9222] [--cdp-proxy-port 9223] [--tunnel tailscale|cloudflare|cloudflare-named] [--tunnel-token <TOKEN>] [--public-url <HTTPS_URL>] [--imessage-otp] [--require-e2e] [--no-qr]
  opentiara mcp      [--launch-chrome] [--auto-connect] [--port 7742] [--cdp-url http://127.0.0.1:9222] [--cdp-proxy-port 9223] [--tunnel tailscale|cloudflare] [--imessage-otp] [--require-e2e] [--ephemeral] [--no-qr]
  opentiara proxy    [--server-name <name>] [--hub-url http://127.0.0.1:7742] [--token <TOKEN>] [--policy <file>] -- <cmd> [args...]
  opentiara connect  [agent-id|--all|--list]
  opentiara service  <install|status|uninstall> [--tunnel tailscale|cloudflare|none] [--launch-chrome] [--imessage-otp] [--keep-awake] [--dry-run]
  opentiara audit    <verify|anchor|export|security> [--path <file>] [--anchor <file>] [--out <file>] [--pubkey <key>] [--format jsonl|json|otlp|cef] [--fuzz-iterations <n>] [--node-only] [--json]
  opentiara gauntlet [--fuzz-iterations <n>] [--node-only] [--json]
  opentiara receipt  [--since 24h|7d|all|<ISO>] [--clear] [--path <privacy-receipt.jsonl>] [--audit <audit.jsonl>] [--limit <n>] [--json] [--no-color]
  opentiara policy   <check|keygen|sign|verify> [--path <file>] [--key <priv.pem>] [--pubkey <pub.pem>] [--sig <file.sig>] [--org <id>] [--preset <name>] [--action <act>] [--origin <url>] [--amount <num>] [--risk <level>] [--json]
  opentiara extension manifest --extension-id <32-char-id> [--dry-run] [--json]
  opentiara native-host [--hub-url http://127.0.0.1:7742] [--token <TOKEN>]
  opentiara harness  [--port 7743] [--launch-chrome] [--cdp-port 9222]
  opentiara doctor   [--cdp-url http://127.0.0.1:9222] [--desktop-only] [--leak-check] [--probe-ws] [--json]
  opentiara validate
  opentiara cdp-tabs [--cdp-url http://127.0.0.1:9222] [--auto-connect]
  opentiara completion [zsh|bash|fish|powershell]
`);
}

