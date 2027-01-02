/** `openveto --help` usage text. */

export function printHelp() {
  console.log(`OpenVeto CLI — Clear approvals for AI agents

Usage:
  openveto          (30-second interactive setup wizard in a terminal)
  openveto shield   [status|uninstall] [--all] [--agent <id[,id2]>] [--workspace <dir>] [--wrap-mcp|--unwrap-mcp] [--mode smart|strict|audit] [--dry-run] [--json]
  openveto hook     <agent> [--event pre|post]
  openveto allow    <path|domain|tool> <value> | --remove <kind> <value> | --list [--policy <file>] [--json]
  openveto scan     [path...] [--no-defaults] [--json]
  openveto lock     [list|approve|reset] [server|--all] [--path <mcp-lock.json>] [--json]
  openveto yolo     [--cloak] [--loopback-only] [--allow-dotenv] [--allow-path <dir>] [--dry-run] [--self-test] [--json] -- <cmd> [args...]
  openveto cloak    [env|status|test] [--shell zsh|bash|fish|pwsh] [--hub-url http://127.0.0.1:7742] [--json]
  openveto score    [path] [--badge] [--fail-under A+|A|B|C|D|0-100] [--json] [--no-color]
  openveto open     [--ticket <id>] [--view live|firewall|studio] [--hub-url http://127.0.0.1:7742] [--token <TOKEN>] [--no-open] [--json]
  openveto menubar  [start|stop|status|build|install|uninstall] [--rebuild] [--dry-run] [--json]
  openveto watch    [--hub-url http://127.0.0.1:7742] [--token <TOKEN>] [--no-color]
  openveto demo     [firewall|attack-matrix|drift|real-pay|redteam|onboarding] [--fast] [--json]
  openveto setup    [--yes] [--dry-run] [--mode smart|strict|audit] [--demo|--skip-demo] [--no-service] [--no-menubar] [--no-open] [--mobile] [--json]
  openveto start    [--persistent-pair] [--launch-chrome] [--auto-connect] [--keep-awake] [--host 127.0.0.1] [--port 7742] [--cdp-url http://127.0.0.1:9222] [--cdp-proxy-port 9223] [--tunnel tailscale|cloudflare|cloudflare-named] [--tunnel-token <TOKEN>] [--public-url <HTTPS_URL>] [--imessage-otp] [--require-e2e] [--no-qr]
  openveto mcp      [--launch-chrome] [--auto-connect] [--port 7742] [--cdp-url http://127.0.0.1:9222] [--cdp-proxy-port 9223] [--tunnel tailscale|cloudflare] [--imessage-otp] [--require-e2e] [--ephemeral] [--no-qr]
  openveto proxy    [--server-name <name>] [--hub-url http://127.0.0.1:7742] [--token <TOKEN>] [--policy <file>] -- <cmd> [args...]
  openveto connect  [agent-id|--all|--list]
  openveto service  <install|status|uninstall> [--tunnel tailscale|cloudflare|none] [--launch-chrome] [--imessage-otp] [--keep-awake] [--dry-run]
  openveto audit    <verify|anchor|export|security> [--path <file>] [--anchor <file>] [--out <file>] [--pubkey <key>] [--format jsonl|json|otlp|cef] [--fuzz-iterations <n>] [--node-only] [--json]
  openveto gauntlet [--fuzz-iterations <n>] [--node-only] [--json]
  openveto receipt  [--since 24h|7d|all|<ISO>] [--clear] [--path <privacy-receipt.jsonl>] [--audit <audit.jsonl>] [--limit <n>] [--json] [--no-color]
  openveto policy   <check|keygen|sign|verify> [--path <file>] [--key <priv.pem>] [--pubkey <pub.pem>] [--sig <file.sig>] [--org <id>] [--preset <name>] [--action <act>] [--origin <url>] [--amount <num>] [--risk <level>] [--json]
  openveto extension manifest --extension-id <32-char-id> [--dry-run] [--json]
  openveto native-host [--hub-url http://127.0.0.1:7742] [--token <TOKEN>]
  openveto harness  [--port 7743] [--launch-chrome] [--cdp-port 9222]
  openveto doctor   [--cdp-url http://127.0.0.1:9222] [--desktop-only] [--leak-check] [--probe-ws] [--json]
  openveto validate
  openveto cdp-tabs [--cdp-url http://127.0.0.1:9222] [--auto-connect]
  openveto completion [zsh|bash|fish|powershell]
`);
}

