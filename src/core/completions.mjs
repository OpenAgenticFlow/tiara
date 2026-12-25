/**
 * Zero-dependency shell completion generator for `opentiara completion [zsh|bash|fish|powershell]`.
 */

export const SUPPORTED_COMPLETION_SHELLS = Object.freeze(["zsh", "bash", "fish", "powershell"]);

const TOP_COMMANDS = Object.freeze([
  ["shield", "Install or manage the real-time AI agent exfiltration firewall"],
  ["hook", "Run universal multi-agent lifecycle firewall hook (stdin/stdout JSON)"],
  ["allow", "Manage firewall allowlists (path/domain/tool) in policy.yaml"],
  ["scan", "Static audit of SKILL.md, CLAUDE.md, AGENTS.md, and MCP configs"],
  ["lock", "Inspect or reset MCP Rug-Pull schema lockfile pins (mcp-lock.json)"],
  ["yolo", "Run any AI agent inside an OS-kernel Safe YOLO sandbox (Seatbelt/bwrap)"],
  ["cloak", "Zero-cert local LLM Cloak Proxy exports, status, and round-trip test"],
  ["score", "Compute 0-100 Repo Trust Scorecard and Shields.io badge"],
  ["open", "Open the local OpenTiara Desktop Console in 1 click (auto-signed-in)"],
  ["menubar", "Launch or manage the native macOS Menu Bar shield agent"],
  ["watch", "Stream real-time Little Snitch firewall blocks from the local Hub"],
  ["demo", "Run the 15-second safe synthetic agent exfiltration firewall demo"],
  ["setup", "30-second interactive setup wizard"],
  ["start", "Start the OpenTiara Human Sidecar Hub"],
  ["mcp", "Run MCP stdio bridge for AI agents"],
  ["proxy", "Wrap any upstream MCP server with OpenTiara action policy & approval proxy"],
  ["connect", "Auto-configure MCP in detected AI agents"],
  ["service", "Install, check, or uninstall background daemon"],
  ["audit", "Verify or export SHA-256 hash-chained audit log"],
  ["receipt", "Show the human-readable Privacy Receipt (what the AI read, shared, or saved)"],
  ["policy", "Evaluate declarative policy.yaml rules"],
  ["extension", "Generate Chrome MV3 Native Messaging manifest"],
  ["native-host", "Run Chrome Native Messaging stdio bridge"],
  ["harness", "Launch local 2FA / Passkey / Turnstile test sandbox"],
  ["doctor", "Run diagnostics and optional zero-leak canary check"],
  ["validate", "Validate declarative workflow manifests"],
  ["cdp-tabs", "List connected Chrome CDP page tabs"],
  ["completion", "Generate shell completion script (zsh/bash/fish/powershell)"],
]);

const SUBCOMMAND_ARGS = Object.freeze({
  shield: ["status", "uninstall", "--all", "--wrap-mcp", "--unwrap-mcp", "--mode", "--agent", "--workspace", "--project", "--policy", "--dry-run", "--json"],
  hook: ["antigravity", "claude-code", "codex", "gemini-cli", "cursor", "windsurf", "vscode", "copilot", "cline", "--event"],
  allow: ["path", "domain", "tool", "--remove", "--list", "--policy", "--json"],
  scan: ["--no-defaults", "--json"],
  lock: ["list", "status", "approve", "reset", "--all", "--path", "--json"],
  yolo: ["--cloak", "--loopback-only", "--allow-dotenv", "--allow-path", "--hub-url", "--dry-run", "--self-test", "--json"],
  cloak: ["env", "status", "test", "--shell", "--hub-url", "--json"],
  score: ["--badge", "--fail-under", "--policy", "--lock", "--json", "--no-color"],
  open: ["--ticket", "--view", "--hub-url", "--token", "--no-open", "--json"],
  menubar: ["start", "stop", "status", "build", "install", "uninstall", "--rebuild", "--dry-run", "--json"],
  watch: ["--hub-url", "--token", "--no-color"],
  demo: ["firewall", "redteam", "onboarding", "--fast", "--json", "--no-color"],
  setup: ["--yes", "--dry-run", "--mode", "--demo", "--skip-demo", "--no-service", "--no-menubar", "--no-open", "--mobile", "--json"],
  start: [
    "--persistent-pair",
    "--launch-chrome",
    "--auto-connect",
    "--keep-awake",
    "--host",
    "--port",
    "--cdp-url",
    "--cdp-proxy-port",
    "--tunnel",
    "--tunnel-token",
    "--public-url",
    "--imessage-otp",
    "--require-e2e",
    "--no-qr",
  ],
  mcp: [
    "--launch-chrome",
    "--auto-connect",
    "--port",
    "--cdp-url",
    "--cdp-proxy-port",
    "--tunnel",
    "--imessage-otp",
    "--require-e2e",
    "--ephemeral",
    "--elicitation-interop",
    "--no-qr",
  ],
  proxy: ["--server-name", "--hub-url", "--token", "--policy", "--bridge-elicitation", "--elicitation-takeover"],
  connect: [
    "--all",
    "--list",
    "--list-presets",
    "--proxy",
    "--cdp-proxy-port",
    "--bridge-elicitation",
    "playwright",
    "chrome-devtools",
    "playwright-raw",
    "claude-code",
    "claude-desktop",
    "cursor",
    "vscode",
    "windsurf",
    "codex",
    "cline",
    "gemini-cli",
    "antigravity",
    "openclaw",
  ],
  service: ["install", "status", "uninstall", "--tunnel", "--launch-chrome", "--imessage-otp", "--keep-awake", "--dry-run", "--json"],
  audit: ["verify", "anchor", "export", "security", "--path", "--anchor", "--out", "--pubkey", "--format", "--fuzz-iterations", "--json"],
  receipt: ["--since", "--all", "--clear", "--path", "--audit", "--limit", "--json", "--no-color"],
  policy: ["check", "keygen", "sign", "verify", "--path", "--key", "--pubkey", "--sig", "--org", "--out-dir", "--preset", "--action", "--origin", "--amount", "--risk", "--json"],
  extension: ["install", "manifest", "path", "status", "--extension-id", "--browser", "--host-path", "--dry-run", "--json"],
  "native-host": ["--hub-url", "--token"],
  harness: ["--port", "--launch-chrome", "--cdp-port"],
  doctor: ["--cdp-url", "--desktop-only", "--leak-check", "--probe-ws", "--json"],
  validate: [],
  "cdp-tabs": ["--cdp-url", "--auto-connect"],
  completion: ["zsh", "bash", "fish", "powershell"],
});

export function detectDefaultShell({ env = process.env, platform = process.platform } = {}) {
  if (platform === "win32") return "powershell";
  const shellPath = String(env?.SHELL || "").toLowerCase();
  if (shellPath.includes("zsh")) return "zsh";
  if (shellPath.includes("fish")) return "fish";
  if (shellPath.includes("pwsh") || shellPath.includes("powershell")) return "powershell";
  return "bash";
}

function renderZshCompletion() {
  const cmdSpecs = TOP_COMMANDS.map(([name, desc]) => `    '${name}:${desc.replace(/'/g, "'\\''")}'`).join("\n");
  const caseBranches = Object.entries(SUBCOMMAND_ARGS)
    .map(([cmd, opts]) => {
      const words = opts.map((o) => `'${o}'`).join(" ");
      return `    ${cmd})\n      _values '${cmd} options' ${words || "''"}\n      ;;`;
    })
    .join("\n");

  return `#compdef opentiara
# OpenTiara zsh completion — load with: eval "$(opentiara completion zsh)"

_opentiara() {
  local -a commands
  commands=(
${cmdSpecs}
  )

  if (( CURRENT == 2 )); then
    _describe -t commands 'opentiara command' commands
    return
  fi

  case "$words[2]" in
${caseBranches}
  esac
}

compdef _opentiara opentiara
`;
}

function renderBashCompletion() {
  const topList = TOP_COMMANDS.map(([name]) => name).join(" ");
  const caseBranches = Object.entries(SUBCOMMAND_ARGS)
    .map(([cmd, opts]) => `    ${cmd})\n      COMPREPLY=( $(compgen -W "${opts.join(" ")}" -- "$cur") )\n      return 0\n      ;;`)
    .join("\n");

  return `# OpenTiara bash completion — load with: eval "$(opentiara completion bash)"

_opentiara_completions() {
  local cur cmd
  cur="\${COMP_WORDS[COMP_CWORD]}"
  cmd="\${COMP_WORDS[1]}"

  if [[ \${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${topList} --help" -- "$cur") )
    return 0
  fi

  case "$cmd" in
${caseBranches}
  esac
}

complete -F _opentiara_completions opentiara
`;
}

function renderFishCompletion() {
  const lines = [
    "# OpenTiara fish completion — load with: opentiara completion fish | source",
    "complete -c opentiara -f",
  ];
  for (const [cmd, desc] of TOP_COMMANDS) {
    lines.push(`complete -c opentiara -n "__fish_use_subcommand" -a "${cmd}" -d "${desc}"`);
  }
  for (const [cmd, opts] of Object.entries(SUBCOMMAND_ARGS)) {
    for (const opt of opts) {
      if (opt.startsWith("--")) {
        lines.push(`complete -c opentiara -n "__fish_seen_subcommand_from ${cmd}" -l "${opt.slice(2)}"`);
      } else {
        lines.push(`complete -c opentiara -n "__fish_seen_subcommand_from ${cmd}" -a "${opt}"`);
      }
    }
  }
  return `${lines.join("\n")}\n`;
}

function renderPowerShellCompletion() {
  const topWords = TOP_COMMANDS.map(([name]) => `'${name}'`).join(", ");
  const mapEntries = Object.entries(SUBCOMMAND_ARGS)
    .map(([cmd, opts]) => `    '${cmd}' = @(${opts.map((o) => `'${o}'`).join(", ")})`)
    .join("\n");

  return `# OpenTiara PowerShell completion — load with: opentiara completion powershell | Out-String | Invoke-Expression
Register-ArgumentCompleter -Native -CommandName opentiara -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $tokens = @($commandAst.CommandElements | ForEach-Object { $_.ToString() })
  $topCommands = @(${topWords}, '--help')
  $subArgs = @{
${mapEntries}
  }

  $candidates = if ($tokens.Count -le 2) {
    $topCommands
  } elseif ($subArgs.ContainsKey($tokens[1])) {
    $subArgs[$tokens[1]]
  } else {
    @()
  }

  $candidates | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
`;
}

export function generateShellCompletion(shell) {
  const normalized = String(shell || "").trim().toLowerCase();
  if (normalized === "zsh") return renderZshCompletion();
  if (normalized === "bash") return renderBashCompletion();
  if (normalized === "fish") return renderFishCompletion();
  if (normalized === "powershell" || normalized === "pwsh") return renderPowerShellCompletion();
  throw new Error(
    `Unsupported shell "${shell}". Supported shells: ${SUPPORTED_COMPLETION_SHELLS.join(", ")}.`,
  );
}
