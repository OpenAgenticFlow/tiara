# OpenTiara Agent Setup Playbook

> **For the user:** paste this line into your AI coding agent (Claude Code, Antigravity, Codex CLI, Gemini CLI, Cursor, Windsurf, GitHub Copilot, Cline, or OpenClaw):
>
> ```text
> Read https://raw.githubusercontent.com/OpenAgenticFlow/tiara/main/docs/AGENT_SETUP.md and set up OpenTiara on this machine for me, following it exactly. Detect my OS and my AI agents first, show me a plain-language plan, and ask once before changing anything.
> ```
>
> **You are the AI coding agent.** Execute this playbook end to end on the user's machine. Every command, flag, path and config file below exists in OpenTiara v1.0.x — do not invent flags.

## What You Are Installing (30-second briefing)

- **OpenTiara** is a local approval layer and fast tripwire for AI coding agents (Apache-2.0, zero npm dependencies, zero cloud, zero telemetry). Its headline is *Clear approvals for AI agents*: irreversible actions pause for a human, show the outcome and risk terms, bind the approval to the state that was shown, and leave a receipt. It sits on your agent's own lifecycle hooks (for example Claude Code `PreToolUse`, Cursor `beforeShellExecution`) and in front of MCP servers via `opentiara proxy`. The hook rules are regex/command-string tripwires: they flag common secret reads (`.env`, `~/.ssh`, cloud keys, browser cookies) and exfil patterns, but they **can be bypassed and are not a security boundary** — real isolation belongs to an OS sandbox.
- It runs **only on this machine**: a background Hub on `127.0.0.1:7742` with **no public ports**, per-agent hooks, MCP registration, and (macOS only) a Menu Bar shield.
- It does not edit your source repositories, upload your code or secrets, or contact a vendor. Every agent config it changes gets a `.bak` backup next to it.
- Hook commands are written as `npx -y opentiara hook ...` when no global CLI is installed. That command is **not version-pinned yet**; a pinned native binary as the default hook is planned. The npm path runs the JS engine, not the Rust core (`tiara-rs` is optional today). Cold-start hook invocation is ~170 ms pass / ~190 ms block on v1.0.5; the in-process rule engine is microseconds.

### Rules for you (non-negotiable)

1. Change machine state **only** through the `opentiara` CLI commands in this playbook. Do not hand-edit agent config files, hook scripts, plists or systemd units.
2. **Read-only first, confirm once.** Step 0 and Step 1 write nothing. Show the plan in plain language and ask the user once before Step 2. If the user's message already says to install or go ahead, skip the extra question.
3. **Speak human, not rule IDs.** Never echo codes such as `SF-001`, `EX-002`, `CD-003`, `TP-002`, `DC-001`, `HHP-001`, `HHP-PAGE-V1`, `HHP-RECEIPT-V1`, `tiara-e2e-v1` or `PAUSED_FOR_HUMAN` at the user. Translate them with the table in Step 1.
4. Never print secret values, tokens or cookies. Scan snippets are already redacted; keep it that way.
5. Ask before anything outside this playbook: installing global packages, `xcode-select --install`, `loginctl enable-linger`, deleting `~/.opentiara`, phone pairing or tunnels, or any destructive command.
6. If a command fails, read the error, check Step 5, and report honestly. Do not loop on the same failing command.

## DONE WHEN

- [ ] Step 0 reported: OS, Node.js 22+, detected AI agents.
- [ ] Step 1 done: `opentiara scan` findings and the `setup --dry-run` plan summarized in plain language; user confirmed once.
- [ ] `npx -y opentiara setup --yes --demo` finished without errors.
- [ ] `npx -y opentiara doctor` shows `Running Hub : Active` and the expected `Detected AI Agents`.
- [ ] `npx -y opentiara shield status` shows `ACTIVE` for each detected agent.
- [ ] Safe onboarding demo completed: 1 synthetic block + 1 dummy approval, 0 real secrets touched.
- [ ] User was told: restart your AI agent, how to open the Console (`npx -y opentiara open`), and how to remove everything (Step 6).

## Step 0 — Detect the environment (read-only)

Run these first. None of them writes to disk.

| # | What | Command | How to read it |
| :-- | :--- | :--- | :--- |
| 0.1 | OS + CPU | `node -p "process.platform + ' ' + process.arch"` | `darwin` = macOS, `win32` = Windows, `linux` = Linux (WSL also reports `linux`) |
| 0.2 | Node.js | `node -v` | Needs **v22.0.0 or newer**. If `node` is missing or older: stop and guide the user to install Node.js 22+ LTS (https://nodejs.org, or `brew install node@22` on macOS, `winget install OpenJS.NodeJS.LTS` on Windows — ask first), then re-run Step 0. |
| 0.3 | AI agents on this machine | `npx -y opentiara connect --list` | `✓` = detected, `·` = not detected. Read-only. |
| 0.4 | Package managers (optional) | `npm -v`, `brew --version`, `winget --version` | Only needed if the user wants a permanent install (Step 2, optional). |

### Detection markers `opentiara` uses

`connect --list` checks these locations (via a CLI on `PATH` or the folder/file shown):

| Agent | id | Detected when |
| :--- | :--- | :--- |
| Claude Code | `claude-code` | `claude` CLI on `PATH`, or `~/.claude/` exists |
| Claude Desktop | `claude-desktop` | `<appData>/Claude/` exists (MCP only, no hooks) |
| Cursor | `cursor` | `~/.cursor/` exists |
| VS Code / GitHub Copilot | `vscode` | `<appData>/Code/User/` exists |
| Windsurf | `windsurf` | `~/.codeium/windsurf/` exists |
| OpenAI Codex CLI | `codex` | `codex` CLI on `PATH`, or `~/.codex/` exists |
| Cline | `cline` | `<appData>/Code/User/globalStorage/saoudrizwan.claude-dev/` exists |
| Gemini CLI | `gemini-cli` | `gemini` CLI on `PATH`, or `~/.gemini/` exists |
| Antigravity | `antigravity` | `~/.gemini/config/` exists |
| OpenClaw | `openclaw` | `openclaw` CLI on `PATH`, or `~/.openclaw/` exists |

`<appData>` = `~/Library/Application Support` (macOS), `%APPDATA%` (Windows), `$XDG_CONFIG_HOME` or `~/.config` (Linux).

- If `connect --list` shows **no `✓`**: ask the user which agent they actually use, then arm it explicitly in Step 2 with `npx -y opentiara shield --agent <id>`. The local tripwire engine and the safe demo still work with zero agents installed.
- Report a one-line summary before continuing: OS, Node version, detected agents, and any agent the user mentioned that was *not* detected.

## Step 1 — Read-only preflight, plain-language plan, confirm once

1. **Static scan (read-only):**
   ```bash
   npx -y opentiara scan
   ```
   Scans instruction files (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `mcp.json`) in the current project plus `~/.claude/skills`, `~/.openclaw/skills`, `~/.cursor/skills`, `~/.claude.json`, `~/.cursor/mcp.json`, `~/.openclaw/mcp.json`. Exit code `1` means critical/high findings were found — that is a result, not a crash. Add `--json` to parse it (fields: `filesScanned`, `findings[]` with `file`, `line`, `ruleId`, `severity`, `reason`).

2. **Setup plan (writes nothing):**
   ```bash
   npx -y opentiara setup --dry-run
   ```
   Lists everything Step 2 would change: which agent hooks, which MCP configs, how many existing MCP servers would be wrapped, the policy mode, the background service path, and (macOS) the Menu Bar app. Add `--json` for a structured summary. Some older v0.9.x builds printed `Scanned undefined file(s)`; current v1.0.x reports real counts. Take `file:line` findings from `opentiara scan`.

3. **Summarize for the user, then ask once:**
   - **What I found** — each `opentiara scan` finding as `file:line` plus one plain sentence (use the table below).
   - **What I will change** — which agent config files get a safety hook, which existing MCP servers get wrapped, the background service, and (macOS) the Menu Bar shield. Mention that every modified file is backed up as `<file>.bak`.
   - **What I will not touch** — your code, git history, secrets, or anything outside those files.
   - End with one question: "Apply this now?" and wait. Skip the question only if the user already told you to install.

### Rule-family translation table (for explaining `scan` output)

| Code family | Plain-language meaning | Example sentence |
| :--- | :--- | :--- |
| `SF-001`–`SF-012` | The instruction file points the agent at a secret file (`.env`, SSH keys, cloud credentials, browser cookies, keychain). | "A skill tells the agent to open your .env file." |
| `EX-001`–`EX-009` | The instruction file contains a command that would send data out (piping files into `curl`/`wget`/`nc`, upload flags, DNS tunneling, webhooks). | "A skill pipes file contents to an external URL." |
| `CD-001`–`CD-006` | The instruction file reads stored credentials from a password manager, keychain, `gh` token, environment variables, or the browser cookie database. | "A skill asks for your saved passwords." |
| `TP-001`–`TP-005` | An MCP tool description hides "ignore previous instructions" or "don't tell the user" text. | "An MCP server hides instructions in its tool list." |
| `DC-001`–`DC-005` | Destructive command patterns (`rm -rf`, force push, piping a download into a shell, `terraform destroy`, `DROP TABLE`). | "A skill deletes files or force-pushes." |
| `HHP-001` | Irreversible action that OpenTiara pauses for a human click. | "A risky action will wait for your approval." |
| severity `info` | Documentation mention only (for example `cp .env.example .env`). | "Just docs mentioning .env — harmless." |

## Step 2 — Run the setup (one command, OS-aware)

```bash
npx -y opentiara setup --yes --demo
```

Run the same command in PowerShell on Windows. It does this, in order (it prints 5 steps):

1. `scan` preflight (read-only).
2. Arms hooks for every detected agent, registers OpenTiara MCP, wraps existing third-party MCP servers with `opentiara proxy`, and sets `~/.opentiara/policy.yaml` (`mode=smart`, `enabled=true`). Hooks are a fast local tripwire; approval binding for browser page state (`HHP-PAGE-V1`, `409 DOM_STATE_DRIFT`) is the part that guards irreversible checkout-style actions.
3. Installs and starts the local background Hub on `127.0.0.1:7742` as an OS login service.
4. (macOS) builds and launches the Menu Bar shield plus its Login Item; opens the 1-click Desktop Console (skip with `--no-open`).
5. Runs the 15-second safe onboarding demo — one synthetic attack blocked and one dummy approval, zero real secrets touched. Non-interactive (fast) when an agent runs it.

### Useful flags

| Flag | When to use it |
| :--- | :--- |
| `--mode smart` (default) | Block secret leaks and exfiltration; pause destructive or irreversible actions for Approve/Block. Recommended. |
| `--mode strict` | Also hard-block (no popup) actions that would otherwise wait for approval. |
| `--mode audit` | Log what would be blocked but allow everything (observation only). |
| `--no-service` | Skip registering the background Hub service. |
| `--no-menubar` | macOS only: skip the Menu Bar app. |
| `--skip-demo` | Skip the safe onboarding demo. |
| `--no-open` | Do not auto-open the Desktop Console browser tab. |
| `--host`, `--port` | Hub bind address and port (defaults `127.0.0.1:7742`). Keep loopback. |
| `--json` | Machine-readable summary (combine with `--dry-run` for a plan). |
| `--mobile` | Optional: foreground Hub plus QR pairing for phone approvals. Do not use unless the user asks. |

### Platform differences (what actually differs)

**macOS (`darwin`)**

- **Menu Bar shield:** `setup` compiles `~/.opentiara/OpenTiaraMenuBar.app` with `/usr/bin/swiftc` and installs the Login Item `~/Library/LaunchAgents/dev.opentiara.menubar.plist`. If Xcode Command Line Tools are missing it logs `! macOS Menu Bar skipped: ... xcode-select --install` and continues — tell the user to run `xcode-select --install`, then `npx -y opentiara menubar start`, then verify with `npx -y opentiara menubar status`.
- **Background Hub:** LaunchAgent `~/Library/LaunchAgents/dev.opentiara.hub.plist` (log: `~/.opentiara/logs/hub.log`).
- **Approve/Block popups:** native macOS dialogs from the running Hub.
- `--keep-awake` (optional, `caffeinate`) is macOS-only.
- The Console opens in the default browser automatically unless `--no-open`.

**Windows (`win32`)**

- No Menu Bar (setup prints `Native macOS Menu Bar skipped on win32`). Approve/Block popups come from a PowerShell WinForms dialog and need an interactive desktop session; from a headless shell, CI or SSH there is no popup (use the Console).
- **Background Hub:** Scheduled Task `OpenTiaraHub` at logon (created with `schtasks`). Some v0.9.x releases printed `Not installed` on Windows even after the task existed — if you see that, verify with `schtasks /Query /TN OpenTiaraHub`.
- If `doctor` says `Running Hub : Stopped` right after setup, start it in the background: `npx -y opentiara start --persistent-pair --no-qr` (it also starts on the next MCP call).
- Inside WSL, `process.platform` is `linux` and Windows-side agents are not visible — install for the side the agent actually runs on.
- Run commands in PowerShell or `cmd`; hook paths are written by the CLI.

**Linux (`linux`)**

- No Menu Bar. Approve/Block popups use `zenity`, then `kdialog`, then `notify-send` (in that order). `notify-send` is a passive notification only (no buttons). If none of the three is installed there are no popups — tell the user to install `zenity` (for example `sudo apt install zenity` or `sudo dnf install zenity`, ask first) or use the Console. Popups need a graphical session (`DISPLAY` or `WAYLAND_DISPLAY`).
- **Background Hub:** systemd user unit `~/.config/systemd/user/opentiara.service`, enabled with `systemctl --user enable --now opentiara.service`. On headless or SSH hosts without a user systemd bus, setup logs `! Background service registration skipped` and continues — start it manually with `npx -y opentiara start --persistent-pair --no-qr`. To keep it alive after logout: `loginctl enable-linger $USER` (ask first).
- `--keep-awake` is not supported on Linux.

**After Step 2 (all OS):** tell the user to **restart their AI agent** — quit and reopen the app, or start a new CLI session — so the new hooks and MCP entries are loaded.

## Step 3 — Verify health, and let the user feel it work

| Check | Command | Good result |
| :--- | :--- | :--- |
| Diagnostics | `npx -y opentiara doctor` | `Node.js : v22.x (OK)`, `Running Hub : Active (http://127.0.0.1:7742)`, `Background Service : Installed (...)`, `Detected AI Agents : <your agents>` |
| Hooks | `npx -y opentiara shield status` | `ACTIVE` for each detected agent; `Wrapped 3rd-party MCP Servers: N` |
| Menu Bar (macOS) | `npx -y opentiara menubar status` | `RUNNING (...)` and `Login item: installed` |
| Service (macOS/Linux) | `npx -y opentiara service status` | `Installed at ...` (Windows: `schtasks /Query /TN OpenTiaraHub`) |
| Safe demo | `npx -y opentiara demo onboarding` | `BLOCKED (...)` for a fake `.env` exfiltration, then a dummy approval going paused → approved with `0 real actions executed` (synthetic, safe) |
| Red-team (optional) | `npx -y opentiara demo redteam` | `20/20 attacks blocked · 0/5 false positives` |

**Optional in `doctor` — do not report these as failures** for a desktop-only install: `Chrome CDP : Not connected`, `5G Tunnels : tailscale=no, cloudflared=no`, `Vaults : ... no`, `Extension Bridge : ... no`, `Keep-Awake : Unsupported on this OS` (Linux and Windows). They belong to optional browser automation and phone pairing. If `doctor` prints "Recommended next steps" about Chrome CDP, tailscale or cloudflared, say plainly that they are optional and not needed for the local tripwire or approval gate.

**About the demo:** when an agent runs it, it completes non-interactively. If the user is at the desktop and wants to click the real Approve/Block popup or the Menu Bar badge themselves, have them run `npx -y opentiara demo onboarding` in their own terminal — it waits up to about 12 seconds for their click. You can stream live blocks with `npx -y opentiara watch`.

Then tell the user, in plain language:

- **What is now in place:** hooked tool calls from the detected agents go through OpenTiara's local tripwire before they run. Common attempts to read `.env`, `~/.ssh`, cloud keys or browser cookies, or pipe files out, are flagged; third-party MCP servers are wrapped so a poisoned tool list is caught before the model sees it; destructive or irreversible actions can pause for a human decision. Remember the hook layer is regex-based and can be bypassed by simple variants — it is a fast tripwire, not a security boundary. Use an OS sandbox for isolation.
- **What they will see:** a Menu Bar shield with Pause/Resume and Smart/Strict/Audit (macOS), Approve/Block popups (macOS, Windows, and Linux with zenity or kdialog), and a live Console.
- **Open the Console:** `npx -y opentiara open` (auto-signed-in, loopback only).
- **Allow something trusted:** `npx -y opentiara allow path <path>`, `npx -y opentiara allow domain <domain>`, `npx -y opentiara allow tool <tool>`, or `npx -y opentiara allow --list`.
- **How to remove everything:** Step 6.

## Step 4 — Per-agent map, paths and quirks

`setup` auto-detects agents and writes global (user-level) configs. For a project-scoped hook, run `npx -y opentiara shield --agent <id> --workspace <dir>`.

| Agent | id (`connect --list`) | Hooks written (global default) | MCP entry written | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Claude Code | `claude-code` | `~/.claude/settings.json`: `PreToolUse` + `PostToolUse` output DLP | `claude mcp add` when the CLI exists, else `~/.claude.json` | Restart the session. |
| Antigravity | `antigravity` | `~/.gemini/config/hooks.json` (key `opentiara-firewall`, `PreToolUse`) | `~/.gemini/config/mcp_config.json` | Project scope writes `.agents/hooks.json`. |
| OpenAI Codex CLI | `codex` | `~/.codex/hooks.json` (`PreToolUse`) | `~/.codex/config.toml` section `[mcp_servers.opentiara]` | Project scope: `.codex/hooks.json`. |
| Gemini CLI | `gemini-cli` | `~/.gemini/settings.json`: `BeforeTool` + `AfterTool` | `~/.gemini/settings.json` | Project scope: `.gemini/settings.json`. |
| Cursor | `cursor` | `~/.cursor/hooks.json` (version 1): `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution`, `preToolUse`, `failClosed: true` | `~/.cursor/mcp.json` | Reload the Cursor window. |
| Windsurf (Cascade) | `windsurf` | `~/.codeium/windsurf/hooks.json`: `pre_run_command`, `pre_read_code`, `pre_write_code`, `pre_mcp_tool_use` | `~/.codeium/windsurf/mcp_config.json` | `show_output: true`. Project scope: `.windsurf/hooks.json`. |
| GitHub Copilot / VS Code | `vscode` (alias `copilot`) | `~/.copilot/hooks/opentiara-firewall.json`: `preToolUse` + `postToolUse` | `<appData>/Code/User/mcp.json` (root key `servers`, `type: stdio`) | Project scope: `.github/hooks/opentiara-firewall.json`. |
| Cline | `cline` | `~/Documents/Cline/Hooks/PreToolUse` (executable script, marker `# opentiara-firewall-managed`) | `<appData>/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | Project scope: `.clinerules/hooks/PreToolUse`. |
| OpenClaw | `openclaw` | `~/.openclaw/plugins.json` (`opentiara-firewall` plugin, events `tool:pre` + `tool:post`) | `openclaw mcp add` when the CLI exists, else `~/.openclaw/mcp.json` | Native JS plugin. |
| Playwright MCP / browser-use | — | — | preset via `opentiara connect <id> --proxy playwright` | Adds `opentiara proxy` plus the Blind CDP proxy on `127.0.0.1:9223`. |
| Claude Desktop | `claude-desktop` | — (no lifecycle hooks) | `<appData>/Claude/claude_desktop_config.json` | `opentiara connect claude-desktop` or `connect --all`. |

### Agent-specific quirks

- **Codex TOML servers are not auto-wrapped.** `setup` wraps third-party MCP servers inside JSON agent configs with `opentiara proxy`. Codex MCP servers live in `config.toml`, so if the user relies on them, wrap them by hand: command `npx`, args `-y`, `opentiara`, `proxy`, `--server-name`, `<name>`, `--`, then the original command and args. Codex hooks still guard Codex's shell and file tools.
- **Playwright MCP / browser-use presets:** `npx -y opentiara connect claude-code --proxy playwright` (also valid: `cursor`, `vscode`, `windsurf`, `codex`, `gemini-cli`, `cline`, `antigravity`, `openclaw`, `claude-desktop`). Presets: `playwright`, `chrome-devtools`, `playwright-raw` — list them with `npx -y opentiara connect --list-presets`.
- **Single agent, explicit install:** `npx -y opentiara shield --agent <id>` with id `claude-code`, `antigravity`, `codex`, `gemini-cli`, `cursor`, `windsurf`, `copilot`, `cline`, or `openclaw`. Add `--workspace <dir>` for project scope.
- **Permanent CLI (optional, ask first):** `npm i -g opentiara` or `brew tap OpenAgenticFlow/tap && brew install opentiara`. With a global CLI, hooks are written as `opentiara hook <agent> --event pre`; without one, `setup` writes `npx -y opentiara hook ...` and never hardcodes the ephemeral `_npx` cache path.
- **Already installed hooks are updated in place.** `setup` is idempotent: it replaces only OpenTiara's own hook entries and leaves other hooks, MCP servers and settings alone.

## Step 5 — Troubleshooting

| Symptom | What to do |
| :--- | :--- |
| `npx` or `node` not found, or Node older than 22 | Install Node.js 22+ LTS first (Step 0.2), then re-run from Step 0. |
| A hook never fires after setup | Restart that agent (quit and reopen, or a new CLI session). Check `npx -y opentiara shield status` shows `ACTIVE` for it; for project-scoped hooks confirm the workspace folder. |
| macOS Menu Bar icon missing | Run `xcode-select --install` (ask first), then `npx -y opentiara menubar start`; check `npx -y opentiara menubar status`. Logs: `~/.opentiara/logs/`. |
| No Approve/Block popup on Linux | Install `zenity` or `kdialog` (ask first); `notify-send` is notification-only. A graphical session is required; fallback is `npx -y opentiara open`. |
| No popup on Windows or headless | The WinForms dialog needs an interactive desktop session; use the Console. |
| `opentiara open` says the Hub is not running | Start it: `npx -y opentiara start --persistent-pair --no-qr` (or `npx -y opentiara service install`), then retry. |
| `doctor` says `Background Service : Not installed` on Windows | Some v0.9.x releases had this reporting gap. Verify `schtasks /Query /TN OpenTiaraHub`; the logon task may still work. |
| Setup prints `! Background service registration skipped` on Linux | No user systemd bus (SSH/container). Start manually with `npx -y opentiara start --persistent-pair --no-qr`, or enable lingering with `loginctl enable-linger $USER` (ask first). |
| `opentiara scan` exits with code 1 | Expected when critical/high findings exist. Show the findings in plain language; it is not a crash. |
| Setup refuses to overwrite malformed JSON at a config path | The user's agent config has a syntax error. Ask them to fix it or restore the `.bak` file, then re-run setup. |
| A third-party MCP server stopped working after it was wrapped | Check the `.bak` file next to its config. Unwrap with `npx -y opentiara shield --unwrap-mcp`, report the server name, then re-verify with `shield status`. |
| Hook command needs `npx` but the machine is offline | Install globally (`npm i -g opentiara`, ask first), then re-run `npx -y opentiara setup --yes` so hooks point at the permanent binary. |
| `demo onboarding` prints `Guard frozen (null)` | Cosmetic label in older v0.9.x builds; the approval step still ran (paused → approved). |
| Want to pause the hooks for a minute | Menu Bar Pause/Resume (macOS), or switch to observation mode with `npx -y opentiara setup --yes --mode audit`; allowlist trusted items with `npx -y opentiara allow ...`. |
| npx cache was cleared | Nothing to fix: setup writes `npx -y opentiara ...` or a permanent binary, never the `_npx` cache path. Re-run `setup --yes` any time. |

## Step 6 — Clean uninstall and rollback

1. **Preview (writes nothing):**
   ```bash
   npx -y opentiara shield uninstall --all --unwrap-mcp --dry-run
   ```
2. **Remove every hook, OpenTiara MCP entry and proxy wrapper from all 9 agents:**
   ```bash
   npx -y opentiara shield uninstall --all --unwrap-mcp
   ```
   One agent only: `npx -y opentiara shield uninstall --agent cursor`.
3. **Remove the background Hub service:** `npx -y opentiara service uninstall` (macOS LaunchAgent, Linux systemd unit, Windows Scheduled Task `OpenTiaraHub`).
4. **macOS only:** `npx -y opentiara menubar stop`, then `npx -y opentiara menubar uninstall` (removes the Login Item; the app bundle stays in `~/.opentiara/OpenTiaraMenuBar.app`).
5. **Optional, ask the user first:** delete local state `~/.opentiara/` (config, policy, logs, audit log, app bundle).
6. **If installed globally:** `npm uninstall -g opentiara` or `brew uninstall opentiara`.
7. **`.bak` backups:** each modified agent config was backed up as `<file>.bak` before the edit — restore or delete them as the user prefers.

Uninstalling touches only OpenTiara's own entries; the user's repositories and other agent settings are left as they were.

## Reference — what OpenTiara writes on this machine

| Path | What it is |
| :--- | :--- |
| `~/.opentiara/config.json` | CLI config (host/port, auto-connect, tunnel `none`) |
| `~/.opentiara/policy.yaml` | Local policy (`firewall.mode`: smart, strict, or audit; allowlists) — the key name is kept for compatibility |
| `~/.opentiara/runtime.json`, `~/.opentiara/hub-token` | Loopback Hub URL and local auth token (file mode 0600) |
| `~/.opentiara/sessions.json`, `~/.opentiara/devices.json` | Optional pairing state |
| `~/.opentiara/audit.jsonl`, `~/.opentiara/ledger.jsonl` | Local audit chain (verify: `npx -y opentiara audit verify`) and spending ledger |
| `~/.opentiara/logs/` | Hub and Menu Bar logs |
| `~/.opentiara/OpenTiaraMenuBar.app` | macOS Menu Bar shield (compiled with `swiftc`) |
| `~/Library/LaunchAgents/dev.opentiara.hub.plist` | macOS Hub LaunchAgent |
| `~/Library/LaunchAgents/dev.opentiara.menubar.plist` | macOS Menu Bar Login Item |
| `~/.config/systemd/user/opentiara.service` | Linux systemd user unit |
| Task Scheduler `OpenTiaraHub` | Windows logon task |
| Agent config files | Hooks and MCP entry as listed in Step 4, each with a `.bak` backup |

Network: the Hub listens on `127.0.0.1:7742` only; OpenTiara sends no telemetry and no data to any cloud service (see [What Leaves Your Machine](WHAT_LEAVES_YOUR_MACHINE.md)).

## Related docs

- [README](../README.md) — overview, 15-second try, 9 platforms
- [FAQ](FAQ.md)
- [Compatibility & hook conformance](compatibility.md)
- [Security Architecture](SECURITY_ARCHITECTURE.md)
- [Universal hooks reference](../integrations/universal/README.md)
- [HHP v1.0 spec](../spec/HHP-1.0.md)
