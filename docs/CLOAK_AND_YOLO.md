# Safe YOLO Sandbox & Zero-Cert Local LLM Cloak Proxy (`v0.11`)

OpenTiara `v0.11` adds two defense-in-depth primitives with **zero npm dependencies**, **zero Docker/VM overhead**, and **zero MITM certificates**:

1. **`opentiara yolo`** — OS-kernel confinement (`sandbox-exec` Seatbelt on macOS, `bwrap` Bubblewrap on Linux) so you can run autonomous coding agents (`claude --dangerously-skip-permissions`, `codex --yolo`, `gemini --yolo`) without risking `.env`, `~/.ssh`, cloud keys, browser cookies, or your own firewall hooks.
2. **`opentiara cloak`** — Zero-cert local LLM egress proxy (`/llm/anthropic/*`, `/llm/openai/*`, `/llm/gemini/*` on strict loopback `127.0.0.1:7742`) that replaces secrets and PII with deterministic, RAM-only `{{TIARA_*_N}}` placeholders before requests leave your machine and seamlessly rehydrates them in streaming SSE responses.

## 1. Safe YOLO (`opentiara yolo`)

```bash
# Run self-test with disposable canary files (verifies kernel enforcement)
npx -y opentiara yolo --self-test

# Inspect the generated Seatbelt profile or Bubblewrap command
npx -y opentiara yolo --dry-run

# Run Claude Code autonomously inside the OS-kernel sandbox + LLM Cloak
npx -y opentiara yolo --cloak -- claude --dangerously-skip-permissions

# Offline / loopback-only mode (zero outbound internet except localhost)
npx -y opentiara yolo --loopback-only -- node scripts/build.mjs
```

### What the kernel denies by default

- **Read + Write denied**: `~/.ssh` (read-only `known_hosts` and `config` remain readable), `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.config/gh`, `~/.opentiara`, `~/.terraform.d`, `~/.npmrc`, `~/.netrc`, `~/.pypirc`, `~/.git-credentials`, `~/.vault-token`, `~/.docker/config.json`, macOS Keychain & Messages, and Chrome/Brave/Edge/Firefox profile stores.
- **Dotenv denied**: `.env` and `.env.*` (templates `.env.example`, `.env.sample`, `.env.template` remain readable unless `--allow-dotenv` is passed).
- **Write denied (self-defense)**: `~/.claude/settings*.json`, `~/.gemini/config/hooks.json`, `~/.codex/hooks.json`, `<workspace>/.mcp.json`, `<workspace>/.git/hooks`, and workspace agent hook files.

## 2. Zero-Cert Local LLM Cloak Proxy (`opentiara cloak`)

No root CA or MITM certificate installation is required. Simply point your agent at the local OpenTiara Hub loopback endpoints:

```bash
# Print shell exports for zsh/bash/fish/pwsh
eval "$(npx -y opentiara cloak env)"

# Check cloaked round-trip counts for the last 24h
npx -y opentiara cloak status

# Run an offline synthetic cloak + split-chunk streaming rehydration test
npx -y opentiara cloak test
```

### Security invariants

- **RAM-only vault (`CloakVault`)**: ephemeral in-memory map (30 min TTL, 2,048 max entries, zeroized on Hub stop). Raw secrets and PII are never written to disk.
- **Fixed upstream allowlist**: `/llm/anthropic/*` → `api.anthropic.com`, `/llm/openai/*` → `api.openai.com`, `/llm/gemini/*` → `generativelanguage.googleapis.com`. No header-driven SSRF.
- **Loopback + CSRF enforced**: requests with non-loopback remote addresses, forwarding headers (`X-Forwarded-For`, `CF-Connecting-IP`, `Tailscale-User-Login`), or browser `Origin` headers are rejected with `403`.
- **Real-auth `401` safeguard**: provider auth headers (`Authorization`, `x-api-key`, `x-goog-api-key`) pass through untouched. An upstream `401` is never auto-unmasked or retried with raw values.
- **Policy modes**: set `firewall.cloak_mode` to `auto` (default: mask & forward), `block` (`403 TIARA_CLOAK_BLOCKED`), or `ask` (`409 TIARA_CLOAK_APPROVAL_REQUIRED`).
- **Privacy Receipt integration**: every cloaked request logs a masked-only `llm_cloak` event to `~/.opentiara/privacy-receipt.jsonl`, surfaced in `npx -y opentiara receipt`.
- **Pure-Rust `tiara-sandbox` parity**: both primitives are also compiled natively in `tiara-rs` with `zeroize::Zeroizing<String>` RAM wiping (`tiara-rs yolo --self-test`, `tiara-rs cloak test`).
