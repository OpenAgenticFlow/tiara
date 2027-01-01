# AI Privacy Receipt & Monitoring (Phase 1)

OpenTiara's local tripwire answers *"what did the AI try to leak?"*. The **Privacy Receipt** answers the other everyday question:

> *"Which personal data did my AI coding agent read, send to a tool or MCP server, or save into its memory?"*

Phase 1 is **observe-only, local-only, and zero-telemetry**: nothing is blocked, nothing leaves your machine, and the receipt stores only masked previews and truncated hashes rather than raw personal data.

```bash
npx -y opentiara receipt                 # last 24h, plain-language summary
npx -y opentiara receipt --since 7d      # 7-day window (also 30m / ISO date / --all)
npx -y opentiara receipt --json          # machine-readable TIARA-PRIVACY-RECEIPT-V1
```

The same summary is shown in the Desktop Console (`npx -y opentiara open` → **MCP Wire & Audit** → **Privacy Receipt**) and served from the local Hub at `GET /api/privacy/receipt?since=24h`.

## What Phase 1 observes

| Category | Rule IDs | How it is detected |
| :--- | :--- | :--- |
| Email address | `PII-001` | Regex + placeholder/asset-extension guards (`user@example.com`, `git@github.com`, `icon@2x.png` ignored) |
| Phone number | `PII-002` | International / US / Korean formats + digit-count, IPv4, version-tuple guards |
| US SSN | `PII-003` | `NNN-NN-NNNN` + SSA validity rules (no `000`/`666`/`900+` area, non-zero group/serial) |
| Korean resident registration number | `PII-004` | `YYMMDD-GNNNNNN` + real calendar date and gender-digit check |
| Payment card number | `PII-005` | 13–19 digits, network prefix `2–6`, **Luhn check**, rejects repeated/sequential digits |
| Street address | `PII-006` | US `123 Main Street`-style + Korean `…구 …로 123` road addresses |
| Labeled date of birth | `PII-007` | `dob: 1990-05-04`, `생년월일 1990.05.04`, … |
| Labeled passport number | `PII-008` | `passport no: AB1234567`, `여권번호 …` |

All regexes are compiled through `assertLinearSafeRegex` (linear-time safe), have **zero runtime dependencies**, and do not include the raw match in logs. Each finding stores only:

- `ruleId` / `type` / `severity`
- masked preview (e.g. `j***@a***.io`, `••••1111`)
- character `length`
- truncated SHA-256 `hash` (16 hex chars) for correlation
- `count`

### Where observation happens

- **Pre-tool** (`PreToolUse` / universal hook):
  - personal data in **MCP tool arguments** → "shared with MCP server `<server>/<tool>`"
  - personal data in **WebFetch / http_request** URL or body → "sent to `<host>`"
  - personal data in **shell commands** (e.g. `echo "..." >> CLAUDE.md`)
  - personal data written into regular files (`Write` / `Edit` content)
  - reads of **personal-document-looking files** (`passport`, `운전면허`, `bank_statement`, `paystub`, `주민등록등본`, …)
- **Post-tool** (`PostToolUse` / universal hook): personal data present in **tool output** (what the AI just read)
- **MCP proxy** (`opentiara proxy`): `tools/call` arguments and `tools/result` responses
- **Agent memory files** — writes are flagged as sensitive when they contain personal data:
  - `CLAUDE.md`, `MEMORY.md`, `AGENTS.md`, `GEMINI.md`, `CODEX.md`, `copilot-instructions.md`, `.cursorrules`, `.windsurfrules`
  - `.cursor/rules/**`, `.claude/rules/**`, `.claude/memory/**`, `.github/instructions/**`
  - `~/.claude/**` (global Claude Code memory, plans, projects)
  - `~/.openclaw/workspace/**` and `~/.openclaw/memory/**` (OpenClaw memory paths)
  - `~/.codex/**` `AGENTS.md` / memory

## Where the data lives

- `~/.opentiara/privacy-receipt.jsonl` — append-only, mode `0600`, local only.
- Blocked / pending-approval counts are read from the existing hash-chained `~/.opentiara/audit.jsonl` (`opentiara audit verify` still covers it).
- Override paths with `--path` / `--audit`, or `OPENTIARA_PRIVACY_LOG_PATH` / `OPENTIARA_HOME`.
- Disable observation entirely with `firewall.privacy_receipt: false` in `~/.opentiara/policy.yaml` or `OPENTIARA_PRIVACY_RECEIPT=0`.

## Honest boundaries (what Phase 1 cannot see)

- **Local coding agents only**: Claude Code, Codex CLI, Gemini CLI, Antigravity, Cursor, Windsurf, VS Code / Copilot, Cline, OpenClaw — i.e. agents that run OpenTiara's lifecycle hooks.
- **MCP servers** are observed when launched through `opentiara proxy` (or called by a hooked agent).
- **Hosted / server-side personal agents** (for example a cloud-hosted assistant whose runtime lives on the provider's servers) are *not* observable in Phase 1 beyond traffic routed through `opentiara proxy`. There is no MITM certificate, no packet sniffing, no cloud account.
- A file read by an agent that has **no PostToolUse hook** installed is not visible (install with `opentiara setup --yes`).
- Detection is pattern/validator based: unusual formats (e.g. unlabeled free-form addresses or passport numbers) may be missed, and some look-alike strings can be flagged. It is a receipt, not a compliance audit.

## Phase 2 (Shipped in `v0.11`)

Phase 2 is now live as the **Zero-Cert Local LLM Cloak Proxy** — see [docs/CLOAK_AND_YOLO.md](CLOAK_AND_YOLO.md):

- Opt-in local loopback egress proxy via `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` / `GOOGLE_GEMINI_BASE_URL` (`eval "$(npx -y opentiara cloak env)"`) — no MITM certificate needed.
- Reversible RAM-only `{{TIARA_*_N}}` placeholder substitution with split-chunk SSE streaming rehydration, `401` real-auth pass-through safeguard, and `auto` / `block` / `ask` modes.
- Every cloaked request records a masked-only `llm_cloak` event surfaced in `npx -y opentiara receipt`.
