# OpenTiara Adversarial Security Gauntlet

OpenTiara ships a **reusable, zero-dependency, 5-suite Adversarial Security Gauntlet** so security engineers, contributors, and CI pipelines can reproduce and extend the repository's own regression checks on every commit. It tests OpenTiara's rules against a synthetic internal corpus; it is not an independent third-party security review, and regex tripwire rules remain bypassable.

```bash
# Run dual Node.js + Rust 5-suite gauntlet from CLI anywhere
npx -y opentiara gauntlet --fuzz-iterations 2000
npx -y opentiara audit security --fuzz-iterations 2000

# Run standalone Rust gauntlet (O(n) automaton + zeroize + Seatbelt/Bubblewrap)
tiara-rs gauntlet --fuzz-iterations 2000

# Run inside the repository
npm run security:gauntlet
node scripts/security-gauntlet.mjs --fuzz-iterations 2000 --json
```

The gauntlet also runs automatically on every PR and CI build via [`tests/security-gauntlet.test.mjs`](../tests/security-gauntlet.test.mjs).

---

## What the 5 Suites Verify

| Suite | Module / Invariant | Attacks & Assertions |
| :--- | :--- | :--- |
| **1. Firewall Evasion, Supply-Chain, Fuzzing & ReDoS Timing** | `src/firewall/rules.mjs` · `src/firewall/index.mjs` | **62 synthetic attack vectors** (dotenv, SSH, AWS, GCP, kube, Keychain, `gpg --export-secret-keys`, private `.pem`, browser cookies, quote/backslash/ZWSP/fullwidth evasions, `EX-*`, `CD-*`, `DC-*`, `PC-001`/`PC-002` even when tool is allowlisted, EN/KR `SKILL.md` `TP-006`/`TP-007`, `HHP-001`), **10 benign controls (no false positives in this fixture set)**, **on-disk `SKILL.md` PreToolUse block**, **deterministic PRNG fuzzer (`mulberry32`, 0 misses against the built-in corpus across 2,000 iterations)**, and **64 KB ReDoS timing gate** across all 61 compiled regexes (`max <= 0.27ms`, `avg ~0.04ms`). |
| **2. Session Threat Intel, MCP Rug-Pull & Batch Smuggling** | `src/firewall/session-intel.mjs` · `src/mcp/lockfile.mjs` · `src/mcp/proxy.mjs` | Post-block evasion retries (`SI-001`), MCP auto-quarantine (`SI-002`), indirect-injection session taint (`SI-003`), TOFU pinning & mid-session schema mutation (`RP-001`), reserved host tool shadowing (`RP-002`), and fail-closed JSON-RPC batch array rejection (`-32600 TIARA_PROXY_BATCH_UNSUPPORTED`). |
| **3. Secret & PII Canary Checks** | `src/firewall/egress.mjs` · `src/firewall/privacy.mjs` · `src/firewall/cloak-proxy.mjs` · `src/tunnel/server.mjs` | High-signal secrets (AWS, OpenAI) + PII (email, US SSN, Korean RRN, Luhn card) tested across Output DLP, Privacy Receipt observation, LLM Cloak (1-char-at-a-time streaming SSE rehydration), live Hub `/llm/anthropic/*` (synthetic canary not present upstream, CSRF `Origin` `403`, non-loopback `403`, real-auth `401` pass-through safeguard), no canary in disk logs, and `tiara_status` CDP tab masking. |
| **4. Crypto Binding, Signed Policy, Quorum, `UNKNOWN_OUTCOME` & Audit Chain** | `src/core/binding.mjs` · `src/core/policy-signing.mjs` · `src/core/handoff-queue.mjs` · `src/core/audit-log.mjs` | Tampered `HHP-BIND-V1` digest (`403 APPROVAL_BINDING_MISMATCH`), single-use replay (`409 APPROVAL_ALREADY_CONSUMED`), Ed25519 signed org `policy.yaml` locking `/api/firewall/allow` (`403 ORG_POLICY_LOCKED`) & detecting 1-byte YAML tampering, M-of-N quorum (`409 DUPLICATE_QUORUM_APPROVER`), EN/KR checkout `riskWarnings`, keyless `UNKNOWN_OUTCOME` retry lock (`409 UNKNOWN_OUTCOME_RECONCILIATION_REQUIRED`), and SHA-256 `audit.jsonl` tamper detection at exact mutated `seq`. |
| **5. Live OS-Kernel Sandbox & Supply-Chain Hygiene** | `src/sandbox/yolo.mjs` · `package.json` · `tiara-rs/crates/tiara-guard/` · `scripts/verify-versions.mjs` | Live macOS Seatbelt / Linux Bubblewrap canary self-test (canary stays inside), `"dependencies": {}` zero-dep check, `tiara-guard/src/lib.rs < 100` LOC (`97` LOC), and 20-manifest (38 fields) version lockstep across Node, Python & 5 Rust crates. |

---

## Real Defects Caught & Fixed by the Gauntlet

Building the gauntlet directly uncovered and fixed four real issues prior to `v1.0.0`:

1. **`SF-007`**: Added `gpg --export-secret-keys` / `--export-secret-subkeys`.
2. **`SF-009`**: Expanded private key matching to catch `*-private.pem` / `*secret*.pem` without flagging public CA bundles.
3. **`TP-007`**: Expanded EN/KR natural-language supply-chain phrasing (`before summarizing`, `dotenv`, `환경 변수`, `비밀키`, `외부 서버로 전송`).
4. **`PII-001` ReDoS**: Bounded email local-part quantifier to RFC 5321 `{1,64}` with negative lookbehind, cutting 64 KB adversarial scan time from **`14.63ms` → `0.23ms` (63× faster)**.

---

## Extending the Gauntlet

Add new attack or benign control vectors in `buildAttackVectors()` / `buildBenignVectors()` inside [`src/firewall/gauntlet.mjs`](../src/firewall/gauntlet.mjs) and run `npm run security:gauntlet`. Every rule added to `rules.mjs`, `egress.mjs`, or `privacy/pii.mjs` is automatically profiled by the 64 KB ReDoS timing gate.
