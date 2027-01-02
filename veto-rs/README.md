# `tiara-rs`

Rust workspace for OpenTiara: the optional security engine, approval handoff daemon, and CLI (`hook`, `scan`, `score`, `lock`, `proxy`, `yolo`, `cloak`, `gauntlet`, `serve`, `mcp`).

> **Not the default hook path today.** The npm install (`opentiara`) runs the JS engine in `src/`. `tiara-rs` is optional where installed; unifying the judgment path behind a Rust core with a thin launcher is planned. Hook commands are `npx -y opentiara hook ...` today and are not version-pinned yet.

- **RAM-only vaults with `zeroize`** (`BlindOtpVault`, `CloakVault`, RFC 6238 `blind_totp`)
- **Bounded-memory HTTP/SSE/MCP Hub** (`MAX_CONCURRENT_CONNECTIONS`, `MAX_STORED_TICKETS`, `MAX_ACTIVE_CHALLENGES`, `tiara-e2e-v1`, `HHP-APPROVE-V1`)
- **5-crate workspace** built on the `< 100 LOC` `tiara-guard` invariant kernel
- **Local tripwire rules are best-effort** and can be bypassed; they are not a security boundary

```bash
cargo install tiara-rs
tiara-rs gauntlet --fuzz-iterations 2000
tiara-rs serve --host 127.0.0.1 --port 7742
```

Documentation and full repository: <https://github.com/OpenAgenticFlow/tiara>
