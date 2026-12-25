# `tiara-rs`

Pure-Rust OpenTiara Security Engine & Human Sidecar daemon (`hook`, `scan`, `score`, `lock`, `proxy`, `yolo`, `cloak`, `gauntlet`, `serve`, `mcp`).

- **Zero-leak `zeroize` RAM vaults** (`BlindOtpVault`, `CloakVault`, RFC 6238 `blind_totp`)
- **Bounded-memory HTTP/SSE/MCP Hub** (`MAX_CONCURRENT_CONNECTIONS`, `MAX_STORED_TICKETS`, `MAX_ACTIVE_CHALLENGES`, `tiara-e2e-v1`, `HHP-APPROVE-V1`)
- **5-crate workspace** built on the `< 100 LOC` `tiara-guard` invariant kernel

```bash
cargo install tiara-rs
tiara-rs gauntlet --fuzz-iterations 2000
tiara-rs serve --host 127.0.0.1 --port 7742
```

Documentation & full repository: <https://github.com/OpenAgenticFlow/tiara>
