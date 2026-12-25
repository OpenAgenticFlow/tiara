# `tiara-guard`

Zero-dependency, auditable **< 100 LOC** Rust security guard crate from [OpenTiara](https://github.com/OpenAgenticFlow/tiara).

## Guarantees
- **Hardcoded `PAUSED_FOR_HUMAN`** policy enforcement (`validate_hitl_enforced`, `requires_human_approval`) with Unicode NFKC/homoglyph, zero-width, and Trojan-Source bidi stripping.
- **Strict Network & CDP Boundaries** (`assert_safe_bind_host`, `assert_loopback_cdp_url`) rejecting public bind interfaces and non-loopback Chrome DevTools endpoints.
- **Prompt-Injection Neutralization** (`sanitize_screen_output`) wrapping untrusted DOM/screen text safely inside `<untrusted_screen_output>` tags.

## Usage

```toml
[dependencies]
tiara-guard = "0.4"
```

```rust
use tiara_guard::{requires_human_approval, assert_loopback_cdp_url};

assert!(requires_human_approval("confirm_booking"));
assert!(assert_loopback_cdp_url("http://127.0.0.1:9222").is_ok());
```

Licensed under **Apache-2.0**.
