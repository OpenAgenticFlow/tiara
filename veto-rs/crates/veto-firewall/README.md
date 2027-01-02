# `tiara-firewall`

Rust linear-time local tripwire rules (`O(n)` regex sets), bidirectional Output DLP (`DLP-001`–`DLP-012`), Privacy Receipt PII detection (`PII-001`–`PII-008`), session threat intel (`SI-001`–`SI-003`), 9-agent lifecycle hook engine, static scanner, and 0–100 repo trust scorecard.

The rule engine runs in microseconds, but the hook layer is a **fast tripwire, not a security boundary**: command strings can be bypassed (globbing, alternative flags, scripts). Real hook cold-start latency on the JS npm path measured ~170 ms pass / ~190 ms block in v1.0.5; the Rust crate is not the default hook path today.

Built on [`tiara-guard`](https://crates.io/crates/tiara-guard) (`< 100 LOC`).

Documentation and full repository: <https://github.com/OpenAgenticFlow/tiara>
