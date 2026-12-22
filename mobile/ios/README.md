# OpenTiara iOS Companion & Shortcuts (`mobile/ios/`)

> [!NOTE]
> **Tier 1 Default (Zero Install)**: Most iPhone users do **not** need to build an iOS app — scan the OpenTiara terminal QR code to open the **Safari Pocket Inbox PWA** immediately.

Use `mobile/ios/` when you want:
1. **Silent Background Blind-OTP on iPhone** — [`shortcuts/README.md`](shortcuts/README.md) & [`shortcuts/opentiara-blind-otp-shortcut.json`](shortcuts/opentiara-blind-otp-shortcut.json) (zero Xcode required).
2. **Optional SwiftUI Live Activities & Dynamic Island Companion** — [`App/`](App/) backed by the zero-dependency **`OpenTiaraCore`** Swift Package (`Sources/OpenTiaraCore/`).

## Architecture

- **`OpenTiaraCore` (`Sources/OpenTiaraCore/`)** — Zero-third-party-dependency Swift library (Apple `Foundation` + `CryptoKit`):
  - `TransportGuard.swift`: Enforces HTTPS for remote hubs; permits HTTP strictly for loopback / Tailscale CGNAT (`100.64.0.0/10`); rejects embedded URL credentials.
  - `BlindOtpFilter.swift`: On-device idle drop, origin/service token matching, PII stripping, and redacted `CustomStringConvertible` logging.
  - `TiaraE2eCrypto.swift`: Full `tiara-e2e-v1` (ECDH P-256 + HKDF-SHA256 + AES-256-GCM + AAD) and `HHP-APPROVE-V1` ECDSA P-256 approval signing.
  - `HhpClient.swift` & `HandoffModels.swift`: Async `URLSession` HHP v1.0 client.
- **`App/`** — Optional thin SwiftUI + ActivityKit Live Activities / Dynamic Island views (`OpenTiaraLiveActivity.swift`, `KeychainTokenStore.swift`, `PocketInboxCompanionApp.swift`).

## Run Unit Tests (macOS / Xcode 15+ / Swift 5.9+)

```bash
swift test --package-path mobile/ios
```
