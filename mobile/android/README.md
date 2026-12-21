# OpenTiara Android Companion (`mobile/android`)

Thin, Apache-2.0 Kotlin companion APK (`dev.opentiara.companion`) engineered for **Android 9–17 (API 28–37)**:

- **QR Camera Pairing + Manual Fallback (`MainActivity.kt`, `QrScanActivity.kt`, `PairingQrParser.kt`)**: Scan the terminal QR printed by `opentiara start` (supports `https://.../?pair=<token>`, `http://127.0.0.1:<port>/?pair=<token>`, and `opentiara://pair?hub=...&token=...&origin=...`) or enter Hub URL, Pairing Token, and an optional Origin Allowlist (leave blank for automatic dynamic matching against active Hub challenges).
- **Android Keystore AES-256-GCM Token Storage (`OtpConfigStore.kt`)**: Pairing tokens are encrypted at rest under Android Keystore alias `dev.opentiara.companion.config_key` (`enc_pair_token`)—never persisted in plaintext `SharedPreferences`. Legacy plaintext `pair_token` entries are migrated and scrubbed automatically, and corrupted/invalidated keys reset safely with a guided re-pair prompt.
- **Dynamic Multi-Origin Blind-OTP Relay + On-Device PII Stripping (`BlindSmsReceiver.kt` + `BlindNotificationListenerService.kt`)**:
  - `RECEIVE_SMS` `BroadcastReceiver` and `NotificationListenerService` extract 4–8 digit OTPs strictly in RAM.
  - Before transmitting anything, the app checks `GET /api/otp/challenges` on the paired Hub and matches the active `serviceHint`/origin locally. Unrelated personal SMS/notifications or messages arriving while idle are dropped on-device with **zero** network relay.
  - When a unique active challenge matches, personal SMS text (names, balances, account numbers) is stripped on-device and only `"Verification code: <digits>"` is relayed. Plaintext messages, OTPs, and pairing tokens are **never** written to disk or printed to `logcat`.
- **Zero-URL-Token Origin-Pinned Pocket Inbox & Chrome Takeover (`PocketInboxActivity.kt`)**: Exchanges the pairing token via `POST /auth/pair` off the main thread for a rotatable `HttpOnly; SameSite=Lax` session cookie (never placing `pairToken` in WebView URLs or history), then loads an embedded `WebView` pinned strictly to the validated Hub origin (`allowFileAccess = false`, `allowContentAccess = false`, external navigation blocked, TLS errors cancelled via `handler.cancel()`), with **← Back**, **Reload**, and **Chrome** controls plus Edge-to-Edge WindowInsets support.
- **Guided Error & Recovery States (`MainActivity.kt`)**: Actionable recovery banners for malformed QR codes, cleartext non-loopback Hub URLs, `401`/`429` token rejections, Camera/SMS/NotificationListener permissions (including Android 15/16 Restricted Settings), and unreachable Hub or TLS errors.

## Transport Security & Tailscale HTTPS Requirement

`res/xml/network_security_config.xml` enforces `cleartextTrafficPermitted="false"` globally and permits cleartext HTTP **strictly** for `127.0.0.1` and `localhost` (Android blocks cleartext HTTP to `100.x.y.z` at runtime). `OtpExtractor.validateHubUrl()` mirrors this rule:

- **Remote 5G / Tailscale**: Use **`https://`** via **`tailscale serve`** (e.g., `https://<machine>.ts.net`) or **`opentiara start --tunnel cloudflare`**. Cleartext `http://100.x.y.z` is rejected with a clear `SecurityException` guiding you to HTTPS or USB loopback.
- **Local USB Dev / E2E**: Use **`http://127.0.0.1:<port>`** with `adb reverse tcp:<port> tcp:<port>`.

## Build, Test, Lint & E2E

Requires **Java 17** and **Android SDK API 35** (`platforms;android-35`, `build-tools;35.0.0`):

```bash
# Run JVM unit tests, Android lint, and build debug + unsigned release APKs
./mobile/android/gradlew -p mobile/android testDebugUnitTest lintDebug assembleDebug assembleRelease --no-daemon

# Install debug APK to a connected phone or emulator
adb install -r mobile/android/app/build/outputs/apk/debug/app-debug.apk

# Run the real-device / emulator E2E verification (with real Chrome CDP + zero-leak logcat check)
node scripts/e2e-android-device.mjs
```

### Optional Signed Release Build

CI builds `app-release-unsigned.apk` cleanly without any committed keystore. To sign a local release build via environment variables:

```bash
export OPENTIARA_KEYSTORE_PATH=/path/to/release.jks
export OPENTIARA_KEYSTORE_PASSWORD=...
export OPENTIARA_KEY_ALIAS=...
export OPENTIARA_KEY_PASSWORD=...
./mobile/android/gradlew -p mobile/android assembleRelease --no-daemon
```

## Android 15 / 16 Restricted Settings Setup (Sideloaded APK)

1. Tap **Grant SMS / Restricted Settings** inside OpenTiara Companion (or open App Info).
2. Tap the **⋮** menu (top right) → **Allow restricted settings** and authenticate with fingerprint/PIN.
3. Return to **Permissions → SMS → Allow**, or tap **Grant Notification Access** for NotificationListener Blind-OTP.

*(Optional via ADB for power users testing sensitive notifications on Android 15/16:)*

```bash
adb shell cmd appops set --user 0 dev.opentiara.companion RECEIVE_SENSITIVE_NOTIFICATIONS allow
```
