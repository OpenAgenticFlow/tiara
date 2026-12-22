# OpenTiara Android Companion (`mobile/android`)

Lightweight, Apache-2.0 **Jetpack Compose + Material 3** companion APK (`dev.opentiara.companion`, **3.4 MB** R8-minified release build) engineered for **Android 9–17 (API 28–37)**:

- **Zero-Friction Welcome Onboarding & Interactive Demo (`WelcomeOnboardingScreen.kt`, `DemoSandboxEngine.kt`)**: First-time users can scan a terminal QR code in 5 seconds or tap **Try Interactive Demo** to experience a complete Approval Gate → Blind 2FA → 5-second Live Takeover flow entirely offline (zero writes to `OtpConfigStore` or network).
- **3-Tab Companion Architecture (`Home` · `Activity` · `Shield`)**:
  - **Home (`HomeInboxScreen.kt`)**: Floating OpenTiara mascot medallion with live status pill, native `PAUSED_FOR_HUMAN` approval cards, Blind 2FA input cards, `LIVE_TAKEOVER` cards, and a miniature **Live Chrome Preview Card** (`Open browser ↗`) when idle.
  - **Activity (`ActivityTimelineScreen.kt`)**: Chronological `Today` / `Yesterday` zero-leak receipt timeline with category filter chips and a tap-to-inspect **Cryptographic Proof Bottom Sheet** (`Hardware P-256`, `0 B exposed to LLM`).
  - **Shield (`ShieldVaultScreen.kt`)**: 2-column signature Vault cards (**`HARDWARE KEY`** StrongBox/TEE P-256 fingerprint + **`BLIND 2FA`** `0 B to LLM`), Connected Hub card, Protection Controls (including optional **Biometrics for Critical Approvals** via `BiometricApprovalHelper.kt`), Android 13–17 Restricted Settings guide sheet, and confirmed **Emergency Kill Switch**.
- **Android Keystore AES-256-GCM & StrongBox ECDSA P-256 (`OtpConfigStore.kt`, `DeviceApprovalSigner.kt`)**: Pairing tokens are encrypted at rest under Android Keystore alias `dev.opentiara.companion.config_key` (`enc_pair_token`)—never persisted in plaintext `SharedPreferences`. Approvals are cryptographically signed with hardware-backed ECDSA P-256 (`HHP-APPROVE-V1`).
- **Dynamic Multi-Origin Blind-OTP Relay + On-Device PII Stripping (`BlindSmsReceiver.kt`, `BlindNotificationListenerService.kt`)**: Extracts 4–8 digit OTPs strictly in RAM, checks `GET /api/otp/challenges`, drops unrelated or idle messages locally, strips personal PII before transmission, and never writes plaintext OTPs or pairing tokens to disk or `logcat`.
- **Origin-Pinned Live Browser (`PocketInboxActivity.kt`, `QrScanActivity.kt`)**: Exchanges `pairToken` off the main thread via `POST /auth/pair` for a rotatable `HttpOnly; SameSite=Lax` cookie (zero tokens in WebView URLs), pins strictly to the validated Hub origin (`allowFileAccess = false`, `allowContentAccess = false`, TLS errors cancelled via `handler.cancel()`), and uses a floating minimal top bar.

## Transport Security & Tailscale HTTPS Requirement

`res/xml/network_security_config.xml` enforces `cleartextTrafficPermitted="false"` globally and permits cleartext HTTP **strictly** for `127.0.0.1` and `localhost`:

- **Remote 5G / Tailscale**: Use **`https://`** via **`tailscale serve`** (`https://<machine>.ts.net`) or **`opentiara start --tunnel cloudflare`**.
- **Local USB Dev / E2E**: Use **`http://127.0.0.1:<port>`** with `adb reverse tcp:<port> tcp:<port>`.

## Build, Test, Lint & Real-Device E2E

Requires **Java 17** and **Android SDK API 35** (`platforms;android-35`, `build-tools;35.0.0`):

```bash
# Run JVM unit tests, Android lint, and build debug + R8-minified release APKs
./mobile/android/gradlew -p mobile/android testDebugUnitTest lintDebug assembleDebug assembleRelease --no-daemon

# Install debug APK to a connected phone or emulator
adb install -r mobile/android/app/build/outputs/apk/debug/app-debug.apk

# Run real-device E2E verification (real Chrome CDP + Keystore ECDSA P-256 + zero-leak logcat check)
node scripts/e2e-android-device.mjs
```

### Optional Signed Release Build

CI builds `app-release-unsigned.apk` cleanly without any committed keystore. To sign locally via environment variables:

```bash
export OPENTIARA_KEYSTORE_PATH=/path/to/release.jks
export OPENTIARA_KEYSTORE_PASSWORD=...
export OPENTIARA_KEY_ALIAS=...
export OPENTIARA_KEY_PASSWORD=...
./mobile/android/gradlew -p mobile/android assembleRelease --no-daemon
```

## Android 13–17 Restricted Settings Setup (Sideloaded APK)

1. Tap **SMS 2FA Access** inside the **Shield** tab (or open App Info).
2. Tap the **⋮** menu (top right) → **Allow restricted settings** and authenticate with fingerprint/PIN.
3. Return to **Permissions → SMS → Allow**, or tap **Notification 2FA Access** for NotificationListener Blind-OTP.
