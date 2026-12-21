# OpenTiara Android Companion (`mobile/android`)

Thin, zero-bloat Kotlin companion APK (`dev.opentiara.companion`) engineered for **Android 13–16 (API 28–36)**:

- **Scoped Blind SMS OTP Relay (`RECEIVE_SMS`)**: Uses a telephony `BroadcastReceiver` instead of relying solely on `NotificationListenerService`, avoiding Android 15/16's *"Sensitive notification content hidden"* redaction on sideloaded apps.
- **Zero-Leak Discipline**: Plaintext SMS messages and OTP codes are strictly ephemeral in RAM during the HTTPS/loopback POST to `/api/otp/webhook` and are **never** written to disk or printed to `logcat`.
- **Network Safety**: `network_security_config.xml` blocks cleartext HTTP globally except `127.0.0.1`/`localhost` (for USB `adb reverse` testing); `OtpExtractor.validateHubUrl()` permits only HTTPS, loopback, or Tailscale CGNAT (`100.64.0.0/10`).

## Build & Test

```bash
cd mobile/android
./gradlew testDebugUnitTest assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Android 15 / 16 Restricted Settings Setup (Sideloaded APK)

1. Tap **Android 15/16 Restricted Settings (App Info)** inside OpenTiara Companion.
2. Tap the **⋮** menu (top right) → **Allow restricted settings** and authenticate with fingerprint/PIN.
3. Return to **Permissions → SMS → Allow**.

*(Optional for power users who also want push-app OTP notifications on Android 15/16 via ADB:)*
```bash
adb shell cmd appops set --user 0 dev.opentiara.companion RECEIVE_SENSITIVE_NOTIFICATIONS allow
```
