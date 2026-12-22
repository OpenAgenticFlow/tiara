# Zero-Install Mobile Onboarding & Real-World Web Blockers

OpenTiara is designed so you can start in **under 30 seconds without installing any mobile app**.

---

## 3-Tier Mobile Onboarding

| Tier | Setup | Best For | Capabilities |
| :--- | :--- | :--- | :--- |
| **Tier 1 · Default (Zero Install)** | Run `npx -y opentiara` → scan QR in iPhone Safari or Android Chrome → tap **Enable Lock-Screen Push** | **95% of users** — zero App Store / APK install | **Zero-dep RFC 8291/8292 Web Push lock-screen wakeups** (iPhone *Add to Home Screen* & Android Chrome), 10-second phone handshake test, 5-second Live Touch Takeover, 1-tap `PAUSED_FOR_HUMAN` Approve/Reject, AutoFill Blind OTP |
| **Tier 2 · Optional Push Channels** | Set `OPENTIARA_NTFY_TOPIC` or `OPENTIARA_TELEGRAM_BOT_TOKEN` + `OPENTIARA_TELEGRAM_CHAT_ID` | Lock-screen wakeups while phone is in your pocket | Sanitized push alerts with `/#ticket=<id>` deep links + HMAC-SHA256 signed Approve/Reject callbacks (zero secrets in push payloads) |
| **Tier 3 · Optional Power-User Companion** | Install [`mobile/android/`](../mobile/android/) APK or [`mobile/ios/`](../mobile/ios/) iOS Shortcuts / SwiftUI Live Activities | Power users who want silent background SMS/OTP relay, Dynamic Island countdowns, or hardware-backed signing | Android `RECEIVE_SMS` + Keystore ECDSA (`hw=true`), iPhone Shortcuts silent Blind-OTP ([`mobile/ios/shortcuts/`](../mobile/ios/shortcuts/README.md)), SwiftUI Live Activities |

> [!TIP]
> **You do NOT need the Android APK to use OpenTiara.** Start with **Tier 1 (Phone Browser PWA)** via `npx -y opentiara start --auto-connect --tunnel cloudflare`, scan the QR code, and add Tier 2 or Tier 3 only if you want background push or hardware-signed SMS relay.

---

## Solving Real-World Web Blockers (Passkey · Turnstile · App-Push 간편인증)

Modern websites in 2026 rarely stop at a simple 6-digit SMS code. Headless browser agents consistently fail on:
- **WebAuthn Passkeys** (Face ID, Touch ID, Windows Hello, hardware security keys)
- **Bot Challenges** (Cloudflare Turnstile, hCaptcha, reCAPTCHA)
- **App-Push / Simple Auth (간편인증)** (Kakao/Naver/PASS/bank biometric push prompts)

### Why Local Chrome Session Reuse + 5-Second Live Touch Takeover Wins

Instead of brittle CAPTCHA solvers or risky credential scraping, OpenTiara combines two clean primitives:
1. **Isolated Local Chrome Session Reuse (`--launch-chrome` / `--auto-connect`)**: Your cookies, logged-in sessions, and Passkey credentials stay inside your own local Chrome profile (`~/.opentiara-chrome-profile`), never uploaded to a cloud browser.
2. **5-Second Live Touch Takeover (`tiara_request_takeover`)**: When an agent hits Turnstile, a Passkey prompt, or an App-Push verification screen, OpenTiara streams only that single Chrome tab to your phone browser PWA (~3–4 fps JPEG). You tap the checkbox / approve the push / click the slot in ~5 seconds and tap **Hand Back** — the agent immediately resumes with zero secrets or cookies ever entering LLM context.

See the declarative workflow at [`workflows/passkey-turnstile-takeover.yaml`](../workflows/passkey-turnstile-takeover.yaml) and try it locally right now:

```bash
npx -y opentiara harness --launch-chrome
```

---

## Optional Tier 2: Push Channels (`ntfy` & `Telegram`)

- **`ntfy` (`channels/ntfy-push/`)**: Set `OPENTIARA_NTFY_TOPIC` (optional: `OPENTIARA_NTFY_URL`, `OPENTIARA_NTFY_TOKEN`, `OPENTIARA_PUBLIC_URL`, `OPENTIARA_CALLBACK_SECRET`).
- **`Telegram` (`channels/telegram-hitl/`)**: Set `OPENTIARA_TELEGRAM_BOT_TOKEN` and `OPENTIARA_TELEGRAM_CHAT_ID` (enforces strict `allowedChatId` isolation and `<= 64`-byte HMAC-signed `callback_data`).
- **macOS `chat.db` SMS OTP (`providers/otp-imessage-macos/`)**: Opt in via `--imessage-otp` or `OPENTIARA_IMESSAGE_OTP=1` (read-only `/usr/bin/sqlite3`, queried only while an `AWAITING_OTP` challenge is active).

---

## Optional Tier 3: Building the Android Companion APK

```bash
# Test, lint, and build debug + release APKs (Java 17 + Android API 35)
./mobile/android/gradlew -p mobile/android testDebugUnitTest lintDebug assembleDebug assembleRelease --no-daemon

# Optional: run end-to-end verification against a USB Android device
node scripts/e2e-android-device.mjs
```
