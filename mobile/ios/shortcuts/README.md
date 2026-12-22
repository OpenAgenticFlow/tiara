# iOS Shortcuts Silent Blind-OTP Recipe (`HHP v1.0`)

Receive 6-digit SMS verification codes on your iPhone and inject them straight into your MacBook Chrome tab — **without installing any iOS app** and with **0 bytes of personal SMS PII or OTP digits ever reaching the LLM**.

> [!IMPORTANT]
> **HTTPS Required**: Always use an `https://` Hub URL (`npx -y opentiara start --tunnel cloudflare` or `tailscale serve`). Never send your pairing token over plain HTTP on public Wi-Fi.

---

## 2-Minute iPhone Setup

1. Open the Apple **Shortcuts** app → **Automation** tab → tap **`+`** → **Message**.
2. Set **Message Contains**: `code` (create a second automation for `인증번호` if you receive Korean SMS OTPs).
3. Select **Run Immediately** (turn off *Notify When Run*) → **New Blank Automation**.
4. Add the 5 actions defined in [`opentiara-blind-otp-shortcut.json`](opentiara-blind-otp-shortcut.json):
   1. **Get Contents of URL**: `GET https://<YOUR_HUB>/api/otp/challenges` with header `Authorization: Bearer <YOUR_TOKEN>`.
   2. **Get Dictionary Value**: `challenges` → **If** `challenges` has no value, **Stop This Shortcut** *(drops all unrelated personal SMS on-device when idle!)*.
   3. **Match Text**: `\b([0-9]{4,8})\b` on *Shortcut Input (Message Content)* → **Get First Item** (`EXTRACTED_CODE`).
   4. **Repeat with Each** in `challenges`: check if *Shortcut Input* contains the challenge's `serviceHint` (or domain keyword from `allowedOrigin`) → save `allowedOrigin` (`MATCHED_ORIGIN`).
   5. **Get Contents of URL**: `POST https://<YOUR_HUB>/api/otp/webhook` with headers `Authorization: Bearer <YOUR_TOKEN>` and `Content-Type: application/json`, JSON body:
      ```json
      {
        "origin": "<MATCHED_ORIGIN>",
        "message": "Verification code: <EXTRACTED_CODE>",
        "source": "ios_shortcut"
      }
      ```
      *(Personal sender names, bank balances, and full SMS text are **stripped on-device** before leaving your iPhone.)*

---

## Verify Safely Locally

```bash
# Terminal 1: launch 2FA sandbox + isolated Chrome
npx -y opentiara harness --launch-chrome

# Terminal 2: start Hub with HTTPS tunnel
npx -y opentiara start --auto-connect --tunnel cloudflare
```

Trigger a Blind OTP ticket in Pocket Inbox, send a test SMS containing the domain hint + 6-digit code, and confirm `0 B to LLM` in the **MCP Wire & Audit** tab.
