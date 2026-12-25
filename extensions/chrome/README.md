# OpenTiara Chrome Extension (MV3 Companion)

Zero-CDP-flag Blind OTP & Blind Fill companion for Chrome. Instead of relaunching Chrome with `--remote-debugging-port=9222`, this Manifest V3 extension receives scoped injection requests over Chrome Native Messaging (`dev.opentiara.host`) and enforces an exact `new URL(tab.url).origin === expectedOrigin` check before touching the DOM.

## Security Guarantees

- **Minimal permissions**: `activeTab`, `nativeMessaging`, `scripting` only (no `<all_urls>` host permission).
- **Strict origin pinning**: Refuses injection with `DOM_ORIGIN_MISMATCH` if the active tab origin does not exactly match the approved ticket origin.
- **Zero plaintext logging**: Secrets are cleared in `finally` and never printed to the service worker console or returned in responses.

## 1-Click Setup (No `git clone` Required)

1. Either download `opentiara-chrome-extension-vX.Y.Z.zip` from [GitHub Releases](https://github.com/OpenAgenticFlow/tiara/releases) and unzip it, **or** print the bundled extension folder path directly from npm:

```bash
npx -y opentiara extension path
```

2. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select that folder.
3. Run the 1-click installer (creates the executable `opentiara-native-host` wrapper and writes `dev.opentiara.host.json` for Chrome or `--browser all` for Brave/Edge/Arc/Chromium):

```bash
npx -y opentiara extension install --extension-id <32-char-extension-id>
# Or install across all detected Chromium browsers:
npx -y opentiara extension install --extension-id <32-char-extension-id> --browser all
```

4. Verify installation and live Hub connection:

```bash
npx -y opentiara extension status
```

Use `--dry-run` on `extension install` or `extension manifest` to preview the wrapper and manifest JSON without writing to disk.
