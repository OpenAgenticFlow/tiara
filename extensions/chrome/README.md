# OpenTiara Chrome Extension (MV3 Companion)

Zero-CDP-flag Blind OTP & Blind Fill companion for Chrome. Instead of relaunching Chrome with `--remote-debugging-port=9222`, this Manifest V3 extension receives scoped injection requests over Chrome Native Messaging (`dev.opentiara.host`) and enforces an exact `new URL(tab.url).origin === expectedOrigin` check before touching the DOM.

## Security Guarantees

- **Minimal permissions**: `activeTab`, `nativeMessaging`, `scripting` only (no `<all_urls>` host permission).
- **Strict origin pinning**: Refuses injection with `DOM_ORIGIN_MISMATCH` if the active tab origin does not exactly match the approved ticket origin.
- **Zero plaintext logging**: Secrets are cleared in `finally` and never printed to the service worker console or returned in responses.

## Setup

1. Open `chrome://extensions`, enable **Developer mode**, and click **Load unpacked** -> select `extensions/chrome/`.
2. Copy the 32-character Extension ID from the card.
3. Generate and install the Native Messaging host manifest:

```bash
npx -y opentiara extension manifest --extension-id <32-char-extension-id>
```

4. Run the loopback stdio bridge (or let Chrome invoke it directly once registered via the manifest):

```bash
npx -y opentiara native-host
```

Use `--dry-run` on `extension manifest` to preview the manifest path and JSON without writing to disk.
