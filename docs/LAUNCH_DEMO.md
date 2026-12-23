# 15-Second Launch Demo Assets (`r/ClaudeAI` & `r/SideProject`)

Ready-to-upload real-app screen recordings for Reddit, Hacker News, X, and Product Hunt:

| Asset | Aspect | Duration | Format | Best For |
| :--- | :---: | :---: | :--- | :--- |
| [`assets/opentiara-demo-15s.mp4`](assets/opentiara-demo-15s.mp4) | `16:9` (`1920x1080`) | **~15.0s** | H.264 `yuv420p` + AAC (`+faststart`) | `r/ClaudeAI`, `r/SideProject`, X/Twitter inline autoplay |
| [`assets/opentiara-demo-9x16.mp4`](assets/opentiara-demo-9x16.mp4) | `9:16` (`1080x1920`) | **~12.1s** | H.264 `yuv420p` + AAC (`+faststart`) | Threads, Reels, Shorts mobile feeds |
| [`assets/opentiara-demo.mp4`](assets/opentiara-demo.mp4) | `16:9` (`1920x1080`) | **~21.5s** | H.264 `yuv420p` | Full unhurried walkthrough |
| [`assets/opentiara-demo.webp`](assets/opentiara-demo.webp) | `16:9` | Animated | WebP | GitHub `README.md` inline preview |

---

## Recording Your Own 15-Second Live MacBook + Phone Cut

Want to capture a custom live run against `Claude Code` or `browser-use`?

```bash
# Terminal 1: launch the 2FA + Passkey/Turnstile + Takeover sandbox AND isolated loopback Chrome
npx -y opentiara harness --launch-chrome

# Terminal 2: start Pocket Inbox with QR -> Phone Browser PWA (zero app install)
npx -y opentiara start --auto-connect --tunnel cloudflare

# Terminal 3 (optional): verify Chrome CDP & tunnel status before hitting record
npx -y opentiara doctor
```

1. Scan the terminal QR code with your phone camera (opens Pocket Inbox PWA directly in Safari/Chrome).
2. Trigger a Blind OTP, Passkey/Turnstile Live Touch Takeover, or `PAUSED_FOR_HUMAN` approval from `Claude Code` (`claude mcp add opentiara -- npx -y opentiara mcp --auto-connect`).
3. Keep the clip to **12–15 seconds** showing: **AI pauses at blocker (3s) → Phone tap / Blind OTP with 0 B to LLM (6s) → Chrome completes & hands back (6s)**.
