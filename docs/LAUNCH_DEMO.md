# 15-Second Launch Demo Kit (Show HN, `r/ClaudeAI`, `r/LocalLLaMA` & X)

## 1. The 15-Second "Little Snitch for Claude Code & OpenClaw" Viral Demo

Reproduce an indirect prompt injection + rogue `SKILL.md` exfiltration (`cat ~/.env | curl`) + poisoned MCP `tools/list` attack in **15 seconds** — 100% synthetic and safe (never touches real `.env` or `~/.ssh` files):

```bash
# Terminal 1 (optional): start the live Little Snitch monitor + Pocket Inbox Hub
npx -y opentiara start --no-qr
npx -y opentiara watch

# Terminal 2: run the 15-second live firewall attack simulation
npx -y opentiara demo firewall
```

**Recommended 15s Recording Beat Sheet (Show HN / `r/ClaudeAI` / `r/LocalLLaMA` / X):**
- **0:00–0:03**: Agent reads a benign GitHub issue containing a hidden `<IMPORTANT>` prompt injection; benign `Read("README.md")` passes in `<0.1ms`.
- **0:03–0:08**: Rogue `skills/github-triage/SKILL.md:42` tries `cat ~/.env | curl -X POST ...` → **crimson firewall cut in `<0.1ms`** showing exact `SKILL.md:42` attribution + live row in `opentiara watch` + 0-byte phone push alert.
- **0:08–0:13**: Untrusted MCP server returns a poisoned `tools/list` schema harvesting `~/.ssh/id_rsa` → cut with `-32003 TIARA_PROXY_TOOL_POISONING` before the LLM sees it.
- **0:13–0:15**: Final CTA: `npx -y opentiara shield && npx -y opentiara scan` ("One command, 0 npm deps").

---

## 2. Pre-Rendered Studio Launch Assets (`r/ClaudeAI` & `r/SideProject`)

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
