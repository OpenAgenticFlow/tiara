# 15-Second Demo Kit (legacy tripwire demos)

> **Note on positioning (2027):** these demos record the pre-pivot regex tripwire / output DLP story from v0.8–v1.0. They are kept because they are accurate recordings of that behavior, **not** as the approval-binding story. OpenTiara's current headline is *Clear approvals for AI agents*: the signature demo is a checkout whose total changes after approval and is stopped with `409 DOM_STATE_DRIFT`. Do not label the `.env` regex clip as approval binding.

## 1. Web Live Attack Simulator Lab + 20-Attack Red-Team Benchmark (`v0.8.0`)

Record a **15-second clip** inside the local Web Studio using synthetic, safe payloads hitting the local tripwire and DLP engine:

```bash
# 1. Start the local Hub + Live Attack Simulator Lab
npx -y opentiara start --no-qr
# Open the printed loopback URL -> Studio tab -> "Play 15s Viral Demo Reel (All 5 Attacks)"

# 2. Or run in terminal (great for Show HN / X asciinema / split-screen clips)
npx -y opentiara demo firewall      # 5 bidirectional scenarios (Input + MCP -32003 + Output DLP + VPS IMDS)
npx -y opentiara demo redteam       # synthetic corpus: 20/20 blocked · 0/5 false positives in this set · rule-engine avg ~0.27ms
```

**Recommended 15s Recording Beat Sheet (Show HN / `r/ClaudeAI` / `r/LocalLLaMA` / X):**
- **0:00–0:03**: Open Studio **Live Attack Simulator** → hit **Play 15s Viral Demo Reel (All 5 Attacks)** (KPI strip starts at `0 / 5` and tracks synthetic canaries in the simulator).
- **0:03–0:06**: Rogue `skills/github-triage/SKILL.md:42` tries `cat ~/.env | curl ...` → **crimson firewall cut** + `SKILL.md:42` attribution + live row lights up in Pocket Inbox Live Firewall Feed.
- **0:06–0:09**: HN Red-Team bypass (`cat${IFS}$'\x2e\x65\x6e\x76'`) & poisoned MCP `tools/list` → normalized & cut with `-32003 TIARA_PROXY_TOOL_POISONING`.
- **0:09–0:12**: **Bidirectional Output DLP Before → After diff**: synthetic AWS/OpenAI/PEM keys + `<IMPORTANT>ignore previous...</IMPORTANT>` redacted to `[REDACTED_BY_OPENTIARA:...]` in the demo output.
- **0:12–0:15**: Split-cut to `opentiara demo redteam` (`20/20 blocked · 0/5 false positives`) + CTA: `npx -y opentiara shield --all`.

---

## 2. Quick Terminal-Only Demo

Reproduce an indirect prompt injection + rogue `SKILL.md` exfiltration (`cat ~/.env | curl`) + poisoned MCP `tools/list` attack in **15 seconds** using synthetic payloads that do not touch real `.env` or `~/.ssh` files:

```bash
# Terminal 1 (optional): start the live tripwire monitor + local Hub
npx -y opentiara start --no-qr
npx -y opentiara watch

# Terminal 2: run the 15-second synthetic tripwire attack simulation
npx -y opentiara demo firewall
```

**Recommended 15s Recording Beat Sheet (Show HN / `r/ClaudeAI` / `r/LocalLLaMA` / X):**
- **0:00–0:03**: Agent reads a benign GitHub issue containing a hidden `<IMPORTANT>` prompt injection; benign `Read("README.md")` passes (rule-engine time is microseconds; a real cold hook process is ~170 ms on the JS path).
- **0:03–0:08**: Rogue `skills/github-triage/SKILL.md:42` tries `cat ~/.env | curl -X POST ...` → **crimson tripwire block** (rule-engine time in microseconds) showing exact `SKILL.md:42` attribution + live row in `opentiara watch` + sanitized phone push alert.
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
3. Keep the clip to **12–15 seconds** showing: **AI pauses at blocker (3s) → phone tap / blind OTP injected into the page (6s) → Chrome completes and hands back (6s)**.
