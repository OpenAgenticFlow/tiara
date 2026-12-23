# OpenTiara Firewall for OpenClaw

Protect your local **OpenClaw** agent against indirect prompt injection, rogue `SKILL.md` secret theft (`.env`, `~/.ssh`, AWS keys, Chrome cookies, macOS Keychain), and malicious MCP servers in `<0.1ms` with zero npm dependencies.

## 1. Register OpenTiara MCP in OpenClaw

```bash
openclaw mcp add opentiara -- npx -y opentiara mcp --auto-connect
# Or auto-detect & configure with:
npx -y opentiara connect openclaw
```

## 2. Enable the Real-Time `tool:pre` Firewall Plugin

Import `integrations/openclaw/opentiara-firewall-plugin.mjs` in your OpenClaw plugin config:

```js
import opentiaraFirewall from "opentiara/integrations/openclaw/opentiara-firewall-plugin.mjs";

export default {
  plugins: [opentiaraFirewall],
};
```

## 3. Audit Installed Skills & Watch Live Blocks

```bash
# Scan ~/.openclaw/skills/**/SKILL.md and local MCP configs before running
npx -y opentiara scan

# Watch real-time firewall blocks in a Little Snitch terminal feed
npx -y opentiara watch
```
