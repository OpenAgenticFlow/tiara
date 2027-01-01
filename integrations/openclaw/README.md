# OpenTiara for OpenClaw

OpenTiara adds a local approval layer and a fast regex tripwire to your **OpenClaw** agent: pause irreversible actions for a human, show the outcome and risk terms, bind the approval to the state shown, and flag common secret reads (`.env`, `~/.ssh`, AWS keys, Chrome cookies, macOS Keychain) or malicious MCP tool lists. The tripwire is best-effort — command-string rules can be bypassed and are not a security boundary. Zero npm dependencies.

## 1. Register OpenTiara MCP in OpenClaw

```bash
openclaw mcp add opentiara -- npx -y opentiara mcp --auto-connect
# Or auto-detect & configure with:
npx -y opentiara connect openclaw
```

## 2. Enable the `tool:pre` Tripwire + Approval Plugin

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

# Watch real-time tripwire blocks in a terminal feed
npx -y opentiara watch
```
