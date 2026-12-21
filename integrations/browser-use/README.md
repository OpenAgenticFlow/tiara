# OpenTiara × `browser-use` Integration

Zero-dependency Python 3 middleware connecting [`browser-use`](https://github.com/browser-use/browser-use) to your local OpenTiara Hub — with optional **Zero-Trust Blind CDP Firewall Proxy (`--cdp-proxy-port`)** isolation so `browser-use` can never read injected passwords, OTPs, or cookies.

## Quickstart

```bash
# 1. Start OpenTiara Hub with Blind CDP Firewall Proxy on 127.0.0.1:9223
opentiara start --cdp-url http://127.0.0.1:9222 --cdp-proxy-port 9223 --tunnel cloudflare
```

```python
from browser_use import Agent, Browser, Controller
from opentiara_client import OpenTiaraClient, register_browser_use_tools

controller = Controller()
# Auto-discovers ~/.opentiara/runtime.json (or uses OPENTIARA_HUB_URL + OPENTIARA_TOKEN)
register_browser_use_tools(controller, OpenTiaraClient(agent="browser-use"))

# Point browser-use at OpenTiara's Blind CDP Firewall Proxy (9223), NOT raw Chrome (9222)
browser = Browser(cdp_url="http://127.0.0.1:9223")
```
