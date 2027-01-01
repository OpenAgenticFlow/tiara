# OpenTiara × `browser-use` Integration

Zero-dependency Python 3 middleware connecting [`browser-use`](https://github.com/browser-use/browser-use) to your local OpenTiara Hub — with an optional **Blind CDP proxy (`--cdp-proxy-port`)** that blocks documented credential/cookie extraction CDP methods while allowing benign navigation.

## Quickstart

```bash
# 1. Start OpenTiara Hub with the Blind CDP proxy on 127.0.0.1:9223
opentiara start --cdp-url http://127.0.0.1:9222 --cdp-proxy-port 9223 --tunnel cloudflare
```

```python
from browser_use import Agent, Browser, Controller
from opentiara_client import OpenTiaraClient, register_browser_use_tools

controller = Controller()
# Auto-discovers ~/.opentiara/runtime.json (or uses OPENTIARA_HUB_URL + OPENTIARA_TOKEN)
register_browser_use_tools(controller, OpenTiaraClient(agent="browser-use"))

# Point browser-use at OpenTiara's Blind CDP proxy (9223), NOT raw Chrome (9222)
browser = Browser(cdp_url="http://127.0.0.1:9223")
```
