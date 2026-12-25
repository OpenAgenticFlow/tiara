<!-- mcp-name: io.github.OpenAgenticFlow/tiara -->

# `opentiara` — Zero-Dependency Python SDK (`HHP v1.0`)

Connect **browser-use**, **Playwright Python**, **LangGraph**, **CrewAI**, or **OpenAI Agents SDK** to your local **OpenTiara Human Sidecar** with **0 secret bytes exposed to LLMs** and **0 third-party dependencies**.

## Install

```bash
pip install opentiara
# or
uv add opentiara
```

## Quickstart

```python
from opentiara import OpenTiaraClient

# Auto-discovers ~/.opentiara/runtime.json from your running Hub
tiara = OpenTiaraClient(agent="my-python-agent")

# 1. Zero-wait Blind TOTP (RFC 6238 injected straight into Chrome DOM — 0 B to LLM)
tiara.request_blind_totp(
    origin="https://github.com",
    vault_ref="op://Personal/GitHub/totp",
    selector='input[name="app_otp"]',
)

# 2. Parameter-Bound PAUSED_FOR_HUMAN Approval + Sidecar Execution Verification
approved = tiara.request_approval(
    action="wire_transfer",
    summary="Wire $42.00 to Kyoto Hotel",
    origin="https://bank.example.com",
    risk_level="critical",
    bound_params={"amount": "$42.00", "currency": "USD", "recipient": "kyoto-hotel"},
)
tiara.verify_execution(
    approved["ticketId"],
    action="wire_transfer",
    origin="https://bank.example.com",
    params={"amount": "$42.00", "currency": "USD", "recipient": "kyoto-hotel"},
)
```

## Framework Adapters

- **`browser-use`**: `register_browser_use_tools(controller, tiara)`
- **LangGraph / CrewAI / Custom**: `create_agent_tools(tiara)`
