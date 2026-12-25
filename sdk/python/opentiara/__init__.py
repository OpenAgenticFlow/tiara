"""OpenTiara zero-dependency Python SDK (HHP v1.0)."""

from .client import (
    OpenTiaraClient,
    OpenTiaraError,
    create_agent_tools,
    register_browser_use_tools,
)

__version__ = "0.10.0"
__all__ = [
    "OpenTiaraClient",
    "OpenTiaraError",
    "register_browser_use_tools",
    "create_agent_tools",
    "__version__",
]
