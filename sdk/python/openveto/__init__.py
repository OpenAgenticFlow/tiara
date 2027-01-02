"""OpenVeto zero-dependency Python SDK (HHP v1.0)."""

from .client import (
    OpenVetoClient,
    OpenVetoError,
    OpenTiaraClient,
    OpenTiaraError,
    create_agent_tools,
    register_browser_use_tools,
)

__version__ = "1.1.0"
__all__ = [
    "OpenVetoClient",
    "OpenVetoError",
    "OpenTiaraClient",
    "OpenTiaraError",
    "register_browser_use_tools",
    "create_agent_tools",
    "__version__",
]
