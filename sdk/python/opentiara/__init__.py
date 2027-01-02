"""Backward-compatible alias package for OpenVeto (`openveto`)."""

from openveto import (
    OpenTiaraClient,
    OpenTiaraError,
    OpenVetoClient,
    OpenVetoError,
    create_agent_tools,
    register_browser_use_tools,
)

__version__ = "1.1.0"
__all__ = [
    "OpenTiaraClient",
    "OpenTiaraError",
    "OpenVetoClient",
    "OpenVetoError",
    "register_browser_use_tools",
    "create_agent_tools",
    "__version__",
]
