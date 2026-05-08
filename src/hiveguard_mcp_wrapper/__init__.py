"""
hiveguard-mcp-wrapper — expose HiveGuard BaseAgent subclasses as MCP servers.

Public API:

    from hiveguard_mcp_wrapper import (
        HiveGuardMCPServer,    # the wrapper class
        expose_as_mcp_tool,    # decorator on agent methods
        InvariantMCPError,     # raised when an enforcement decorator fires
    )

Quick start:

    from hiveguard_mcp_wrapper import HiveGuardMCPServer
    from my_package import MyAgent

    agent = MyAgent("my-agent", agent_type="custom", port=3201)
    server = HiveGuardMCPServer(agent, expose=["fetch", "search"])
    server.run(host="127.0.0.1", port=7301)

The HiveGuard framework's invariants stay enforced INSIDE the wrapped agent.
Invariant violations propagate to the MCP client as structured errors, not
silent failures.
"""

from .server import HiveGuardMCPServer
from .decorator import expose_as_mcp_tool
from .error_mapping import InvariantMCPError

__all__ = [
    "HiveGuardMCPServer",
    "expose_as_mcp_tool",
    "InvariantMCPError",
]

__version__ = "0.1.0"
