"""
@expose_as_mcp_tool — decorator that marks a BaseAgent method for MCP exposure.

Usage:

    class MyAgent(BaseAgent):
        @audit_logged()                          # HiveGuard enforcement
        @rate_limited(max_calls=30, window_seconds=60)
        @expose_as_mcp_tool(
            name="fetch_url",                    # MCP tool name (defaults to method name)
            description="Fetch a URL safely.",   # MCP tool description
        )
        async def fetch(self, url: str) -> dict:
            ...

The decorator stores metadata on the function via attribute. The
HiveGuardMCPServer.discover_methods() reads that metadata to build the
tool registry.

This is intentionally a marker, not a wrapper — it does NOT change call
behaviour. HiveGuard's enforcement decorators do that. Stacking order
doesn't matter for correctness; for clarity put @expose_as_mcp_tool
LAST (closest to def) so the visible decorator stack reads top-down as
"first applied → last applied → exposed via MCP".
"""

from __future__ import annotations
from typing import Any, Callable, Optional

# Sentinel attribute the server scans for.
_MCP_TOOL_ATTR = "_hg_mcp_tool"


def expose_as_mcp_tool(
    name: Optional[str] = None,
    description: Optional[str] = None,
    schema_override: Optional[dict] = None,
) -> Callable:
    """
    Mark a method for exposure as an MCP tool.

    Args:
        name: Tool name in the MCP catalog. Defaults to the method's __name__.
        description: Human-readable tool description. Defaults to the
            method's __doc__ first line.
        schema_override: Manually-provided JSON Schema for the tool's
            input. Bypasses type-hint derivation. Use when type hints
            are insufficient (e.g., complex unions, dynamic shapes).
    """

    def wrap(fn: Callable) -> Callable:
        meta = {
            "name": name or fn.__name__,
            "description": (
                description
                or (fn.__doc__.strip().split("\n", 1)[0] if fn.__doc__ else "")
            ),
            "schema_override": schema_override,
        }
        setattr(fn, _MCP_TOOL_ATTR, meta)
        return fn

    return wrap


def is_mcp_exposed(fn: Any) -> bool:
    """True iff the function was decorated with @expose_as_mcp_tool."""
    return hasattr(fn, _MCP_TOOL_ATTR)


def get_mcp_metadata(fn: Any) -> dict:
    """Return the metadata dict set by @expose_as_mcp_tool. Empty if absent."""
    return getattr(fn, _MCP_TOOL_ATTR, {})
