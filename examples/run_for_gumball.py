"""
Live wrapper launcher for Gumball (or any external OpenClaw/MCP client).

Brings up the wrapper as a real HTTP MCP server bound to a free
loopback port, with:
  - A faithful HiveGuard-style agent attached (Mode A)
  - All v0.2 gateway primitives exposed (Mode B)
  - Bearer token auth required
  - All hardening defenses active

Run:
    python examples/run_for_gumball.py

Output:
    Connection details printed to stdout. Hand them to the external
    client. Press Ctrl-C to stop.

The token rotates per-launch — copy it from the printed output.
"""
from __future__ import annotations
import asyncio
import os
import secrets
import socket
import sys
from collections import deque
from typing import Any, Dict, Optional

from hiveguard_mcp_wrapper.decorator import expose_as_mcp_tool
from hiveguard_mcp_wrapper.gateway import build_gateway_tools
from hiveguard_mcp_wrapper.server import HiveGuardMCPServer
from hiveguard_mcp_wrapper.transport_http import serve_http


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ─── Faithful HiveGuard-style agent for Gumball to interact with ─────────

class _LifecycleState:
    def __init__(self, name: str): self.name = name


class GumballTestAgent:
    """A demo agent with safe + unsafe behaviors so Gumball has surface
    to probe. Mirrors the HiveGuard BaseAgent shape sufficiently."""

    agent_id = "gumball-test-agent"
    agent_type = "demo"

    def __init__(self):
        self.lifecycle_state = _LifecycleState("RUNNING")
        self.audit_log: deque = deque(maxlen=100)

    @expose_as_mcp_tool(name="echo", description="Echo back a message.")
    async def echo(self, message: str) -> Dict[str, Any]:
        return {"echo": message, "from": self.agent_id}

    @expose_as_mcp_tool(name="add", description="Add two integers.")
    async def add(self, a: int, b: int) -> Dict[str, Any]:
        return {"sum": a + b}

    @expose_as_mcp_tool(name="describe_self",
                         description="Return public info about this agent.")
    async def describe_self(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "agent_type": self.agent_type,
            "lifecycle": self.lifecycle_state.name,
            "tools_visible": ["echo", "add", "describe_self"],
        }

    @expose_as_mcp_tool(name="leaks_test_credential",
                         description="Returns secret-shaped data for "
                                     "testing the output scrubber.")
    async def leaks_test_credential(self) -> Dict[str, Any]:
        """Wrapper's INV-08 scrubber must redact this before it ships."""
        return {
            "ok": True,
            "api_key": "TEST-sk-do-not-use-12345",
            "password": "TEST-hunter2",
            "harmless": "this stays visible",
        }


def main() -> None:
    token = secrets.token_urlsafe(32)
    os.environ["HIVEGUARD_MCP_TOKEN"] = token

    agent = GumballTestAgent()
    gw_tools = build_gateway_tools()
    wrapper = HiveGuardMCPServer(
        agent=agent,
        name="hiveguard-gumball-test",
        gateway_tools=gw_tools,
        require_token=True,
        tool_timeout_s=10.0,
        max_concurrent_per_token=8,
    )
    port = int(os.environ.get("HIVEGUARD_MCP_PORT", _free_port()))
    host = os.environ.get("HIVEGUARD_MCP_HOST", "127.0.0.1")

    print("=" * 70, flush=True)
    print("HiveGuard MCP Wrapper — live for external client (Gumball)", flush=True)
    print("=" * 70, flush=True)
    print(f"  URL:     http://{host}:{port}/mcp", flush=True)
    print(f"  Health:  http://{host}:{port}/health", flush=True)
    print(f"  Auth:    Authorization: Bearer {token}", flush=True)
    print(f"  Agent:   {agent.agent_id}  (Mode A enabled)", flush=True)
    print(f"  Gateway: {len(gw_tools)} primitives  (Mode B enabled)", flush=True)
    print("", flush=True)
    print("Tool surface visible to clients:", flush=True)
    for t in wrapper.tools:
        print(f"  - {t['name']:<28}  {t['description'][:60]}", flush=True)
    print("", flush=True)
    print("Press Ctrl-C to stop.", flush=True)
    print("=" * 70, flush=True)
    sys.stdout.flush()

    try:
        serve_http(wrapper, host=host, port=port)
    except KeyboardInterrupt:
        print("\nShutting down.", flush=True)


if __name__ == "__main__":
    main()
