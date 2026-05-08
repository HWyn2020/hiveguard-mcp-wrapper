"""
Example: wrap a HiveGuard echo agent and serve it as MCP.

Run:
    python examples/wrap_echo_agent.py

Then from another terminal (or OpenClaw, Claude Desktop, etc.):
    curl -X POST http://127.0.0.1:7301/mcp \\
         -H 'Content-Type: application/json' \\
         -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

    curl -X POST http://127.0.0.1:7301/mcp \\
         -H 'Content-Type: application/json' \\
         -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hello"}}}'
"""
import asyncio
from typing import Any, Dict

# These imports require hiveguard-security-core to be installed.
# pip install hiveguard-security-core
try:
    from framework.agents.base_agent import BaseAgent  # type: ignore
    from framework.security.enforcement import (  # type: ignore
        audit_logged, sanitize_input, rate_limited,
        no_sensitive_in_output, fail_closed,
    )
except ImportError:
    print("ERROR: hiveguard-security-core not installed.")
    print("Install with: pip install hiveguard-security-core")
    raise SystemExit(1)

from hiveguard_mcp_wrapper import HiveGuardMCPServer, expose_as_mcp_tool


class EchoAgent(BaseAgent):
    """A minimal HiveGuard agent that echoes its input."""

    @expose_as_mcp_tool(
        name="echo",
        description="Echo a message back. Sanitized + rate-limited + audited.",
    )
    @audit_logged()
    @sanitize_input()
    @rate_limited(max_calls=60, window_seconds=60)
    @fail_closed(default_return={"status": "failed"})
    async def echo(self, message: str) -> Dict[str, Any]:
        return {"echo": message}

    @expose_as_mcp_tool(
        name="reverse",
        description="Reverse a string. Same enforcement stack as echo.",
    )
    @audit_logged()
    @sanitize_input()
    @rate_limited(max_calls=60, window_seconds=60)
    async def reverse(self, text: str) -> Dict[str, Any]:
        return {"reversed": text[::-1]}

    @no_sensitive_in_output
    def health_payload(self):
        return {"agent_id": self.agent_id, "running": self._running}


def main():
    agent = EchoAgent("echo-demo", agent_type="example", port=3201)
    # Start the underlying agent's HTTP /health endpoint in background.
    asyncio.create_task(agent.start())

    server = HiveGuardMCPServer(
        agent=agent,
        name="echo-demo-mcp",
        require_token=False,  # loopback only — auto-skips token
    )
    print(f"Tools registered: {[t['name'] for t in server.tools]}")

    from hiveguard_mcp_wrapper.transport_http import serve_http
    serve_http(server, host="127.0.0.1", port=7301)


if __name__ == "__main__":
    main()
