"""
Shared pytest fixtures + a mock BaseAgent stand-in.

We don't depend on hiveguard-security-core being installed for the tests
to run. The wrapper does defensive imports; tests use a MockAgent that
mimics the BaseAgent shape sufficiently.
"""
from __future__ import annotations
import asyncio
from collections import deque
from typing import Any, Dict, List

import pytest


class _MockState:
    """Stand-in for AgentState enum value."""
    def __init__(self, name: str):
        self.name = name

    def __str__(self):
        return self.name


class MockAgent:
    """
    Minimal BaseAgent stand-in for testing the wrapper.

    Has: agent_id, agent_type, lifecycle_state, _running, audit_log,
         a few methods to expose as tools, an ability to switch state.
    """
    def __init__(
        self, agent_id: str = "mock-agent",
        agent_type: str = "test",
        port: int = 0,
    ):
        self.agent_id = agent_id
        self.agent_type = agent_type
        self.port = port
        self._running = True
        self.lifecycle_state = _MockState("RUNNING")
        self.audit_log: deque = deque(maxlen=100)
        self.invocations: List[Dict[str, Any]] = []

    async def echo(self, message: str) -> Dict[str, Any]:
        """Echoes the input."""
        self.invocations.append({"tool": "echo", "message": message})
        self.audit_log.append({"tool": "echo", "args": {"message": message}})
        return {"echo": message}

    async def add(self, a: int, b: int) -> Dict[str, Any]:
        """Add two integers."""
        self.invocations.append({"tool": "add", "a": a, "b": b})
        return {"sum": a + b}

    async def slow(self, seconds: float) -> Dict[str, Any]:
        """Sleep for `seconds` then return."""
        await asyncio.sleep(seconds)
        return {"slept": seconds}

    async def boom(self) -> Dict[str, Any]:
        """Raises an arbitrary exception."""
        raise RuntimeError("intentional failure")

    async def leak_creds(self) -> Dict[str, Any]:
        """Return a dict containing what looks like a credential."""
        return {
            "ok": True,
            "api_key": "sk-leaked-12345",
            "nested": {"password": "hunter2"},
        }

    async def hidden(self) -> Dict[str, Any]:
        """Should NOT be exposed unless explicitly added to expose=[]."""
        return {"secret": True}

    def set_state(self, name: str) -> None:
        self.lifecycle_state = _MockState(name)


@pytest.fixture
def mock_agent():
    return MockAgent()


@pytest.fixture
def headers_ok():
    return {
        "host": "127.0.0.1:7301",
        "content-type": "application/json",
        "content-length": "100",
    }


@pytest.fixture
def headers_with_auth(monkeypatch):
    """Headers including a bearer token; sets HIVEGUARD_MCP_TOKEN env."""
    monkeypatch.setenv("HIVEGUARD_MCP_TOKEN", "test-token-abc123")
    return {
        "host": "127.0.0.1:7301",
        "content-type": "application/json",
        "content-length": "100",
        "authorization": "Bearer test-token-abc123",
    }


def jsonrpc_call(method: str, params: dict = None, request_id: int = 1) -> bytes:
    """Build a JSON-RPC 2.0 tools/call body."""
    import json
    return json.dumps({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
        "params": params or {},
    }).encode("utf-8")


def jsonrpc_tool_call(tool_name: str, arguments: dict = None,
                       request_id: int = 1) -> bytes:
    return jsonrpc_call(
        "tools/call",
        {"name": tool_name, "arguments": arguments or {}},
        request_id,
    )


def tool_payload(resp: dict) -> dict:
    """
    Extract the structured tool payload from a tools/call response.

    Per MCP spec, tools/call returns a CallToolResult with:
      - content: array of TextContent / etc.
      - structuredContent: the typed payload dict (preferred by clients)

    Tests use this helper to read the actual tool output regardless of
    where the wrapper stores it. Initialize / tools/list responses are
    NOT wrapped — read those via resp["result"] directly.
    """
    if "result" not in resp:
        raise AssertionError(
            f"response has no 'result' key (likely an error): {resp}"
        )
    result = resp["result"]
    if isinstance(result, dict) and "structuredContent" in result:
        return result["structuredContent"]
    return result
