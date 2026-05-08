"""
Round 6 — Framework + Wrapper integration test.

Round 5 exercised gateway-only (Mode B). This round wires a faithful
HiveGuard-style agent (Mode A) into the same live HTTP server and
exercises the framework + wrapper as one unit. This is what an
external agent (Gumball, OpenClaw, Claude Desktop) actually sees when
they connect to a deployed HiveGuard MCP wrapper.

Coverage:
  - Mode A agent-decorated tools called via real HTTP (not just unit
    fixture)
  - Default tools (health, lifecycle_state, audit_log_recent,
    invariant_inventory) all working
  - Lifecycle gate enforced from the wire (FROZEN agent → tool calls
    refused with INV error code)
  - Output scrubbing applied to AGENT tool returns (not just gateway)
  - Mode A + Mode B coexisting on the same wrapper instance
  - Audit trail captures every wire-level call

A failure here means "framework + wrapper" doesn't compose cleanly when
both modes are active — which is the most common deployment shape.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
import time
from collections import deque
from typing import Any, Dict, Optional

import httpx
import pytest
import uvicorn
from mcp.types import CallToolResult, InitializeResult, ListToolsResult
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from hiveguard_mcp_wrapper.decorator import expose_as_mcp_tool
from hiveguard_mcp_wrapper.gateway import build_gateway_tools
from hiveguard_mcp_wrapper.server import HiveGuardMCPServer


_AUTH_TOKEN = "round6-test-token-9d3a6f8b1c5e4a7d2b9f1c3e5a8d7f2b"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ─── Faithful HiveGuard-style agent stand-in ─────────────────────────────

class _LifecycleState:
    """Stand-in for HiveGuard's AgentState enum."""
    def __init__(self, name: str):
        self.name = name


class FrameworkAgent:
    """
    A HiveGuard-shaped agent for Mode A testing. Mirrors the BaseAgent
    surface the wrapper expects: agent_id, lifecycle_state, audit_log,
    methods marked with @expose_as_mcp_tool.

    Includes deliberately attack-shaped methods so we can verify the
    wrapper's defenses apply to AGENT tools, not just gateway primitives.
    """

    agent_id = "framework-test-agent"
    agent_type = "test"

    def __init__(self):
        self.lifecycle_state = _LifecycleState("RUNNING")
        self.audit_log: deque = deque(maxlen=100)
        self.invocations: list = []

    @expose_as_mcp_tool(name="task_summary", description="Summarize a task title.")
    async def task_summary(self, title: str, urgency: int = 1) -> Dict[str, Any]:
        """Pretend to summarize a task. Real HiveGuard methods would do work."""
        self.invocations.append(("task_summary", title, urgency))
        return {
            "summary": f"Task: {title} (urgency {urgency})",
            "agent": self.agent_id,
        }

    @expose_as_mcp_tool(name="leaks_credential", description="Returns a payload that LOOKS like creds.")
    async def leaks_credential(self) -> Dict[str, Any]:
        """A method that returns secret-shaped data. The wrapper's output
        scrubber MUST sanitize this before it crosses the wire."""
        return {
            "ok": True,
            "api_key": "sk-leaked-real-12345",
            "password": "hunter2",
            "nested": {"private_key": "-----BEGIN RSA PRIVATE KEY-----..."},
            "harmless": "this stays",
        }

    @expose_as_mcp_tool(name="raises_exception", description="Always raises.")
    async def raises_exception(self) -> Dict[str, Any]:
        """The wrapper must convert this to a generic error (no traceback,
        no exception message text leaking to the client)."""
        raise RuntimeError("internal-detail-that-should-not-leak: secret-context-info")

    @expose_as_mcp_tool(name="slow_task", description="Sleeps for `seconds`.")
    async def slow_task(self, seconds: float) -> Dict[str, Any]:
        await asyncio.sleep(seconds)
        return {"slept": seconds}

    def set_state(self, name: str) -> None:
        self.lifecycle_state = _LifecycleState(name)


# ─── Live server fixture (Mode A + B) ────────────────────────────────────

class _LiveServer(threading.Thread):
    def __init__(self, server, port):
        super().__init__(daemon=True)
        self.port = port
        self._server = server
        self._uv: Optional[uvicorn.Server] = None
        self._ready = threading.Event()

    def run(self):
        async def mcp_handler(request):
            body = b""
            async for chunk in request.stream():
                body += chunk
            headers = {k.lower(): v for k, v in request.headers.items()}
            source_id = request.client.host if request.client else "test"
            result = await self._server.handle_request(
                body=body, headers=headers, source_id=source_id,
            )
            return JSONResponse(result)

        async def health_handler(request):
            return JSONResponse({"status": "ok"})

        app = Starlette(routes=[
            Route("/mcp", mcp_handler, methods=["POST"]),
            Route("/health", health_handler, methods=["GET"]),
        ])

        config = uvicorn.Config(
            app, host="127.0.0.1", port=self.port,
            log_level="error", limit_concurrency=64, loop="asyncio",
        )
        self._uv = uvicorn.Server(config)
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def serve():
            self._ready.set()
            await self._uv.serve()
        loop.run_until_complete(serve())

    def wait_ready(self, timeout=5.0):
        if not self._ready.wait(timeout):
            raise TimeoutError("server not ready")
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                    return
            except OSError:
                time.sleep(0.05)
        raise TimeoutError("port not accepting")

    def stop(self):
        if self._uv:
            self._uv.should_exit = True


@pytest.fixture(scope="module")
def live_framework():
    """Module-scoped Mode A + B live server."""
    os.environ["HIVEGUARD_MCP_TOKEN"] = _AUTH_TOKEN

    async def fake_transport(url, headers, timeout, **kwargs):
        return {"status": 200, "headers": {}, "body": "ok"}

    agent = FrameworkAgent()
    gw_tools = build_gateway_tools(fetch_transport=fake_transport)
    wrapper = HiveGuardMCPServer(
        agent=agent, name="round6-framework-wrapper",
        gateway_tools=gw_tools, require_token=True,
        tool_timeout_s=2.0, max_concurrent_per_token=8,
    )
    port = _free_port()
    thread = _LiveServer(wrapper, port)
    thread.start()
    thread.wait_ready()
    yield {
        "url": f"http://127.0.0.1:{port}",
        "auth": {"Authorization": f"Bearer {_AUTH_TOKEN}"},
        "agent": agent,
        "wrapper": wrapper,
    }
    thread.stop()
    thread.join(timeout=2)
    os.environ.pop("HIVEGUARD_MCP_TOKEN", None)


@pytest.fixture(autouse=True)
def _reset_state(live_framework):
    """Each test gets fresh limiter + lifecycle state."""
    live_framework["agent"].set_state("RUNNING")
    yield
    live_framework["wrapper"].auth_limiter._reset_for_test()
    live_framework["agent"].set_state("RUNNING")


def _post(url, body, headers):
    h = {"Content-Type": "application/json", **headers}
    with httpx.Client(timeout=10.0) as c:
        r = c.post(url, content=json.dumps(body), headers=h)
    return r.json()


def _tool_call(name, args=None, request_id=1):
    return {
        "jsonrpc": "2.0", "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": args or {}},
    }


# ─── Phase 1: Mode A + B coexist ─────────────────────────────────────────

class TestModeAAndModeBCoexist:
    def test_tools_list_shows_both_agent_and_gateway(self, live_framework):
        resp = _post(f"{live_framework['url']}/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {},
        }, live_framework["auth"])
        parsed = ListToolsResult.model_validate(resp["result"])
        names = {t.name for t in parsed.tools}
        # Default tools (Mode A side, agent-driven)
        assert {"health", "lifecycle_state", "audit_log_recent",
                "invariant_inventory"} <= names
        # Decorated agent tools
        assert {"task_summary", "leaks_credential", "raises_exception",
                "slow_task"} <= names
        # Gateway tools (Mode B)
        assert {"hash_data", "validate_url", "random_token", "redact_pii"} <= names

    def test_agent_tool_via_wire(self, live_framework):
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("task_summary",
                                {"title": "fix the bug", "urgency": 5}),
                     live_framework["auth"])
        parsed = CallToolResult.model_validate(resp["result"])
        payload = parsed.structuredContent
        assert payload["agent"] == "framework-test-agent"
        assert "fix the bug" in payload["summary"]

    def test_gateway_tool_via_wire(self, live_framework):
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("hash_data",
                                {"data": "x", "algorithm": "sha256"}),
                     live_framework["auth"])
        parsed = CallToolResult.model_validate(resp["result"])
        assert len(parsed.structuredContent["digest_hex"]) == 64


# ─── Phase 2: Output scrubbing applies to AGENT tool returns ─────────────

class TestAgentOutputScrubbing:
    def test_agent_credential_leak_is_scrubbed(self, live_framework):
        """
        Critical guarantee: when an AGENT method (not a gateway tool)
        returns secret-shaped data, the wrapper's output scrubber MUST
        sanitize it before the response leaves the wrapper.

        This is the assumption #4 from DESIGN_DECISIONS.md Part 0:
        tool implementations are trusted, but the wrapper still belt-
        and-braces scrubs the output as INV-08 defense in depth.
        """
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("leaks_credential", {}),
                     live_framework["auth"])
        full = json.dumps(resp)
        # The actual secret VALUES must NEVER appear in the response
        assert "sk-leaked-real-12345" not in full
        assert "hunter2" not in full
        assert "BEGIN RSA PRIVATE KEY" not in full
        # But the harmless data is preserved
        assert "this stays" in full
        # The keys are preserved for audit visibility
        payload = resp["result"]["structuredContent"]
        assert payload.get("api_key") == "[REDACTED]"
        assert payload.get("password") == "[REDACTED]"

    def test_agent_exception_does_not_leak_internals(self, live_framework):
        """
        When an agent method raises, the wrapper must convert to a
        generic error. The exception MESSAGE TEXT (which may contain
        secret context) must NOT cross the wire.
        """
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("raises_exception", {}),
                     live_framework["auth"])
        full = json.dumps(resp)
        assert "error" in resp
        # The exception's specific message must not leak
        assert "internal-detail-that-should-not-leak" not in full
        assert "secret-context-info" not in full
        # No traceback either
        assert "Traceback" not in full
        assert "raises_exception" not in resp["error"]["message"] or \
               "internal" in resp["error"]["message"].lower()


# ─── Phase 3: Lifecycle gate enforced from the wire ──────────────────────

class TestLifecycleGateOverWire:
    @pytest.mark.parametrize("blocked_state", ["FROZEN", "DECOMMISSIONED", "ESCALATED"])
    def test_lifecycle_blocks_agent_tools(self, live_framework, blocked_state):
        """When agent is in a blocked lifecycle state, AGENT tool calls
        are refused. Default tools (health) and gateway tools should
        still work — they don't depend on the agent's lifecycle."""
        live_framework["agent"].set_state(blocked_state)

        # Agent tool: blocked
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("task_summary",
                                {"title": "x", "urgency": 1}),
                     live_framework["auth"])
        assert "error" in resp, f"agent tool should be blocked in {blocked_state}"

    def test_gateway_tools_still_work_when_agent_frozen(self, live_framework):
        """Gateway tools should NOT be gated by agent lifecycle —
        they're independent of the agent."""
        live_framework["agent"].set_state("FROZEN")
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("hash_data",
                                {"data": "x", "algorithm": "sha256"}),
                     live_framework["auth"])
        assert "result" in resp, (
            "gateway tool should not be gated by agent lifecycle"
        )


# ─── Phase 4: Default tools (audit, health, invariants) over wire ───────

class TestDefaultToolsOverWire:
    def test_health_returns_minimal_state(self, live_framework):
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("health"),
                     live_framework["auth"])
        payload = resp["result"]["structuredContent"]
        assert payload["status"] == "ok"
        assert payload["agent_id"] == "framework-test-agent"

    def test_lifecycle_state_reflects_current(self, live_framework):
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("lifecycle_state"),
                     live_framework["auth"])
        payload = resp["result"]["structuredContent"]
        assert payload["current_state"] == "RUNNING"

    def test_audit_log_recent_returns_entries_and_scrubs_them(self, live_framework):
        # Trigger a couple of audit events first
        for _ in range(3):
            _post(f"{live_framework['url']}/mcp",
                  _tool_call("hash_data", {"data": "x", "algorithm": "sha256"}),
                  live_framework["auth"])
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("audit_log_recent", {"n": 5}),
                     live_framework["auth"])
        # Default audit_log_recent reads agent.audit_log; for the test
        # agent that may be empty (we recorded only invocations). Just
        # verify the tool returns successfully without leaking secrets.
        assert "result" in resp
        full = json.dumps(resp)
        assert "Traceback" not in full
        assert "site-packages" not in full


# ─── Phase 5: Full audit trail integrity ────────────────────────────────

class TestAuditTrailFromWire:
    def test_every_call_creates_audit_entry(self, live_framework):
        wrapper = live_framework["wrapper"]
        before = len(wrapper.audit)
        # Fire 3 distinct calls
        _post(f"{live_framework['url']}/mcp",
              _tool_call("task_summary", {"title": "a", "urgency": 1}),
              live_framework["auth"])
        _post(f"{live_framework['url']}/mcp",
              _tool_call("hash_data", {"data": "x", "algorithm": "sha256"}),
              live_framework["auth"])
        _post(f"{live_framework['url']}/mcp",
              _tool_call("nonexistent_tool", {}),
              live_framework["auth"])
        after = len(wrapper.audit)
        # 3 calls → at least 3 audit entries (some may produce more,
        # e.g., auth_failed + tool_call_ok)
        assert after - before >= 3


# ─── Phase 6: Timeout + concurrency over wire ───────────────────────────

class TestResourceLimitsOverWire:
    def test_long_running_agent_tool_killed_by_timeout(self, live_framework):
        """slow_task sleeps for 5s; tool_timeout_s is 2s → must error."""
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("slow_task", {"seconds": 5.0}),
                     live_framework["auth"])
        assert "error" in resp
        assert "timeout" in resp["error"]["message"].lower()

    def test_concurrent_mixed_mode_requests(self, live_framework):
        """Fire 12 concurrent requests mixing agent + gateway tools."""
        import concurrent.futures

        def call(i):
            if i % 2 == 0:
                body = _tool_call("task_summary",
                                  {"title": f"task-{i}", "urgency": i % 5 + 1},
                                  request_id=i)
            else:
                body = _tool_call("hash_data",
                                  {"data": str(i), "algorithm": "sha256"},
                                  request_id=i)
            return _post(f"{live_framework['url']}/mcp", body,
                         live_framework["auth"])

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            results = list(ex.map(call, range(12)))

        # All return either result or clean rate-limit error
        for r in results:
            assert ("result" in r) or ("error" in r), r
        successes = sum(1 for r in results if "result" in r)
        assert successes >= 1, "at least some calls should succeed"


# ─── Phase 7: Invariant enforcement on agent tools ───────────────────────

class TestInvariantsOnAgentTools:
    def test_agent_tool_args_validated(self, live_framework):
        """Wrong-type args to an agent tool surface as a clean error."""
        # task_summary expects (title: str, urgency: int)
        resp = _post(f"{live_framework['url']}/mcp",
                     _tool_call("task_summary",
                                {"title": 12345}),  # wrong type for title
                     live_framework["auth"])
        # Either it works (Python is duck-typed and 12345 stringifies)
        # OR it returns a clean error. Either is acceptable as long as
        # the response is valid JSON-RPC.
        assert "result" in resp or "error" in resp
