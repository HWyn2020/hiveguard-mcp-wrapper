"""Integration tests for HiveGuardMCPServer (Mode A — wrapping an agent)."""
import json
import pytest

from hiveguard_mcp_wrapper.server import HiveGuardMCPServer
from hiveguard_mcp_wrapper.decorator import expose_as_mcp_tool

from conftest import MockAgent, jsonrpc_call, jsonrpc_tool_call, tool_payload


@pytest.fixture
def wrapped_server(mock_agent, monkeypatch):
    # Mark some methods as exposed
    MockAgent.echo = expose_as_mcp_tool(name="echo")(MockAgent.echo)
    MockAgent.add = expose_as_mcp_tool(name="add")(MockAgent.add)
    MockAgent.slow = expose_as_mcp_tool(name="slow")(MockAgent.slow)
    MockAgent.boom = expose_as_mcp_tool(name="boom")(MockAgent.boom)
    MockAgent.leak_creds = expose_as_mcp_tool(name="leak_creds")(MockAgent.leak_creds)
    monkeypatch.delenv("HIVEGUARD_MCP_TOKEN", raising=False)
    return HiveGuardMCPServer(
        agent=mock_agent, name="test", require_token=False,
        tool_timeout_s=2.0,
    )


@pytest.fixture
def headers():
    return {"content-type": "application/json"}


@pytest.mark.asyncio
async def test_initialize(wrapped_server, headers):
    body = jsonrpc_call("initialize")
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert resp["jsonrpc"] == "2.0"
    assert "result" in resp
    assert resp["result"]["serverInfo"]["name"] == "test"
    assert resp["result"]["serverInfo"]["vendor"] == "UBava OÜ"


@pytest.mark.asyncio
async def test_tools_list_includes_default_and_decorated(wrapped_server, headers):
    body = jsonrpc_call("tools/list")
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    tool_names = {t["name"] for t in resp["result"]["tools"]}
    # Default tools
    assert {"health", "lifecycle_state", "audit_log_recent", "invariant_inventory"} <= tool_names
    # Agent-decorated tools
    assert {"echo", "add", "slow", "boom", "leak_creds"} <= tool_names


@pytest.mark.asyncio
async def test_call_decorated_tool_returns_result(wrapped_server, headers):
    body = jsonrpc_tool_call("echo", {"message": "hello"})
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert "result" in resp
    assert tool_payload(resp)["echo"] == "hello"


@pytest.mark.asyncio
async def test_call_with_int_args(wrapped_server, headers):
    body = jsonrpc_tool_call("add", {"a": 5, "b": 7})
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["sum"] == 12


@pytest.mark.asyncio
async def test_unknown_tool_returns_error(wrapped_server, headers):
    body = jsonrpc_tool_call("does_not_exist", {})
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert "error" in resp
    assert "unknown tool" in resp["error"]["message"]


@pytest.mark.asyncio
async def test_unsupported_method_returns_error(wrapped_server, headers):
    body = jsonrpc_call("nonsense/method")
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_tool_timeout_kills_long_call(wrapped_server, headers):
    # slow tool sleeps for `seconds`; timeout is 2s
    body = jsonrpc_tool_call("slow", {"seconds": 5})
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert "error" in resp
    assert "timeout" in resp["error"]["message"].lower()


@pytest.mark.asyncio
async def test_tool_exception_returns_internal_error(wrapped_server, headers):
    body = jsonrpc_tool_call("boom", {})
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert "error" in resp
    # Generic — no stack trace, no message detail
    assert "Internal" in resp["error"]["message"]
    # Stack trace should NOT be in the response
    assert "Traceback" not in json.dumps(resp)
    assert "intentional failure" not in json.dumps(resp)


@pytest.mark.asyncio
async def test_output_scrubbing_redacts_credential_in_response(
    wrapped_server, headers,
):
    body = jsonrpc_tool_call("leak_creds", {})
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert "result" in resp
    payload = json.dumps(resp)
    # The actual secret VALUES must not appear anywhere in the response
    assert "sk-leaked-12345" not in payload
    assert "hunter2" not in payload
    # Keys are preserved for audit visibility, values are flat-redacted
    result = tool_payload(resp)
    assert result.get("api_key") == "[REDACTED]"
    # Nested password is also redacted
    assert result.get("nested", {}).get("password") == "[REDACTED]"


@pytest.mark.asyncio
async def test_lifecycle_gate_blocks_decommissioned(
    wrapped_server, headers, mock_agent,
):
    mock_agent.set_state("DECOMMISSIONED")
    body = jsonrpc_tool_call("echo", {"message": "x"})
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_lifecycle_gate_blocks_frozen(
    wrapped_server, headers, mock_agent,
):
    mock_agent.set_state("FROZEN")
    body = jsonrpc_tool_call("echo", {"message": "x"})
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_health_default_tool(wrapped_server, headers):
    body = jsonrpc_tool_call("health", {})
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert "result" in resp
    payload = tool_payload(resp)
    assert payload["status"] == "ok"
    assert payload["agent_id"] == "mock-agent"


@pytest.mark.asyncio
async def test_lifecycle_state_default_tool(wrapped_server, headers):
    body = jsonrpc_tool_call("lifecycle_state", {})
    resp = await wrapped_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["current_state"] == "RUNNING"


@pytest.mark.asyncio
async def test_explicit_expose_adds_undecorated_method():
    agent = MockAgent()
    server = HiveGuardMCPServer(
        agent=agent, expose=["hidden"], require_token=False,
    )
    tool_names = {t["name"] for t in server.tools}
    assert "hidden" in tool_names
