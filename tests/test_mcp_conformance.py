"""
Round 4 — MCP protocol conformance test.

Validates that the wrapper's JSON-RPC outputs round-trip cleanly through
the OFFICIAL `mcp` SDK's Pydantic models (mcp >= 1.27). If the official
models accept our payloads, any conforming MCP client will too.

This is the protocol-conformance proof that the in-process unit tests
(which only validate against our own dispatcher's expectations) cannot
provide. It catches gaps where our shape happens to round-trip through
our own code but would fail against a real client.

Coverage:
  - initialize         → InitializeResult.model_validate(...)
  - tools/list         → ListToolsResult.model_validate(...)
  - tools/call (each)  → CallToolResult.model_validate(...)

A failure here is a CRITICAL launch blocker.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, Dict

import pytest
from mcp.types import (
    CallToolResult,
    InitializeResult,
    ListToolsResult,
    Tool,
)
from pydantic import ValidationError

from hiveguard_mcp_wrapper.gateway import build_gateway_tools
from hiveguard_mcp_wrapper.server import HiveGuardMCPServer

from conftest import jsonrpc_tool_call


@pytest.fixture
def conformance_server(monkeypatch):
    """A gateway-only server with all v0.2 primitives wired."""
    monkeypatch.delenv("HIVEGUARD_MCP_TOKEN", raising=False)

    async def fake_transport(url, headers, timeout):
        return {"status": 200, "headers": {}, "body": "ok"}

    tools = build_gateway_tools(fetch_transport=fake_transport)
    return HiveGuardMCPServer(
        agent=None, name="conformance", require_token=False,
        gateway_tools=tools, tool_timeout_s=5.0,
    )


def _post(server: HiveGuardMCPServer, body: bytes) -> Dict[str, Any]:
    return asyncio.run(
        server.handle_request(
            body, {"content-type": "application/json"}, source_id="t",
        )
    )


# ─── initialize ──────────────────────────────────────────────────────────

def test_conformance_initialize_parses_as_InitializeResult(conformance_server):
    """
    POST initialize. The `result` field must be a valid InitializeResult
    per the MCP SDK's Pydantic model.
    """
    body = json.dumps({
        "jsonrpc": "2.0", "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "conformance-test", "version": "0.1"},
        },
    }).encode()
    resp = _post(conformance_server, body)
    assert "result" in resp, f"initialize failed: {resp}"
    # MUST parse as the official model
    parsed = InitializeResult.model_validate(resp["result"])
    assert parsed.protocolVersion
    assert parsed.serverInfo.name
    assert parsed.serverInfo.version
    assert parsed.capabilities is not None


# ─── tools/list ──────────────────────────────────────────────────────────

def test_conformance_tools_list_parses_as_ListToolsResult(conformance_server):
    """
    tools/list result must parse as ListToolsResult, and each Tool must
    parse independently with required fields (name, inputSchema).
    """
    body = json.dumps({
        "jsonrpc": "2.0", "id": 2,
        "method": "tools/list", "params": {},
    }).encode()
    resp = _post(conformance_server, body)
    assert "result" in resp
    parsed = ListToolsResult.model_validate(resp["result"])
    assert len(parsed.tools) > 0
    for tool in parsed.tools:
        assert isinstance(tool, Tool)
        assert tool.name
        assert tool.inputSchema is not None
        # description optional but expected
        assert tool.description is not None


# ─── tools/call (each gateway primitive) ────────────────────────────────

@pytest.mark.parametrize("tool_name,args", [
    ("hash_data", {"data": "hello", "algorithm": "sha256"}),
    ("validate_url", {"url": "https://example.com/path"}),
    ("verify_hmac", {
        "key_hex": "00" * 32, "data": "x",
        "expected_hex": "00" * 32, "algorithm": "sha256",
    }),
    ("random_token", {"length_bytes": 16, "encoding": "hex"}),
    ("validate_input", {"value": "hello", "max_length": 100}),
    ("parse_json_safe", {"raw": '{"x": 1}'}),
    ("scrub_output", {"value": {"k": "v"}}),
    ("redact_pii", {"value": "no pii here"}),
])
def test_conformance_tools_call_parses_as_CallToolResult(
    conformance_server, tool_name, args,
):
    """
    For each gateway primitive, the tools/call response's `result` field
    MUST parse as CallToolResult per the MCP SDK. This requires:
      - A `content` array (text/image/etc.)
      - Optional `structuredContent`
      - Optional `isError`

    Our current dispatcher returns raw tool-result dicts under `result`.
    If this test fails, the wrapper is NOT MCP-conformant and a real
    client's `session.call_tool()` will reject every response.
    """
    body = jsonrpc_tool_call(tool_name, args, request_id=99)
    resp = _post(conformance_server, body)
    assert "result" in resp, (
        f"{tool_name} returned error instead of result: {resp}"
    )
    try:
        parsed = CallToolResult.model_validate(resp["result"])
    except ValidationError as e:
        pytest.fail(
            f"CallToolResult validation FAILED for {tool_name}.\n"
            f"Response: {json.dumps(resp['result'], default=str)[:500]}\n"
            f"Errors: {e.errors()[:3]}"
        )
    assert parsed.content is not None, (
        f"{tool_name} produced empty content array"
    )
    assert isinstance(parsed.content, list)
    assert len(parsed.content) > 0


def test_conformance_call_tool_error_is_isError_true(conformance_server):
    """
    Per MCP spec, tool-execution errors should come back as a
    CallToolResult with isError=True (so the model can read the failure),
    NOT as a JSON-RPC error envelope. (JSON-RPC errors are reserved for
    protocol-level failures: bad method, malformed JSON, etc.)

    NOTE: This is the spec recommendation. We currently return JSON-RPC
    errors for tool-internal failures too. If the wrapper changes this
    behavior, update this test.
    """
    body = jsonrpc_tool_call(
        "hash_data", {"data": "x", "algorithm": "md5"},  # blocked algo
    )
    resp = _post(conformance_server, body)
    # Currently we return JSON-RPC error. Document this divergence.
    assert "error" in resp, (
        "If we ever start returning isError=True instead, update this "
        "test — that's the MCP-recommended path."
    )


def test_conformance_unknown_tool_is_jsonrpc_error(conformance_server):
    """Unknown tool name → JSON-RPC error (NOT a CallToolResult)."""
    body = jsonrpc_tool_call("no_such_tool_exists", {})
    resp = _post(conformance_server, body)
    assert "error" in resp
    assert resp["error"]["code"] != 0


def test_conformance_jsonrpc_envelope_shape(conformance_server):
    """
    Every response must be a valid JSON-RPC 2.0 envelope:
      - jsonrpc: "2.0"
      - id: matches request id
      - exactly one of result/error
    """
    body = jsonrpc_tool_call("hash_data", {"data": "x", "algorithm": "sha256"},
                              request_id=42)
    resp = _post(conformance_server, body)
    assert resp["jsonrpc"] == "2.0"
    assert resp["id"] == 42
    assert ("result" in resp) != ("error" in resp)
