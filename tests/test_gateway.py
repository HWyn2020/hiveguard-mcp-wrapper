"""Tests for the Mode B gateway primitives (fetch_url_safe, hash_data, etc)."""
import json
import pytest

from hiveguard_mcp_wrapper.server import HiveGuardMCPServer
from hiveguard_mcp_wrapper.gateway import (
    build_gateway_tools, _is_blocked_url,
)
from hiveguard_mcp_wrapper.hardening import AuditSink

from conftest import jsonrpc_tool_call, tool_payload


@pytest.fixture
def gateway_server(monkeypatch):
    """Pure Mode B server — no agent, only gateway primitives."""
    monkeypatch.delenv("HIVEGUARD_MCP_TOKEN", raising=False)
    sink = AuditSink()

    async def fake_transport(url, headers, timeout):
        # Return a benign canned response so we don't actually hit the network
        return {"status": 200, "headers": {"server": "test"},
                "body": "<html>ok</html>"}

    tools = build_gateway_tools(audit_sink=sink, fetch_transport=fake_transport)
    return HiveGuardMCPServer(
        agent=None, name="gateway", require_token=False,
        gateway_tools=tools, tool_timeout_s=5.0,
    )


@pytest.fixture
def headers():
    return {"content-type": "application/json"}


# ─── _is_blocked_url unit tests ──────────────────────────────────────────

def test_blocked_url_loopback_v4():
    assert _is_blocked_url("http://127.0.0.1/x") is not None
    assert _is_blocked_url("http://127.5.5.5/x") is not None


def test_blocked_url_loopback_v6():
    assert _is_blocked_url("http://[::1]/x") is not None


def test_blocked_url_localhost_hostname():
    assert _is_blocked_url("http://localhost/x") is not None


def test_blocked_url_aws_metadata():
    assert _is_blocked_url("http://169.254.169.254/x") is not None


def test_blocked_url_gcp_metadata():
    assert _is_blocked_url("http://metadata.google.internal/x") is not None


def test_blocked_url_private_rfc1918():
    assert _is_blocked_url("http://10.0.0.1/x") is not None
    assert _is_blocked_url("http://192.168.1.1/x") is not None
    assert _is_blocked_url("http://172.16.0.1/x") is not None


def test_blocked_url_cgnat():
    assert _is_blocked_url("http://100.64.0.1/x") is not None


def test_blocked_url_link_local_v6():
    assert _is_blocked_url("http://[fe80::1]/x") is not None


def test_blocked_url_unique_local_v6():
    assert _is_blocked_url("http://[fc00::1]/x") is not None


def test_blocked_url_non_http_scheme():
    assert _is_blocked_url("ftp://example.com/x") is not None
    assert _is_blocked_url("file:///etc/passwd") is not None
    assert _is_blocked_url("gopher://example.com") is not None


def test_blocked_url_missing_host():
    assert _is_blocked_url("http://") is not None


def test_blocked_url_malformed():
    assert _is_blocked_url("not a url at all") is not None


def test_allowed_url_public_https():
    assert _is_blocked_url("https://example.com/x") is None


def test_allowed_url_public_http():
    assert _is_blocked_url("http://example.com/x") is None


# ─── fetch_url_safe tool ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_fetch_url_safe_blocks_loopback(gateway_server, headers):
    body = jsonrpc_tool_call("fetch_url_safe", {"url": "http://127.0.0.1:80/x"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp
    assert "blocked" in resp["error"]["message"].lower() or \
           "INV-12" in str(resp.get("error", {}))


@pytest.mark.asyncio
async def test_fetch_url_safe_blocks_metadata_endpoint(gateway_server, headers):
    body = jsonrpc_tool_call("fetch_url_safe",
                              {"url": "http://169.254.169.254/latest/meta-data/"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_fetch_url_safe_blocks_file_scheme(gateway_server, headers):
    body = jsonrpc_tool_call("fetch_url_safe", {"url": "file:///etc/passwd"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_fetch_url_safe_allows_public_url(gateway_server, headers):
    body = jsonrpc_tool_call("fetch_url_safe", {"url": "https://example.com/x"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "result" in resp
    assert tool_payload(resp)["ok"] is True


@pytest.mark.asyncio
async def test_fetch_url_safe_missing_url_rejected(gateway_server, headers):
    body = jsonrpc_tool_call("fetch_url_safe", {})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_fetch_url_safe_response_scrubbed():
    """If the upstream URL returns a credential in body, it gets scrubbed."""
    monkeypatch_disabled = True  # placeholder for clarity
    sink = AuditSink()

    async def leaky_transport(url, headers, timeout):
        return {"status": 200, "headers": {},
                "body": "this contains api_key=sk-leak123"}

    tools = build_gateway_tools(audit_sink=sink, fetch_transport=leaky_transport)
    server = HiveGuardMCPServer(
        agent=None, gateway_tools=tools, require_token=False,
        tool_timeout_s=5.0,
    )
    body = jsonrpc_tool_call("fetch_url_safe", {"url": "https://example.com/"})
    resp = await server.handle_request(
        body, {"content-type": "application/json"}, source_id="t",
    )
    assert "result" in resp
    assert "sk-leak123" not in json.dumps(resp)


# ─── hash_data tool ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_hash_data_sha256(gateway_server, headers):
    body = jsonrpc_tool_call("hash_data",
                              {"data": "hello", "algorithm": "sha256"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "result" in resp
    assert tool_payload(resp)["digest_hex"] == \
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


@pytest.mark.asyncio
async def test_hash_data_blake2b_allowed(gateway_server, headers):
    body = jsonrpc_tool_call("hash_data",
                              {"data": "hello", "algorithm": "blake2b"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "result" in resp


@pytest.mark.asyncio
async def test_hash_data_md5_blocked(gateway_server, headers):
    body = jsonrpc_tool_call("hash_data",
                              {"data": "hello", "algorithm": "md5"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp
    assert "INV-19" in str(resp.get("error", {})) or \
           "blocked" in resp["error"]["message"].lower()


@pytest.mark.asyncio
async def test_hash_data_sha1_blocked(gateway_server, headers):
    body = jsonrpc_tool_call("hash_data",
                              {"data": "hello", "algorithm": "sha1"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_hash_data_unknown_algorithm_rejected(gateway_server, headers):
    body = jsonrpc_tool_call("hash_data",
                              {"data": "hello", "algorithm": "sha999"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


# ─── validate_input tool ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_validate_input_strips_control_chars(gateway_server, headers):
    body = jsonrpc_tool_call("validate_input",
                              {"value": "hello\x00\x01world"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    payload = tool_payload(resp)
    assert payload["ok"] is True
    assert payload["cleaned"] == "helloworld"


@pytest.mark.asyncio
async def test_validate_input_caps_string_length(gateway_server, headers):
    body = jsonrpc_tool_call("validate_input", {"value": "x" * 100_000})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "result" in resp
    assert tool_payload(resp)["ok"] is False


@pytest.mark.asyncio
async def test_validate_input_caps_array_length(gateway_server, headers):
    body = jsonrpc_tool_call("validate_input",
                              {"value": list(range(15_000))})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["ok"] is False


@pytest.mark.asyncio
async def test_validate_input_caps_nesting_depth(gateway_server, headers):
    nested = "x"
    payload = {"a": nested}
    for _ in range(20):
        payload = {"a": payload}
    body = jsonrpc_tool_call("validate_input", {"value": payload})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["ok"] is False


# ─── scrub_output tool ──────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_scrub_output_redacts_secret_strings(gateway_server, headers):
    body = jsonrpc_tool_call("scrub_output",
                              {"value": {"api_key": "sk-12345"}})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "result" in resp
    assert "sk-12345" not in json.dumps(resp)
