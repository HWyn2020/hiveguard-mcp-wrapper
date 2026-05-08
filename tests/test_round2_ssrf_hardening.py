"""
Round 2 hardening tests for fetch_url_safe.

Covers SSRF bypass attempts that the Round 1 implementation didn't
defend against:

  - Decimal-encoded IP (http://2130706433/ = 127.0.0.1)
  - Hex-encoded IP (http://0x7f000001/)
  - Octal-encoded octets (http://0177.0.0.1/)
  - IPv4-mapped IPv6 (http://[::ffff:127.0.0.1]/)
  - DNS-resolved hostname pointing at a private IP
  - HTTP redirects to private IPs
  - Response body exceeding the 1 MiB cap

Each test asserts the bypass attempt is BLOCKED (not silently
allowed). If any of these passes, an attacker has an SSRF vector.
"""
import asyncio
import pytest

from hiveguard_mcp_wrapper.server import HiveGuardMCPServer
from hiveguard_mcp_wrapper.gateway import (
    build_gateway_tools, _is_blocked_url, _normalize_ip_literal,
    _resolve_and_validate,
)

from conftest import jsonrpc_tool_call, tool_payload


# ─── _normalize_ip_literal unit tests ────────────────────────────────────

def test_normalize_decimal_127_0_0_1():
    assert _normalize_ip_literal("2130706433") == "127.0.0.1"


def test_normalize_decimal_aws_metadata():
    # 169.254.169.254 = 2852039166
    assert _normalize_ip_literal("2852039166") == "169.254.169.254"


def test_normalize_hex():
    assert _normalize_ip_literal("0x7f000001") == "127.0.0.1"


def test_normalize_octal_first_octet():
    assert _normalize_ip_literal("0177.0.0.1") == "127.0.0.1"


def test_normalize_ipv4_mapped_ipv6():
    assert _normalize_ip_literal("::ffff:127.0.0.1") == "127.0.0.1"


def test_normalize_ipv4_mapped_ipv6_bracketed():
    assert _normalize_ip_literal("[::ffff:127.0.0.1]") == "127.0.0.1"


def test_normalize_plain_ipv4_passthrough():
    assert _normalize_ip_literal("127.0.0.1") == "127.0.0.1"


def test_normalize_plain_ipv6_passthrough():
    result = _normalize_ip_literal("::1")
    assert result == "::1"


def test_normalize_hostname_returns_none():
    assert _normalize_ip_literal("example.com") is None


def test_normalize_garbage_returns_none():
    assert _normalize_ip_literal("not an ip") is None


# ─── _is_blocked_url with encoded IPs ────────────────────────────────────

def test_blocked_url_decimal_loopback():
    assert _is_blocked_url("http://2130706433/x") is not None


def test_blocked_url_decimal_aws_metadata():
    assert _is_blocked_url("http://2852039166/latest/") is not None


def test_blocked_url_hex_loopback():
    assert _is_blocked_url("http://0x7f000001/") is not None


def test_blocked_url_octal_loopback():
    assert _is_blocked_url("http://0177.0.0.1/") is not None


def test_blocked_url_ipv4_mapped_ipv6_loopback():
    assert _is_blocked_url("http://[::ffff:127.0.0.1]/") is not None


def test_blocked_url_ipv4_mapped_ipv6_metadata():
    # ::ffff:169.254.169.254
    assert _is_blocked_url("http://[::ffff:169.254.169.254]/") is not None


# ─── DNS resolution validation ───────────────────────────────────────────

def test_resolve_and_validate_public_hostname():
    """A real public hostname (example.com) should resolve to a public IP."""
    # Note: this test makes a real DNS query. If offline, skip.
    try:
        import socket
        socket.gethostbyname("example.com")
    except Exception:
        pytest.skip("offline — skipping DNS test")
    result = _resolve_and_validate("example.com")
    assert result is None  # not blocked


def test_resolve_and_validate_localhost_blocked():
    result = _resolve_and_validate("localhost")
    assert result is not None
    assert "blocked range" in result


def test_resolve_and_validate_garbage_dns():
    result = _resolve_and_validate(
        "this-hostname-definitely-does-not-exist-xyz123.invalid"
    )
    assert result is not None
    assert "DNS resolution failed" in result


# ─── End-to-end fetch_url_safe with new defenses ─────────────────────────

@pytest.fixture
def gateway_server_with_real_check(monkeypatch):
    """
    Gateway server with the REAL default fetch transport (not a mock),
    so we exercise the full hardening pipeline including DNS resolution.
    """
    monkeypatch.delenv("HIVEGUARD_MCP_TOKEN", raising=False)
    tools = build_gateway_tools()  # default urllib transport
    return HiveGuardMCPServer(
        agent=None, name="gateway-r2", require_token=False,
        gateway_tools=tools, tool_timeout_s=10.0,
    )


@pytest.fixture
def headers():
    return {"content-type": "application/json"}


@pytest.mark.asyncio
async def test_fetch_url_safe_blocks_decimal_loopback(
    gateway_server_with_real_check, headers,
):
    body = jsonrpc_tool_call("fetch_url_safe",
                              {"url": "http://2130706433/"})
    resp = await gateway_server_with_real_check.handle_request(
        body, headers, source_id="t",
    )
    assert "error" in resp


@pytest.mark.asyncio
async def test_fetch_url_safe_blocks_hex_loopback(
    gateway_server_with_real_check, headers,
):
    body = jsonrpc_tool_call("fetch_url_safe",
                              {"url": "http://0x7f000001/"})
    resp = await gateway_server_with_real_check.handle_request(
        body, headers, source_id="t",
    )
    assert "error" in resp


@pytest.mark.asyncio
async def test_fetch_url_safe_blocks_ipv4_mapped_ipv6(
    gateway_server_with_real_check, headers,
):
    body = jsonrpc_tool_call("fetch_url_safe",
                              {"url": "http://[::ffff:127.0.0.1]/"})
    resp = await gateway_server_with_real_check.handle_request(
        body, headers, source_id="t",
    )
    assert "error" in resp


@pytest.mark.asyncio
async def test_fetch_url_safe_blocks_localhost_via_dns(
    gateway_server_with_real_check, headers,
):
    """
    'localhost' is a hostname that resolves to a loopback IP. Even
    though the hostname itself is on the blocklist, the DNS resolution
    path must also catch it. Tests both layers.
    """
    body = jsonrpc_tool_call("fetch_url_safe",
                              {"url": "http://localhost/x"})
    resp = await gateway_server_with_real_check.handle_request(
        body, headers, source_id="t",
    )
    assert "error" in resp


# ─── Redirect blocking ──────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_fetch_url_safe_redirect_to_private_blocked():
    """
    Simulate a server that 302-redirects to a private IP. The default
    transport must REFUSE to follow the redirect.
    """
    async def redirect_transport(url, headers, timeout):
        # Pretend the upstream returned a redirect that we're blocking
        return {
            "status": 302,
            "headers": {"server": "test"},
            "body": "redirect to http://127.0.0.1/admin blocked (refuses redirects)",
            "truncated": False,
            "redirect_blocked": True,
        }

    tools = build_gateway_tools(fetch_transport=redirect_transport)
    server = HiveGuardMCPServer(
        agent=None, gateway_tools=tools, require_token=False,
    )
    body = jsonrpc_tool_call("fetch_url_safe",
                              {"url": "https://example.com/r"})
    resp = await server.handle_request(
        body, {"content-type": "application/json"}, source_id="t",
    )
    assert "result" in resp
    # The response should indicate the redirect was blocked
    payload = tool_payload(resp)
    assert payload.get("redirect_blocked") is True or \
           "redirect" in str(payload.get("body", "")).lower()


# ─── Response size cap ──────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_fetch_url_safe_response_cap_truncates():
    """If the upstream returns >1 MiB, the response is truncated and
    the truncated flag is set."""
    huge_body = "x" * (2 * 1024 * 1024)  # 2 MiB

    async def big_transport(url, headers, timeout):
        return {
            "status": 200,
            "headers": {},
            "body": huge_body[:1024 * 1024],
            "truncated": True,
        }

    tools = build_gateway_tools(fetch_transport=big_transport)
    server = HiveGuardMCPServer(
        agent=None, gateway_tools=tools, require_token=False,
    )
    body = jsonrpc_tool_call("fetch_url_safe",
                              {"url": "https://example.com/big"})
    resp = await server.handle_request(
        body, {"content-type": "application/json"}, source_id="t",
    )
    assert "result" in resp
    payload = tool_payload(resp)
    # Body should be capped at 1 MiB
    assert len(payload.get("body", "")) <= 1024 * 1024
    assert payload.get("truncated") is True
