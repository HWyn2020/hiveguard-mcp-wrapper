"""
Round 4 — DNS pinning + SNI rewrite for fetch_url_safe.

These tests prove the §1.2 fix: the wrapper resolves the hostname ONCE,
then pins the httpx transport to that exact IP. The transport CANNOT
re-resolve because we hand it a URL whose host is already an IP literal.

Specifically:
  - TOCTOU closure: handler resolves once. The transport sees an IP
    literal URL, so it has no opportunity to re-query DNS at fetch time
    even if the attacker flipped the DNS record between checks.
  - SNI rewrite: for HTTPS, the original hostname is passed through to
    the transport so cert validation runs against the FQDN (not the IP).
  - Host header rewrite: the original hostname is in the Host header so
    origin servers see the right vhost.
  - Fail-closed on partial-rebinding: if ANY of N resolved IPs is in a
    blocked range, refuse the whole hostname.

A failure here means the rebinding defense is theoretical, not real.
"""
from __future__ import annotations

import asyncio
from typing import List
from unittest.mock import patch

import pytest

from hiveguard_mcp_wrapper.gateway import (
    _normalize_ip_literal,
    _resolve_safe_ip,
    _rewrite_url_host,
    build_gateway_tools,
)
from hiveguard_mcp_wrapper.server import HiveGuardMCPServer

from conftest import jsonrpc_tool_call, tool_payload


# ─── _resolve_safe_ip unit tests ─────────────────────────────────────────

def test_resolve_safe_ip_returns_ip_for_safe_hostname():
    """Public hostname resolves cleanly → returns IP and no error."""
    def fake_getaddrinfo(host, *args, **kwargs):
        return [(2, 1, 6, "", ("93.184.216.34", 0))]  # example.com
    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        ip, err = _resolve_safe_ip("example.com")
    assert err is None
    assert ip == "93.184.216.34"


def test_resolve_safe_ip_rejects_loopback():
    """Hostname resolves to loopback → fail-closed with reason."""
    def fake_getaddrinfo(host, *args, **kwargs):
        return [(2, 1, 6, "", ("127.0.0.1", 0))]
    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        ip, err = _resolve_safe_ip("evil.example.com")
    assert ip is None
    assert err is not None
    assert "127.0.0.1" in err or "blocked" in err.lower()


def test_resolve_safe_ip_partial_rebinding_fails_closed():
    """
    Hostname resolves to BOTH a public IP and a private IP. The wrapper
    must refuse the whole hostname (not pick the public one and proceed).
    This is the partial-rebinding attack: an attacker controls a
    hostname that resolves to N addresses, one of which is private.
    """
    def fake_getaddrinfo(host, *args, **kwargs):
        return [
            (2, 1, 6, "", ("93.184.216.34", 0)),  # public (good)
            (2, 1, 6, "", ("10.0.0.1", 0)),       # private (bad)
        ]
    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        ip, err = _resolve_safe_ip("partial-rebind.example.com")
    assert ip is None
    assert err is not None
    assert "10.0.0.1" in err


def test_resolve_safe_ip_prefers_ipv4_over_ipv6():
    """When both v4 and v6 are returned, pick v4 (better cert SAN coverage)."""
    def fake_getaddrinfo(host, *args, **kwargs):
        return [
            (10, 1, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
            (2, 1, 6, "", ("93.184.216.34", 0)),
        ]
    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        ip, err = _resolve_safe_ip("example.com")
    assert err is None
    assert ip == "93.184.216.34"


def test_resolve_safe_ip_dns_failure_returns_error():
    """getaddrinfo raises → caller gets a clean error string, not a crash."""
    import socket
    def fake_getaddrinfo(host, *args, **kwargs):
        raise socket.gaierror("name or service not known")
    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        ip, err = _resolve_safe_ip("nx-domain.invalid")
    assert ip is None
    assert "DNS resolution failed" in err


# ─── _rewrite_url_host unit tests ────────────────────────────────────────

def test_rewrite_url_host_basic_hostname_to_ip():
    out = _rewrite_url_host("https://example.com/path?q=1", "93.184.216.34")
    assert out == "https://93.184.216.34/path?q=1"


def test_rewrite_url_host_preserves_port():
    out = _rewrite_url_host("https://example.com:8443/x", "1.2.3.4")
    assert out == "https://1.2.3.4:8443/x"


def test_rewrite_url_host_brackets_ipv6():
    out = _rewrite_url_host("https://example.com/x", "2606:2800:220::1")
    assert "[2606:2800:220::1]" in out


def test_rewrite_url_host_preserves_userinfo():
    out = _rewrite_url_host("http://user:pass@example.com/x", "1.2.3.4")
    assert "user:pass@1.2.3.4" in out


# ─── End-to-end: TOCTOU closure ──────────────────────────────────────────

@pytest.mark.asyncio
async def test_toctou_closed_transport_receives_ip_literal_url():
    """
    The big one. Handler resolves hostname once. Then it hands the
    transport a URL with the IP in place of the hostname. The transport
    therefore has no way to re-resolve at fetch time — DNS rebinding
    cannot flip the IP between our check and the connect.
    """
    seen_urls: List[str] = []
    seen_hostname_kwargs: List[str] = []

    async def capturing_transport(url, headers, timeout, **kwargs):
        seen_urls.append(url)
        seen_hostname_kwargs.append(kwargs.get("original_hostname"))
        return {"status": 200, "headers": {}, "body": "ok"}

    def fake_getaddrinfo(host, *args, **kwargs):
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    tools = build_gateway_tools(fetch_transport=capturing_transport)
    server = HiveGuardMCPServer(
        agent=None, gateway_tools=tools, require_token=False,
    )

    body = jsonrpc_tool_call("fetch_url_safe", {"url": "https://example.com/foo"})
    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        resp = await server.handle_request(
            body, {"content-type": "application/json"}, source_id="t",
        )

    assert "result" in resp, resp
    payload = tool_payload(resp)
    assert payload["ok"] is True
    # The transport saw the IP-literal URL, not the hostname URL.
    assert len(seen_urls) == 1
    assert "93.184.216.34" in seen_urls[0]
    assert "example.com" not in seen_urls[0]
    # And the original hostname was passed through for SNI / Host header.
    assert seen_hostname_kwargs[0] == "example.com"
    # Pinned IP is surfaced in the response so callers can audit.
    assert payload.get("pinned_ip") == "93.184.216.34"


@pytest.mark.asyncio
async def test_toctou_handler_resolves_only_once():
    """
    The handler must call getaddrinfo exactly once per fetch — not
    twice (once for preflight, once for transport). A second resolution
    would re-open the rebinding window.
    """
    call_count = [0]

    async def capturing_transport(url, headers, timeout, **kwargs):
        return {"status": 200, "headers": {}, "body": "ok"}

    def counting_getaddrinfo(host, *args, **kwargs):
        call_count[0] += 1
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    tools = build_gateway_tools(fetch_transport=capturing_transport)
    server = HiveGuardMCPServer(
        agent=None, gateway_tools=tools, require_token=False,
    )

    body = jsonrpc_tool_call("fetch_url_safe", {"url": "https://example.com/foo"})
    with patch("socket.getaddrinfo", side_effect=counting_getaddrinfo):
        await server.handle_request(
            body, {"content-type": "application/json"}, source_id="t",
        )
    # Exactly one resolution. Not two. Not three.
    assert call_count[0] == 1, f"expected 1 DNS lookup, got {call_count[0]}"


@pytest.mark.asyncio
async def test_ip_literal_url_skips_dns_resolution_entirely():
    """
    If the caller hands us a URL whose host is already an IP literal,
    we MUST NOT call getaddrinfo at all. No reason to.
    """
    call_count = [0]

    async def capturing_transport(url, headers, timeout, **kwargs):
        return {"status": 200, "headers": {}, "body": "ok"}

    def counting_getaddrinfo(host, *args, **kwargs):
        call_count[0] += 1
        return []

    tools = build_gateway_tools(fetch_transport=capturing_transport)
    server = HiveGuardMCPServer(
        agent=None, gateway_tools=tools, require_token=False,
    )

    body = jsonrpc_tool_call("fetch_url_safe", {"url": "http://93.184.216.34/x"})
    with patch("socket.getaddrinfo", side_effect=counting_getaddrinfo):
        await server.handle_request(
            body, {"content-type": "application/json"}, source_id="t",
        )
    assert call_count[0] == 0, "IP-literal URL should not trigger DNS lookup"


@pytest.mark.asyncio
async def test_ip_literal_url_no_original_hostname_kwarg():
    """
    For an IP-literal URL, original_hostname should be None — the
    transport will use the IP for SNI, matching whatever cert the
    operator put on that IP (which is the only sensible behavior).
    """
    seen_kwargs = []

    async def capturing_transport(url, headers, timeout, **kwargs):
        seen_kwargs.append(kwargs)
        return {"status": 200, "headers": {}, "body": "ok"}

    tools = build_gateway_tools(fetch_transport=capturing_transport)
    server = HiveGuardMCPServer(
        agent=None, gateway_tools=tools, require_token=False,
    )
    body = jsonrpc_tool_call("fetch_url_safe", {"url": "http://1.2.3.4/x"})
    await server.handle_request(
        body, {"content-type": "application/json"}, source_id="t",
    )
    assert seen_kwargs[0].get("original_hostname") is None


# ─── Rebinding attack simulation ─────────────────────────────────────────

@pytest.mark.asyncio
async def test_rebinding_attack_blocked_at_resolution():
    """
    Simulate a rebinding attacker: the FIRST getaddrinfo call returns a
    private IP. Our handler catches it and refuses. The transport never
    runs. (In a real attack, the second resolution would return a
    different IP than the first; we don't even get to the second
    resolution because we refuse on the first.)
    """
    transport_called = [False]

    async def capturing_transport(url, headers, timeout, **kwargs):
        transport_called[0] = True
        return {"status": 200, "headers": {}, "body": "ok"}

    def rebinder(host, *args, **kwargs):
        # Attacker's DNS: returns a private IP for hostname they control
        return [(2, 1, 6, "", ("169.254.169.254", 0))]  # AWS metadata!

    tools = build_gateway_tools(fetch_transport=capturing_transport)
    server = HiveGuardMCPServer(
        agent=None, gateway_tools=tools, require_token=False,
    )

    body = jsonrpc_tool_call("fetch_url_safe",
                              {"url": "https://attacker.example/x"})
    with patch("socket.getaddrinfo", side_effect=rebinder):
        resp = await server.handle_request(
            body, {"content-type": "application/json"}, source_id="t",
        )

    assert "error" in resp, f"expected error, got {resp}"
    assert transport_called[0] is False, "transport must not run when DNS resolves to blocked IP"


# ─── SNI extension passthrough (default transport) ──────────────────────

@pytest.mark.asyncio
async def test_default_transport_sets_sni_extension_for_https():
    """
    The default httpx-based transport must set the `sni_hostname`
    extension when called with original_hostname for an HTTPS URL.
    This is what makes TLS cert validation work against the FQDN
    even though we connected to an IP.
    """
    from hiveguard_mcp_wrapper.gateway import _default_fetch_transport

    seen_extensions = []

    class _CaptureClient:
        def __init__(self, *args, **kwargs):
            pass
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            return None
        def build_request(self, method, url, headers, extensions):
            seen_extensions.append(dict(extensions))
            return _FakeRequest()
        async def send(self, request, follow_redirects=False):
            return _FakeResponse()

    class _FakeRequest:
        pass

    class _FakeResponse:
        status_code = 200
        headers: dict = {}
        async def aiter_bytes(self):
            yield b"ok"
        async def aclose(self):
            pass

    with patch("httpx.AsyncClient", _CaptureClient):
        await _default_fetch_transport(
            "https://93.184.216.34/x",
            headers={"Host": "example.com"},
            timeout=5.0,
            original_hostname="example.com",
        )

    assert len(seen_extensions) == 1
    assert seen_extensions[0].get("sni_hostname") == "example.com"


@pytest.mark.asyncio
async def test_default_transport_no_sni_extension_for_http():
    """HTTP URL → no SNI extension (irrelevant; not a TLS connection)."""
    from hiveguard_mcp_wrapper.gateway import _default_fetch_transport

    seen_extensions = []

    class _CaptureClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return None
        def build_request(self, method, url, headers, extensions):
            seen_extensions.append(dict(extensions))
            return _FakeRequest()
        async def send(self, request, follow_redirects=False):
            return _FakeResponse()

    class _FakeRequest: pass
    class _FakeResponse:
        status_code = 200
        headers: dict = {}
        async def aiter_bytes(self):
            yield b"ok"
        async def aclose(self): pass

    with patch("httpx.AsyncClient", _CaptureClient):
        await _default_fetch_transport(
            "http://93.184.216.34/x", headers={"Host": "example.com"},
            timeout=5.0, original_hostname="example.com",
        )
    # http://: no sni_hostname extension
    assert "sni_hostname" not in seen_extensions[0]


@pytest.mark.asyncio
async def test_default_transport_3xx_marked_as_redirect_blocked():
    """A 3xx response from the origin is surfaced as redirect_blocked."""
    from hiveguard_mcp_wrapper.gateway import _default_fetch_transport

    class _CaptureClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return None
        def build_request(self, method, url, headers, extensions):
            return None
        async def send(self, request, follow_redirects=False):
            return _RedirectResponse()

    class _RedirectResponse:
        status_code = 302
        headers = {"location": "http://other.example/x"}
        async def aiter_bytes(self):
            if False: yield b""
        async def aclose(self): pass

    with patch("httpx.AsyncClient", _CaptureClient):
        result = await _default_fetch_transport(
            "https://93.184.216.34/x", headers={}, timeout=5.0,
            original_hostname="example.com",
        )
    assert result["redirect_blocked"] is True
    assert result["redirect_target"] == "http://other.example/x"
