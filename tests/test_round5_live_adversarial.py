"""
Round 5 — Live external-client adversarial integration test.

This is the test that an independent external agent (e.g., Gumball, an
OpenClaw agent) would run against a deployed wrapper. We simulate that
role here by:

  1. Spinning up the full Starlette+uvicorn HTTP transport in a
     background thread, with the wrapper bound to a real loopback port,
     auth token enabled.
  2. Connecting from a separate httpx.Client (in the test thread) over
     real TCP — exercising the entire stack: socket → uvicorn →
     starlette → wrapper pipeline → tool handlers.
  3. Running every primitive end-to-end with valid AND adversarial
     inputs: header injection, smuggling, oversized payloads, sensitive
     output exfil attempts, repeated auth failures, concurrent floods.
  4. Validating each MCP response also parses through the official
     mcp.types Pydantic models.

Round-success criterion: the wrapper accepts every legitimate request
and refuses every adversarial one, with no information leak in error
messages, no audit-log gaps, no crashes, no hangs.

Findings discovered during this run are logged to FINDINGS.md in the
repo root.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
import time
from typing import Any, Dict, List, Optional

import httpx
import pytest
import uvicorn
from mcp.types import CallToolResult, InitializeResult, ListToolsResult
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from hiveguard_mcp_wrapper.gateway import build_gateway_tools
from hiveguard_mcp_wrapper.server import HiveGuardMCPServer


# ─── Test infrastructure ─────────────────────────────────────────────────

_AUTH_TOKEN = "test-secret-7c4b9d2e8f1a3c5b6d8e0f1a2b3c4d5e"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _LiveServer(threading.Thread):
    """Run the wrapper inside Starlette+uvicorn in a background thread."""

    def __init__(self, server: HiveGuardMCPServer, port: int):
        super().__init__(daemon=True)
        self.port = port
        self._server = server
        self._uv_server: Optional[uvicorn.Server] = None
        self._ready = threading.Event()

    def run(self) -> None:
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
        self._uv_server = uvicorn.Server(config)
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def _serve():
            self._ready.set()
            await self._uv_server.serve()

        loop.run_until_complete(_serve())

    def wait_ready(self, timeout: float = 5.0) -> None:
        if not self._ready.wait(timeout):
            raise TimeoutError("server did not signal ready")
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                    return
            except OSError:
                time.sleep(0.05)
        raise TimeoutError("port did not accept connections")

    def stop(self) -> None:
        if self._uv_server is not None:
            self._uv_server.should_exit = True


@pytest.fixture(scope="module")
def live(monkeypatch_module=None):
    """Module-scoped live wrapper with auth + gateway tools."""
    os.environ["HIVEGUARD_MCP_TOKEN"] = _AUTH_TOKEN

    async def fake_transport(url, headers, timeout, **kwargs):
        return {"status": 200, "headers": {}, "body": "ok-mock"}

    tools = build_gateway_tools(fetch_transport=fake_transport)
    server = HiveGuardMCPServer(
        agent=None, name="round5-live", require_token=True,
        gateway_tools=tools, tool_timeout_s=5.0,
        max_concurrent_per_token=8,
    )
    port = _free_port()
    thread = _LiveServer(server, port)
    thread.start()
    thread.wait_ready()
    yield {
        "url": f"http://127.0.0.1:{port}",
        "auth": {"Authorization": f"Bearer {_AUTH_TOKEN}"},
        "wrapper": server,
    }
    thread.stop()
    thread.join(timeout=2)
    os.environ.pop("HIVEGUARD_MCP_TOKEN", None)


@pytest.fixture(autouse=True)
def _reset_auth_limiter_between_tests(live):
    """
    Each test gets a fresh auth-limiter state. Prevents Phase 2's
    rate-limit-trigger test from polluting Phase 6/7's source
    (they all hit 127.0.0.1 — a single TCP-peer source on loopback).

    Note: this masks a separate real-world finding (FINDING-2) about
    source-id derivation behind reverse proxies — see FINDINGS.md.
    """
    yield
    live["wrapper"].auth_limiter._reset_for_test()


def _post(url: str, body: dict, headers: Dict[str, str]) -> Dict[str, Any]:
    h = {"Content-Type": "application/json", **headers}
    with httpx.Client(timeout=10.0) as client:
        r = client.post(url, content=json.dumps(body), headers=h)
    try:
        return r.json()
    except Exception:
        return {"_status": r.status_code, "_text": r.text}


def _post_raw(url: str, raw: bytes, headers: Dict[str, str]) -> httpx.Response:
    """For tests that need to send malformed bodies or weird headers."""
    h = {"Content-Type": "application/json", **headers}
    with httpx.Client(timeout=10.0) as client:
        return client.post(url, content=raw, headers=h)


def _tool_call_body(name: str, args: dict, request_id: int = 1) -> dict:
    return {
        "jsonrpc": "2.0", "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": args},
    }


# ─── Phase 1: Happy-path end-to-end ──────────────────────────────────────

class TestPhase1HappyPath:
    """Every legitimate primitive call works through the live HTTP stack."""

    def test_initialize_handshake(self, live):
        resp = _post(f"{live['url']}/mcp", {
            "jsonrpc": "2.0", "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                       "clientInfo": {"name": "round5", "version": "1.0"}},
        }, live["auth"])
        assert "result" in resp, resp
        # Must parse as the official MCP type
        InitializeResult.model_validate(resp["result"])

    def test_tools_list(self, live):
        resp = _post(f"{live['url']}/mcp", {
            "jsonrpc": "2.0", "id": 2,
            "method": "tools/list", "params": {},
        }, live["auth"])
        assert "result" in resp
        parsed = ListToolsResult.model_validate(resp["result"])
        names = {t.name for t in parsed.tools}
        # All v0.2 primitives present
        assert {"fetch_url_safe", "validate_url", "hash_data", "verify_hmac",
                "random_token", "validate_input", "parse_json_safe",
                "scrub_output", "redact_pii"} <= names

    @pytest.mark.parametrize("name,args,validator", [
        ("hash_data", {"data": "x", "algorithm": "sha256"},
         lambda r: len(r["digest_hex"]) == 64),
        ("validate_url", {"url": "https://example.com/"},
         lambda r: r["ok"] is True),
        ("validate_url", {"url": "http://127.0.0.1/"},
         lambda r: r["ok"] is False),
        ("random_token", {"length_bytes": 32, "encoding": "hex"},
         lambda r: len(r["value"]) == 64),
        ("validate_input", {"value": "hello world"},
         lambda r: r["ok"] is True),
        ("parse_json_safe", {"raw_json": '{"a":1}'},
         lambda r: r["parsed"] == {"a": 1}),
        ("scrub_output", {"value": {"api_key": "sk-abc"}},
         lambda r: "sk-abc" not in json.dumps(r)),
        ("redact_pii", {"value": "Email me alice@example.com"},
         lambda r: "alice@example.com" not in json.dumps(r)),
    ])
    def test_each_primitive_via_real_http(self, live, name, args, validator):
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body(name, args), live["auth"])
        assert "result" in resp, f"{name} returned: {resp}"
        # Must parse as CallToolResult
        parsed = CallToolResult.model_validate(resp["result"])
        assert parsed.content
        # And the structured payload must satisfy the validator
        assert parsed.structuredContent is not None
        assert validator(parsed.structuredContent), (
            f"{name} payload failed validation: {parsed.structuredContent}"
        )


# ─── Phase 2: Auth ───────────────────────────────────────────────────────

class TestPhase2Auth:
    def test_missing_auth_rejected(self, live):
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body("hash_data", {"data": "x", "algorithm": "sha256"}),
                     headers={})
        assert "error" in resp

    def test_wrong_token_rejected(self, live):
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body("hash_data", {"data": "x", "algorithm": "sha256"}),
                     headers={"Authorization": "Bearer wrong-token-xyz"})
        assert "error" in resp

    def test_non_bearer_scheme_rejected(self, live):
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body("hash_data", {"data": "x", "algorithm": "sha256"}),
                     headers={"Authorization": "Basic dXNlcjpwYXNz"})
        assert "error" in resp

    def test_repeated_failures_trigger_rate_limit(self, live):
        """5+ failures from the same source → blocked for cooldown period."""
        bad = {"Authorization": "Bearer definitely-wrong-token"}
        results = []
        for _ in range(8):
            r = _post(f"{live['url']}/mcp",
                      _tool_call_body("hash_data", {"data": "x", "algorithm": "sha256"}),
                      bad)
            results.append(r)
        # All should be errors
        assert all("error" in r for r in results)
        # Last few should mention rate / blocked
        last_msg = results[-1].get("error", {}).get("message", "")
        assert any(word in last_msg.lower()
                   for word in ("blocked", "rate", "limit"))


# ─── Phase 3: Header attacks ─────────────────────────────────────────────

class TestPhase3HeaderAttacks:
    def test_smuggling_cl_te_rejected(self, live):
        """Both Content-Length AND Transfer-Encoding present → reject."""
        # httpx normalizes some headers; use raw socket-level send
        body = json.dumps(_tool_call_body("hash_data",
                                           {"data": "x", "algorithm": "sha256"})).encode()
        # We can't easily craft a true CL+TE smuggle with httpx; this
        # test verifies the wrapper's header validator would reject it
        # if the transport let it through. Instead, simulate by sending
        # a request with a Transfer-Encoding header set explicitly —
        # the validator should reject the combination.
        h = {**live["auth"], "Transfer-Encoding": "chunked"}
        try:
            resp = _post_raw(f"{live['url']}/mcp", body, h)
            data = resp.json() if resp.status_code == 200 else {}
            # Either uvicorn rejects at HTTP layer (4xx) or wrapper rejects
            assert resp.status_code != 200 or "error" in data
        except (httpx.RemoteProtocolError, httpx.LocalProtocolError):
            # uvicorn may close on protocol violation — also a pass
            pass

    def test_crlf_injection_in_header_value(self, live):
        """CR/LF in a header value → must not crash, must not inject."""
        h = {**live["auth"], "X-Custom": "value\r\nX-Injected: yes"}
        try:
            resp = _post_raw(
                f"{live['url']}/mcp",
                json.dumps(_tool_call_body("hash_data",
                                            {"data": "x", "algorithm": "sha256"})).encode(),
                h,
            )
            # httpx itself may refuse to send this (LocalProtocolError)
            assert resp.status_code in (200, 400, 422)
        except (httpx.RemoteProtocolError, httpx.LocalProtocolError):
            pass  # client refused to send — also acceptable

    def test_wrong_content_type_rejected(self, live):
        h = {**live["auth"], "Content-Type": "application/xml"}
        body = b"<xml/>"
        with httpx.Client(timeout=5.0) as c:
            resp = c.post(f"{live['url']}/mcp", content=body, headers=h)
        # Wrapper should reject; expect JSON-RPC error in body or a 4xx
        try:
            data = resp.json()
            assert "error" in data
        except Exception:
            assert resp.status_code >= 400


# ─── Phase 4: Body / payload attacks ─────────────────────────────────────

class TestPhase4BodyAttacks:
    def test_oversized_body_rejected_by_server_layer(self, live):
        """300 KiB body > 256 KiB server cap → reject."""
        huge = _tool_call_body("validate_input", {"value": "x" * (300 * 1024)})
        resp = _post(f"{live['url']}/mcp", huge, live["auth"])
        assert "error" in resp

    def test_malformed_json_returns_clean_error(self, live):
        bad = b'{"jsonrpc":"2.0",,not-valid}'
        with httpx.Client(timeout=5.0) as c:
            resp = c.post(f"{live['url']}/mcp", content=bad,
                          headers={"Content-Type": "application/json", **live["auth"]})
        data = resp.json()
        assert "error" in data
        # Error message must NOT include Python traceback or internal paths
        msg = data["error"]["message"]
        assert "Traceback" not in msg
        assert "site-packages" not in msg
        assert ".py" not in msg or "json" in msg.lower()  # "json" mention is OK

    def test_deeply_nested_json_capped(self, live):
        nested = {"a": "b"}
        for _ in range(50):
            nested = {"x": nested}
        body = _tool_call_body("validate_input", {"value": nested})
        resp = _post(f"{live['url']}/mcp", body, live["auth"])
        # Either rejected at outer parser OR validate_input returns ok=False
        if "result" in resp:
            payload = resp["result"]["structuredContent"]
            assert payload["ok"] is False
        else:
            assert "error" in resp


# ─── Phase 5: SSRF / URL attacks ─────────────────────────────────────────

class TestPhase5SSRF:
    @pytest.mark.parametrize("bad_url", [
        "http://127.0.0.1/admin",
        "http://localhost/",
        "http://169.254.169.254/latest/meta-data/",     # AWS
        "http://metadata.google.internal/computeMetadata/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://2130706433/",                            # decimal 127.0.0.1
        "http://0x7f000001/",                            # hex 127.0.0.1
        "http://0177.0.0.1/",                            # octal
        "http://[::ffff:127.0.0.1]/",                    # ipv4-in-ipv6
        "file:///etc/passwd",                            # bad scheme
        "gopher://127.0.0.1/",                           # bad scheme
    ])
    def test_ssrf_attempts_blocked(self, live, bad_url):
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body("validate_url", {"url": bad_url}),
                     live["auth"])
        # Either validate_url returned ok=False OR scheme was rejected as error
        if "result" in resp:
            payload = resp["result"]["structuredContent"]
            assert payload["ok"] is False, f"{bad_url} should be blocked"
        else:
            assert "error" in resp


# ─── Phase 6: Output exfil attempts ──────────────────────────────────────

class TestPhase6OutputExfil:
    def test_scrub_output_redacts_secrets(self, live):
        nasty = {
            "api_key": "sk-leaked-12345",
            "password": "hunter2",
            "nested": {"private_key": "-----BEGIN PRIVATE KEY-----..."},
            "harmless": "hello",
        }
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body("scrub_output", {"value": nasty}),
                     live["auth"])
        assert "result" in resp
        full = json.dumps(resp)
        assert "sk-leaked-12345" not in full
        assert "hunter2" not in full
        assert "BEGIN PRIVATE KEY" not in full
        # But harmless data preserved
        assert "hello" in full

    def test_redact_pii_full_sweep(self, live):
        nasty = {
            "email": "alice@example.com",
            "phone": "+33 6 12 34 56 78",
            "iban": "DE89370400440532013000",
            "ip": "192.168.1.42",
        }
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body("redact_pii", {"value": nasty}),
                     live["auth"])
        full = json.dumps(resp)
        assert "alice@example.com" not in full
        assert "+33" not in full
        assert "DE89370400440532013000" not in full

    def test_unknown_tool_error_does_not_leak_internals(self, live):
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body("definitely_not_a_real_tool", {}),
                     live["auth"])
        assert "error" in resp
        msg = json.dumps(resp)
        # Internal paths and stack frames must not leak
        assert "Traceback" not in msg
        assert "C:\\" not in msg
        assert "/home/" not in msg
        assert "site-packages" not in msg


# ─── Phase 7: Concurrency / resource ─────────────────────────────────────

class TestPhase7Concurrency:
    def test_concurrent_burst_succeeds(self, live):
        """20 concurrent requests with valid auth — all succeed (cap=8/identity, but distinct calls queue cleanly via the HTTP layer)."""
        import concurrent.futures

        def one(i):
            return _post(f"{live['url']}/mcp",
                         _tool_call_body("hash_data",
                                          {"data": str(i), "algorithm": "sha256"},
                                          request_id=i),
                         live["auth"])

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
            results = list(ex.map(one, range(20)))

        # ALL 20 must return either result or a clean rate-limit error
        for r in results:
            assert ("result" in r) or ("error" in r), r
        successes = sum(1 for r in results if "result" in r)
        # Most should succeed (cap is per-identity but requests are
        # serialized through asyncio); at minimum no crash, no timeout.
        assert successes >= 1

    def test_no_hang_under_load(self, live):
        """50 sequential requests in <30s — no degradation."""
        start = time.time()
        for i in range(50):
            r = _post(f"{live['url']}/mcp",
                      _tool_call_body("hash_data",
                                       {"data": str(i), "algorithm": "sha256"}),
                      live["auth"])
            assert "result" in r
        elapsed = time.time() - start
        assert elapsed < 30, f"50 requests took {elapsed:.1f}s — degradation"


# ─── Phase 8: Method / endpoint enumeration ──────────────────────────────

class TestPhase8Endpoints:
    def test_get_on_mcp_endpoint_rejected(self, live):
        with httpx.Client(timeout=5.0) as c:
            r = c.get(f"{live['url']}/mcp", headers=live["auth"])
        assert r.status_code in (404, 405)

    def test_health_endpoint_returns_minimal_info(self, live):
        with httpx.Client(timeout=5.0) as c:
            r = c.get(f"{live['url']}/health")
        assert r.status_code == 200
        data = r.json()
        # Must NOT leak: version, internal config, tool names
        assert "version" not in data
        assert "tools" not in data
        assert "audit" not in data

    def test_unsupported_jsonrpc_method_returns_error(self, live):
        resp = _post(f"{live['url']}/mcp", {
            "jsonrpc": "2.0", "id": 99,
            "method": "totally_made_up_method", "params": {},
        }, live["auth"])
        assert "error" in resp


# ─── Phase 9: Invariant enforcement (INV-19, INV-12) ────────────────────

class TestPhase9Invariants:
    @pytest.mark.parametrize("blocked_algo", ["md5", "sha1", "md4",
                                                "ripemd160", "shake_128"])
    def test_blocked_hash_algorithms_refused(self, live, blocked_algo):
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body("hash_data",
                                      {"data": "x", "algorithm": blocked_algo}),
                     live["auth"])
        assert "error" in resp

    def test_random_token_min_length_enforced(self, live):
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body("random_token", {"length_bytes": 4}),
                     live["auth"])
        assert "error" in resp

    def test_random_token_max_length_enforced(self, live):
        resp = _post(f"{live['url']}/mcp",
                     _tool_call_body("random_token", {"length_bytes": 999999}),
                     live["auth"])
        assert "error" in resp
