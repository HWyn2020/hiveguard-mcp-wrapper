"""
Tests for v0.2 gateway primitives:
  - validate_url (preflight)
  - verify_hmac (constant-time HMAC verify)
  - random_token (CSPRNG)
  - parse_json_safe
  - redact_pii (the value-prop primitive)

Each primitive: happy path, edge cases, adversarial inputs.
"""
import hmac as _hmac
import json
import re
import pytest

from hiveguard_mcp_wrapper.server import HiveGuardMCPServer
from hiveguard_mcp_wrapper.gateway import (
    build_gateway_tools, _luhn_check, _iban_mod97, _redact_string,
)
from hiveguard_mcp_wrapper.hardening import AuditSink

from conftest import jsonrpc_tool_call, tool_payload


@pytest.fixture
def gateway_server(monkeypatch):
    monkeypatch.delenv("HIVEGUARD_MCP_TOKEN", raising=False)

    async def fake_transport(url, headers, timeout):
        return {"status": 200, "headers": {}, "body": "ok"}

    tools = build_gateway_tools(fetch_transport=fake_transport)
    return HiveGuardMCPServer(
        agent=None, name="gateway", require_token=False,
        gateway_tools=tools, tool_timeout_s=5.0,
    )


@pytest.fixture
def headers():
    return {"content-type": "application/json"}


# ─── tools/list shows the v0.2 primitives ─────────────────────────────────

@pytest.mark.asyncio
async def test_v02_tool_list_complete(gateway_server, headers):
    from conftest import jsonrpc_call
    body = jsonrpc_call("tools/list")
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    names = {t["name"] for t in resp["result"]["tools"]}
    assert {
        # v0.1
        "fetch_url_safe", "hash_data", "validate_input", "scrub_output",
        # v0.2
        "validate_url", "verify_hmac", "random_token",
        "parse_json_safe", "redact_pii",
    } <= names


# ─── validate_url ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_validate_url_allows_public(gateway_server, headers):
    body = jsonrpc_tool_call("validate_url", {"url": "https://example.com/x"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["ok"] is True


@pytest.mark.asyncio
async def test_validate_url_blocks_loopback(gateway_server, headers):
    body = jsonrpc_tool_call("validate_url", {"url": "http://127.0.0.1/"})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    payload = tool_payload(resp)
    assert payload["ok"] is False
    assert "loopback" in payload["reason"].lower() or \
           "blocked" in payload["reason"].lower() or \
           "127.0.0.0/8" in payload["reason"]


@pytest.mark.asyncio
async def test_validate_url_blocks_metadata(gateway_server, headers):
    body = jsonrpc_tool_call(
        "validate_url",
        {"url": "http://169.254.169.254/latest/meta-data/"},
    )
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["ok"] is False


@pytest.mark.asyncio
async def test_validate_url_does_not_fetch():
    """validate_url MUST NOT make a network request, even for valid URLs."""
    fetch_was_called = []

    async def watching_transport(url, headers, timeout):
        fetch_was_called.append(url)
        return {"status": 200, "headers": {}, "body": ""}

    tools = build_gateway_tools(fetch_transport=watching_transport)
    server = HiveGuardMCPServer(
        agent=None, gateway_tools=tools, require_token=False,
    )
    body = jsonrpc_tool_call("validate_url",
                              {"url": "https://example.com/x"})
    await server.handle_request(
        body, {"content-type": "application/json"}, source_id="t",
    )
    assert fetch_was_called == []


# ─── verify_hmac ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_verify_hmac_valid_returns_valid_true(gateway_server, headers):
    key = "shared-secret-key"
    msg = "hello world"
    expected = _hmac.new(
        key.encode(), msg.encode(), "sha256"
    ).hexdigest()

    body = jsonrpc_tool_call("verify_hmac", {
        "key": key, "message": msg,
        "presented_mac_hex": expected, "algorithm": "sha256",
    })
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["valid"] is True


@pytest.mark.asyncio
async def test_verify_hmac_wrong_returns_valid_false(gateway_server, headers):
    body = jsonrpc_tool_call("verify_hmac", {
        "key": "key", "message": "msg",
        "presented_mac_hex": "ff" * 32, "algorithm": "sha256",
    })
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["valid"] is False


@pytest.mark.asyncio
async def test_verify_hmac_md5_blocked(gateway_server, headers):
    body = jsonrpc_tool_call("verify_hmac", {
        "key": "k", "message": "m",
        "presented_mac_hex": "00" * 16, "algorithm": "md5",
    })
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_verify_hmac_sha1_blocked(gateway_server, headers):
    body = jsonrpc_tool_call("verify_hmac", {
        "key": "k", "message": "m",
        "presented_mac_hex": "00" * 20, "algorithm": "sha1",
    })
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_verify_hmac_length_mismatch_handled(gateway_server, headers):
    body = jsonrpc_tool_call("verify_hmac", {
        "key": "k", "message": "m",
        "presented_mac_hex": "deadbeef",  # too short for sha256
        "algorithm": "sha256",
    })
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["ok"] is False


# ─── random_token ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_random_token_default_is_hex_32_bytes(gateway_server, headers):
    body = jsonrpc_tool_call("random_token", {})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    payload = tool_payload(resp)
    assert payload["encoding"] == "hex"
    assert payload["length_bytes"] == 32
    assert len(payload["value"]) == 64  # hex = 2 chars/byte


@pytest.mark.asyncio
async def test_random_token_base64url(gateway_server, headers):
    body = jsonrpc_tool_call(
        "random_token", {"length_bytes": 32, "encoding": "base64url"},
    )
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    value = tool_payload(resp)["value"]
    # base64url alphabet: A-Z, a-z, 0-9, -, _ (no padding since we strip)
    assert re.match(r"^[A-Za-z0-9_-]+$", value)


@pytest.mark.asyncio
async def test_random_token_base32(gateway_server, headers):
    body = jsonrpc_tool_call(
        "random_token", {"length_bytes": 20, "encoding": "base32"},
    )
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    value = tool_payload(resp)["value"]
    assert re.match(r"^[A-Z2-7]+$", value)


@pytest.mark.asyncio
async def test_random_token_min_length_enforced(gateway_server, headers):
    body = jsonrpc_tool_call("random_token", {"length_bytes": 8})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_random_token_max_length_enforced(gateway_server, headers):
    body = jsonrpc_tool_call("random_token", {"length_bytes": 99999})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_random_token_unknown_encoding_rejected(gateway_server, headers):
    body = jsonrpc_tool_call(
        "random_token", {"length_bytes": 32, "encoding": "rot13"},
    )
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "error" in resp


@pytest.mark.asyncio
async def test_random_token_uniqueness(gateway_server, headers):
    """Two consecutive token calls must NOT produce the same token."""
    body = jsonrpc_tool_call("random_token", {"length_bytes": 32})
    r1 = await gateway_server.handle_request(body, headers, source_id="t")
    r2 = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(r1)["value"] != tool_payload(r2)["value"]


# ─── parse_json_safe ──────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_parse_json_safe_valid(gateway_server, headers):
    body = jsonrpc_tool_call("parse_json_safe",
                              {"raw_json": '{"a": 1}'})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    payload = tool_payload(resp)
    assert payload["ok"] is True
    assert payload["parsed"] == {"a": 1}


@pytest.mark.asyncio
async def test_parse_json_safe_malformed(gateway_server, headers):
    body = jsonrpc_tool_call("parse_json_safe",
                              {"raw_json": '{"a":'})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["ok"] is False


@pytest.mark.asyncio
async def test_parse_json_safe_too_deep(gateway_server, headers):
    nested = "{}"
    for _ in range(20):
        nested = '{"x":' + nested + '}'
    body = jsonrpc_tool_call(
        "parse_json_safe", {"raw_json": nested, "max_depth": 5},
    )
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["ok"] is False


@pytest.mark.asyncio
async def test_parse_json_safe_too_many_keys(gateway_server, headers):
    huge = "{" + ",".join(f'"k{i}":0' for i in range(150)) + "}"
    body = jsonrpc_tool_call(
        "parse_json_safe",
        {"raw_json": huge, "max_keys_per_object": 100},
    )
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["ok"] is False


# ─── redact_pii — the value-prop primitive ────────────────────────────────

def test_luhn_valid_card():
    # Visa test number from PCI docs
    assert _luhn_check("4111111111111111") is True


def test_luhn_invalid_card():
    assert _luhn_check("4111111111111112") is False


def test_luhn_too_short():
    assert _luhn_check("411") is False


def test_iban_valid_german():
    # Wikipedia DE IBAN test number
    assert _iban_mod97("DE89370400440532013000") is True


def test_iban_invalid_check_digits():
    assert _iban_mod97("DE99370400440532013000") is False


def test_iban_too_short():
    assert _iban_mod97("DE89") is False


def test_redact_string_email():
    out, counts = _redact_string("Contact alice@example.com please")
    assert "[PII:email]" in out
    assert "alice@example.com" not in out
    assert counts["email"] == 1


def test_redact_string_iban_only_valid():
    out, counts = _redact_string("Send to DE89370400440532013000 today")
    assert "[PII:iban]" in out
    assert counts["iban"] == 1


def test_redact_string_iban_invalid_kept():
    """Wrong-check-digit IBAN-shaped string is NOT redacted (no false-positive)."""
    out, counts = _redact_string("DE99370400440532013000 is fake")
    assert "DE99370400440532013000" in out
    assert "iban" not in counts


def test_redact_string_credit_card_luhn_check():
    out, counts = _redact_string("Card: 4111 1111 1111 1111")
    assert "[PII:credit_card]" in out
    assert counts["credit_card"] == 1


def test_redact_string_credit_card_invalid_kept():
    out, counts = _redact_string("Card: 4111 1111 1111 1112")
    # Luhn fails, kept
    assert "4111" in out


def test_redact_string_phone():
    out, counts = _redact_string("Call +33 6 12 34 56 78 about it")
    assert "[PII:phone]" in out
    assert counts["phone"] == 1


def test_redact_string_ipv4():
    out, counts = _redact_string("Source: 192.168.1.1 connected")
    assert "[PII:ipv4]" in out


def test_redact_string_estonian_personal_code():
    # 11 digits starting with 1-6
    out, counts = _redact_string("My code is 38001085718.")
    assert "[PII:ee_personal_code]" in out


def test_redact_string_no_pii_unchanged():
    out, counts = _redact_string("This is a regular sentence with no PII.")
    assert out == "This is a regular sentence with no PII."
    assert counts == {}


@pytest.mark.asyncio
async def test_redact_pii_tool_recursive(gateway_server, headers):
    payload = {
        "name": "alice",
        "email": "alice@example.com",
        "history": [
            {"note": "Customer at +33 6 12 34 56 78"},
            {"iban": "DE89370400440532013000"},
        ],
    }
    body = jsonrpc_tool_call("redact_pii", {"value": payload})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert "result" in resp
    out = tool_payload(resp)
    redacted = out["redacted"]
    full_dump = json.dumps(redacted)
    assert "alice@example.com" not in full_dump
    assert "+33" not in full_dump
    assert "DE89370400440532013000" not in full_dump
    counts = out["detections"]
    assert counts.get("email", 0) >= 1
    assert counts.get("phone", 0) >= 1
    assert counts.get("iban", 0) >= 1


@pytest.mark.asyncio
async def test_redact_pii_tool_handles_nested_arrays(gateway_server, headers):
    payload = ["bob@example.com", ["nested", "alice@example.com"]]
    body = jsonrpc_tool_call("redact_pii", {"value": payload})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    full_dump = json.dumps(tool_payload(resp)["redacted"])
    assert "bob@example.com" not in full_dump
    assert "alice@example.com" not in full_dump


@pytest.mark.asyncio
async def test_redact_pii_tool_zero_pii_unchanged(gateway_server, headers):
    payload = {"a": "no pii here", "b": [1, 2, 3]}
    body = jsonrpc_tool_call("redact_pii", {"value": payload})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    out = tool_payload(resp)
    assert out["redacted"] == payload
    assert out["detection_total"] == 0


@pytest.mark.asyncio
async def test_redact_pii_tool_null_value(gateway_server, headers):
    body = jsonrpc_tool_call("redact_pii", {"value": None})
    resp = await gateway_server.handle_request(body, headers, source_id="t")
    assert tool_payload(resp)["redacted"] is None
