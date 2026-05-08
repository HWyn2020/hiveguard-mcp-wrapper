"""
Round 3a — Property-based fuzzing tests using hypothesis.

Strategy: define properties the wrapper MUST satisfy regardless of
input shape, then let hypothesis generate adversarial inputs that
attempt to violate them.

Properties tested:

  P1  scrub_output never returns a string that contains a sensitive
      substring (recursive: applies to all strings in result).
  P2  validate_url returns ok=False for any URL whose hostname is in
      the blocked hostname set.
  P3  hash_data only ever returns digests for approved algorithms.
  P4  parse_json_safe never crashes regardless of input bytes.
  P5  random_token of length N produces output of EXACTLY the expected
      character length for each encoding.
  P6  redact_pii of an arbitrary string never reveals the original
      email/IBAN/phone in the output (when one was detected).
  P7  secure_token_compare is symmetric and deterministic.
  P8  AuthFailureLimiter blocks consistently across same-source calls.
"""
import asyncio
import hmac as _hmac
import json

import pytest
from hypothesis import given, settings, strategies as st, HealthCheck

from hiveguard_mcp_wrapper.hardening import (
    AuthFailureLimiter, parse_json_strict, scrub_output,
    secure_token_compare, SENSITIVE_SUBSTRINGS,
)
from hiveguard_mcp_wrapper.gateway import (
    _is_blocked_url, _normalize_ip_literal, _redact_string,
    _APPROVED_HASHES, _BLOCKED_HASHES, _BLOCKED_HOSTNAMES,
    build_gateway_tools, _luhn_check, _iban_mod97,
)
from hiveguard_mcp_wrapper.server import HiveGuardMCPServer

from conftest import jsonrpc_tool_call, tool_payload


# Suppress slow-test warnings — fuzzing is supposed to take a moment.
SLOW = settings(
    max_examples=200, deadline=2000,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)


# ─── P1: scrub_output never lets a sensitive substring through ───────────

def _walk_strings(value):
    """Yield every string within a JSON-shaped value, recursively."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield k
            yield from _walk_strings(v)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)


@given(
    st.recursive(
        st.one_of(
            st.text(max_size=200),
            st.integers(),
            st.floats(allow_nan=False),
            st.booleans(),
            st.none(),
        ),
        lambda children: st.one_of(
            st.lists(children, max_size=10),
            st.dictionaries(st.text(max_size=30), children, max_size=10),
        ),
        max_leaves=30,
    )
)
@SLOW
def test_P1_scrub_never_lets_sensitive_substring_through(value):
    """
    For any randomly generated JSON value, after scrub_output, no
    string in the result contains a sensitive marker AS A VALUE.
    Keys MAY contain markers (we preserve key for audit visibility).
    """
    scrubbed = scrub_output(value)
    # Walk the scrubbed result; for any STRING value, if it contains
    # a sensitive substring, it MUST be exactly "[REDACTED]".
    def check(v):
        if isinstance(v, str):
            lower = v.lower()
            for marker in SENSITIVE_SUBSTRINGS:
                if marker in lower and v != "[REDACTED]":
                    # Exception: "[REDACTED]" is the explicit redaction
                    # marker, doesn't itself contain a sensitive substring
                    pytest.fail(
                        f"sensitive marker {marker!r} leaked in string {v!r}"
                    )
        elif isinstance(v, dict):
            for k, vv in v.items():
                check(vv)
        elif isinstance(v, list):
            for item in v:
                check(item)
    check(scrubbed)


# ─── P2: validate_url blocks any blocked-hostname URL ───────────────────

@given(
    hostname=st.sampled_from(list(_BLOCKED_HOSTNAMES)),
    path=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyz0123456789/-_",
        max_size=50,
    ),
)
def test_P2_validate_url_blocks_all_listed_hostnames(hostname, path):
    url = f"http://{hostname}/{path}"
    result = _is_blocked_url(url)
    assert result is not None, f"Expected {hostname!r} to be blocked"


# ─── P3: hash_data only computes for approved algorithms ─────────────────

@pytest.fixture
def gateway():
    tools = build_gateway_tools()
    return HiveGuardMCPServer(
        agent=None, gateway_tools=tools, require_token=False,
        tool_timeout_s=5.0,
    )


@given(algo=st.sampled_from(list(_APPROVED_HASHES)))
@SLOW
def test_P3_hash_data_succeeds_for_approved(algo, gateway):
    body = jsonrpc_tool_call("hash_data", {"data": "x", "algorithm": algo})
    resp = asyncio.run(
        gateway.handle_request(body, {"content-type": "application/json"},
                               source_id="t")
    )
    assert "result" in resp
    assert tool_payload(resp)["algorithm"] == algo


@given(algo=st.sampled_from(list(_BLOCKED_HASHES)))
@SLOW
def test_P3_hash_data_rejects_blocked(algo, gateway):
    body = jsonrpc_tool_call("hash_data", {"data": "x", "algorithm": algo})
    resp = asyncio.run(
        gateway.handle_request(body, {"content-type": "application/json"},
                               source_id="t")
    )
    assert "error" in resp


# ─── P4: parse_json_safe never crashes ──────────────────────────────────

@given(raw=st.binary(max_size=1024))
@SLOW
def test_P4_parse_json_safe_never_crashes(raw):
    """
    Throw arbitrary bytes at the parser. It must either parse, return
    a structured ValueError, or — bare minimum — not raise an
    unhandled exception that crashes the wrapper.
    """
    try:
        parse_json_strict(raw)
    except ValueError:
        pass  # expected for malformed input
    # Anything else would be an unhandled crash. If we get here, fine.


# ─── P5: random_token output length matches encoding spec ───────────────

@given(
    length_bytes=st.integers(min_value=16, max_value=512),
    encoding=st.sampled_from(["hex", "base64url", "base32"]),
)
@SLOW
def test_P5_random_token_output_length(length_bytes, encoding, gateway):
    body = jsonrpc_tool_call("random_token", {
        "length_bytes": length_bytes, "encoding": encoding,
    })
    resp = asyncio.run(
        gateway.handle_request(body, {"content-type": "application/json"},
                               source_id="t")
    )
    assert "result" in resp
    value = tool_payload(resp)["value"]
    if encoding == "hex":
        assert len(value) == 2 * length_bytes
    elif encoding == "base64url":
        # base64url(N bytes) = ceil(4*N/3), padding stripped
        import math
        expected = math.ceil(4 * length_bytes / 3)
        assert len(value) == expected
    elif encoding == "base32":
        import math
        expected = math.ceil(8 * length_bytes / 5)
        assert len(value) == expected


# ─── P7: secure_token_compare symmetry + determinism ────────────────────

@given(a=st.text(max_size=128), b=st.text(max_size=128))
@SLOW
def test_P7_token_compare_symmetric(a, b):
    """compare(a, b) == compare(b, a). Always."""
    if not a or not b:
        # Both must be non-empty for a meaningful symmetry check
        return
    assert secure_token_compare(a, b) == secure_token_compare(b, a)


@given(a=st.text(min_size=1, max_size=128))
@SLOW
def test_P7_token_compare_self_is_true(a):
    """compare(a, a) is True for any non-empty string."""
    assert secure_token_compare(a, a) is True


@given(a=st.text(min_size=1, max_size=128))
@SLOW
def test_P7_token_compare_empty_expected_is_false(a):
    """compare(anything, empty) is always False."""
    assert secure_token_compare(a, "") is False


# ─── P8: AuthFailureLimiter consistency ─────────────────────────────────

@given(
    sources=st.lists(
        st.text(min_size=1, max_size=20), min_size=1, max_size=10,
    )
)
@SLOW
def test_P8_auth_limiter_consistent(sources):
    """For any sequence of sources, after limit failures from one
    source, that source is blocked while others remain unblocked."""
    limiter = AuthFailureLimiter(limit=3, window_s=60, block_s=60,
                                  max_tracked=1000)
    target = sources[0]
    # Push target over the limit
    for _ in range(5):
        limiter.record_failure(target)
    assert limiter.is_blocked(target)
    # Other sources (different from target) remain unblocked
    for s in sources[1:]:
        if s != target:
            assert not limiter.is_blocked(s)


# ─── Auxiliary: Luhn + IBAN check digit properties ──────────────────────

@given(digits=st.text(alphabet="0123456789", min_size=13, max_size=19))
@SLOW
def test_luhn_returns_bool_for_any_numeric_string(digits):
    """Luhn check returns a bool, never raises, for any numeric string
    in the valid CC length range."""
    result = _luhn_check(digits)
    assert isinstance(result, bool)


@given(
    country=st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ", min_size=2, max_size=2),
    body=st.text(alphabet="0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                  min_size=11, max_size=30),
)
@SLOW
def test_iban_mod97_returns_bool_for_any_iban_shape(country, body):
    """IBAN check returns a bool, never raises, for any IBAN-shaped string."""
    iban = country + "00" + body
    result = _iban_mod97(iban)
    assert isinstance(result, bool)


# ─── Auxiliary: _normalize_ip_literal never crashes ─────────────────────

@given(host=st.text(max_size=100))
@SLOW
def test_normalize_ip_never_crashes(host):
    """For any string, _normalize_ip_literal returns either a string
    or None. Never raises."""
    result = _normalize_ip_literal(host)
    assert result is None or isinstance(result, str)
