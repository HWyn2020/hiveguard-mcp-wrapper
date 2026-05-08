"""Unit tests for hardening primitives (auth, rate limiter, parsing, scrubbing)."""
import asyncio
import json
import time

import pytest

from hiveguard_mcp_wrapper.hardening import (
    AuditSink,
    AuthFailureLimiter,
    ConcurrencyLimiter,
    enforce_max_body_size,
    parse_json_strict,
    scrub_output,
    secure_token_compare,
    validate_headers,
)


# ─── secure_token_compare ────────────────────────────────────────────────

def test_token_compare_match():
    assert secure_token_compare("abc123", "abc123") is True


def test_token_compare_mismatch():
    assert secure_token_compare("abc123", "wrong") is False


def test_token_compare_length_diff():
    assert secure_token_compare("abc", "abcd") is False
    assert secure_token_compare("abcd", "abc") is False


def test_token_compare_empty_expected():
    assert secure_token_compare("anything", "") is False
    assert secure_token_compare("anything", None) is False


def test_token_compare_empty_presented():
    assert secure_token_compare("", "expected") is False


def test_token_compare_case_sensitive():
    assert secure_token_compare("abc", "ABC") is False


def test_token_compare_constant_time_ish():
    """
    Crude smoke test that timing scales similarly for matching and
    mismatching prefixes. Not a rigorous timing-attack test (those need
    statistical analysis), but catches obvious early-return bugs.
    """
    expected = "a" * 64
    same_prefix = "a" * 63 + "b"
    completely_diff = "z" * 64

    iterations = 200
    t0 = time.perf_counter()
    for _ in range(iterations):
        secure_token_compare(same_prefix, expected)
    same_prefix_dur = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(iterations):
        secure_token_compare(completely_diff, expected)
    diff_dur = time.perf_counter() - t0

    # Allow 5x variance — we're not checking nanosecond fidelity, just
    # that one isn't 50x faster than the other (which would indicate
    # an early-return bug).
    ratio = max(same_prefix_dur, diff_dur) / max(min(same_prefix_dur, diff_dur), 1e-9)
    assert ratio < 5.0


# ─── AuthFailureLimiter ──────────────────────────────────────────────────

def test_auth_limiter_allows_initial():
    limiter = AuthFailureLimiter(limit=3, window_s=60, block_s=60)
    assert not limiter.is_blocked("source1")


def test_auth_limiter_blocks_after_threshold():
    limiter = AuthFailureLimiter(limit=3, window_s=60, block_s=60)
    assert not limiter.record_failure("attacker")
    assert not limiter.record_failure("attacker")
    triggered = limiter.record_failure("attacker")
    assert triggered is True
    assert limiter.is_blocked("attacker")


def test_auth_limiter_clears_on_success():
    limiter = AuthFailureLimiter(limit=3, window_s=60, block_s=60)
    limiter.record_failure("user")
    limiter.record_failure("user")
    limiter.record_success("user")
    # Should not be blocked even after another 2 failures
    limiter.record_failure("user")
    triggered = limiter.record_failure("user")
    assert triggered is False
    assert not limiter.is_blocked("user")


def test_auth_limiter_separate_sources():
    limiter = AuthFailureLimiter(limit=3, window_s=60, block_s=60)
    limiter.record_failure("a")
    limiter.record_failure("a")
    limiter.record_failure("a")
    assert limiter.is_blocked("a")
    assert not limiter.is_blocked("b")


def test_auth_limiter_max_tracked_fail_closed():
    """When the tracking map fills up, new sources are rejected (fail-closed)."""
    limiter = AuthFailureLimiter(limit=3, window_s=60, block_s=60, max_tracked=2)
    limiter.record_failure("a")
    limiter.record_failure("b")
    # Now 'c' is a new source and the map is full
    triggered = limiter.record_failure("c")
    assert triggered is True  # treated as blocked (fail-closed)


def test_auth_limiter_window_expiry():
    limiter = AuthFailureLimiter(limit=3, window_s=0.5, block_s=60)
    limiter.record_failure("user")
    limiter.record_failure("user")
    time.sleep(0.6)
    # First two failures are now outside the window
    triggered = limiter.record_failure("user")
    assert triggered is False
    assert not limiter.is_blocked("user")


# ─── ConcurrencyLimiter ──────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_concurrency_limiter_allows_under_cap():
    limiter = ConcurrencyLimiter(per_identity=3)
    assert await limiter.acquire("user")
    assert await limiter.acquire("user")
    assert await limiter.acquire("user")


@pytest.mark.asyncio
async def test_concurrency_limiter_rejects_over_cap():
    limiter = ConcurrencyLimiter(per_identity=2)
    assert await limiter.acquire("user")
    assert await limiter.acquire("user")
    assert not await limiter.acquire("user")


@pytest.mark.asyncio
async def test_concurrency_limiter_release():
    limiter = ConcurrencyLimiter(per_identity=2)
    await limiter.acquire("user")
    await limiter.acquire("user")
    await limiter.release("user")
    assert await limiter.acquire("user")


# ─── Body size + JSON parse ──────────────────────────────────────────────

def test_body_size_within_limit():
    # No exception
    enforce_max_body_size(b"x" * 100, max_bytes=200)


def test_body_size_over_limit_raises():
    with pytest.raises(ValueError):
        enforce_max_body_size(b"x" * 300, max_bytes=200)


def test_parse_json_valid():
    data = parse_json_strict(b'{"a": 1, "b": [1,2,3]}')
    assert data == {"a": 1, "b": [1, 2, 3]}


def test_parse_json_malformed_raises():
    with pytest.raises(ValueError, match="Malformed JSON"):
        parse_json_strict(b'{"a": ')


def test_parse_json_invalid_utf8_raises():
    with pytest.raises(ValueError, match="UTF-8"):
        parse_json_strict(b'\xff\xfe\x00')


def test_parse_json_too_deep_raises():
    # Build deeply nested JSON
    nested = "{}"
    for _ in range(20):
        nested = '{"x": ' + nested + '}'
    with pytest.raises(ValueError, match="depth"):
        parse_json_strict(nested.encode(), max_depth=10)


def test_parse_json_too_many_keys_raises():
    huge = "{" + ",".join(f'"k{i}": 0' for i in range(200)) + "}"
    with pytest.raises(ValueError, match="max keys"):
        parse_json_strict(huge.encode(), max_keys_per_object=100)


def test_parse_json_huge_array_raises():
    huge = "[" + ",".join("0" for _ in range(200)) + "]"
    with pytest.raises(ValueError, match="max length"):
        parse_json_strict(huge.encode(), max_keys_per_object=100)


# ─── scrub_output ────────────────────────────────────────────────────────

def test_scrub_redacts_string_with_api_key():
    assert scrub_output("api_key=sk-12345") == "[REDACTED]"


def test_scrub_redacts_dict_value_with_secret():
    result = scrub_output({"name": "alice", "password": "secret"})
    assert result["password"] == "[REDACTED]"
    assert result["name"] == "alice"


def test_scrub_redacts_value_when_key_is_sensitive():
    """
    When the KEY contains a sensitive marker, the VALUE is redacted
    (the value is the actual secret). Key is preserved so auditors
    can see WHAT field had a secret without seeing the secret itself.
    """
    result = scrub_output({"my_api_key": "actual-value", "ok": True})
    assert result["my_api_key"] == "[REDACTED]"
    assert result["ok"] is True


def test_scrub_value_redacted_does_not_leak():
    """The actual secret value must not appear anywhere in the output."""
    import json as _json
    result = scrub_output({"password": "hunter2"})
    assert "hunter2" not in _json.dumps(result)


def test_scrub_recursive():
    nested = {
        "a": {
            "b": {
                "credential": "leaked"
            }
        }
    }
    result = scrub_output(nested)
    assert result["a"]["b"]["credential"] == "[REDACTED]"


def test_scrub_handles_lists():
    result = scrub_output(["normal", "bearer abc123"])
    assert result == ["normal", "[REDACTED]"]


def test_scrub_passes_through_non_strings():
    assert scrub_output(42) == 42
    assert scrub_output(True) is True
    assert scrub_output(None) is None


def test_scrub_depth_limit():
    """Sufficiently deep recursion gets a sentinel return."""
    deep = {}
    cur = deep
    for _ in range(40):
        cur["next"] = {}
        cur = cur["next"]
    # Should not crash, should return a redaction marker at depth limit
    result = scrub_output(deep)
    # Walk down — at some point it becomes a string sentinel
    found_sentinel = False
    cur = result
    for _ in range(50):
        if isinstance(cur, str) and "depth-limit" in cur:
            found_sentinel = True
            break
        if isinstance(cur, dict) and "next" in cur:
            cur = cur["next"]
        else:
            break
    assert found_sentinel


# ─── validate_headers ────────────────────────────────────────────────────

def test_headers_basic_pass():
    err = validate_headers({
        "Host": "127.0.0.1",
        "Content-Type": "application/json",
        "Content-Length": "100",
    })
    assert err is None


def test_headers_smuggling_cl_and_te_rejected():
    err = validate_headers({
        "Content-Length": "100",
        "Transfer-Encoding": "chunked",
    })
    assert err is not None
    assert "ambiguous" in err.lower()


def test_headers_bad_transfer_encoding_rejected():
    err = validate_headers({
        "Transfer-Encoding": "deflate",
    })
    assert err is not None


def test_headers_bad_content_type_rejected():
    err = validate_headers({
        "Content-Type": "text/plain",
    })
    assert err is not None


def test_headers_application_json_with_charset_pass():
    err = validate_headers({
        "Content-Type": "application/json; charset=utf-8",
    })
    assert err is None


# ─── AuditSink ────────────────────────────────────────────────────────────

def test_audit_sink_writes_and_reads():
    sink = AuditSink(max_entries=10)
    sink.write("test_event", {"foo": "bar"})
    entries = sink.recent(10)
    assert len(entries) == 1
    assert entries[0]["event_type"] == "test_event"


def test_audit_sink_scrubs_sensitive():
    sink = AuditSink()
    sink.write("call", {"api_key": "secret"})
    entries = sink.recent(1)
    assert entries[0]["payload"]["api_key"] == "[REDACTED]"


def test_audit_sink_bounded_capacity():
    sink = AuditSink(max_entries=10)
    for i in range(100):
        sink.write("event", {"i": i})
    assert len(sink) <= 10
