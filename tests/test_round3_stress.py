"""
Round 3c — Stress tests on the hardening primitives under load.

Verifies the wrapper's defenses don't silently degrade or leak under:
  - High concurrent request volume
  - Sustained auth-failure floods
  - Audit-log writes exceeding capacity
  - Mixed concurrent valid + adversarial traffic

These tests intentionally run longer (a few seconds each). They're
gated on the standard pytest run; mark with -k stress to run only
these.
"""
import asyncio
import time

import pytest

from hiveguard_mcp_wrapper.hardening import (
    AuditSink, AuthFailureLimiter, ConcurrencyLimiter,
)
from hiveguard_mcp_wrapper.server import HiveGuardMCPServer
from hiveguard_mcp_wrapper.gateway import build_gateway_tools

from conftest import jsonrpc_tool_call


# ─── Auth failure flood ──────────────────────────────────────────────────

def test_stress_auth_failure_flood_doesnt_grow_unboundedly():
    """
    Spray auth failures from many distinct sources. The limiter should
    cap memory growth at max_tracked, not grow without limit.
    """
    limiter = AuthFailureLimiter(
        limit=3, window_s=60, block_s=60, max_tracked=100,
    )
    for i in range(500):
        limiter.record_failure(f"source-{i}")
    stats = limiter.stats()
    assert stats["tracked_sources"] <= 100


def test_stress_auth_limiter_blocks_consistently_under_burst():
    """
    Same source, 50 rapid failures: source must be blocked after the
    threshold and STAY blocked.
    """
    limiter = AuthFailureLimiter(limit=5, window_s=60, block_s=60)
    for _ in range(50):
        limiter.record_failure("attacker")
    assert limiter.is_blocked("attacker")
    # Many subsequent recordings shouldn't unblock
    for _ in range(10):
        limiter.record_failure("attacker")
    assert limiter.is_blocked("attacker")


# ─── Concurrency limiter under burst ────────────────────────────────────

@pytest.mark.asyncio
async def test_stress_concurrency_burst_acquire_release():
    """
    Many concurrent acquire/release cycles must not corrupt internal
    counts. After all releases, the counter should return to zero.
    """
    limiter = ConcurrencyLimiter(per_identity=10)

    async def cycle():
        await limiter.acquire("user")
        await asyncio.sleep(0.01)
        await limiter.release("user")

    # Fire 100 concurrent cycles — concurrency cap is 10, so they queue
    # naturally (acquire returns False if at cap; we accept and skip).
    results = await asyncio.gather(*[cycle() for _ in range(100)],
                                    return_exceptions=True)
    # No exceptions, no crashes
    exceptions = [r for r in results if isinstance(r, Exception)]
    assert exceptions == []
    # All acquires that succeeded should have been released
    stats = limiter.stats()
    assert stats["in_flight_total"] == 0


@pytest.mark.asyncio
async def test_stress_concurrency_separate_identities_independent():
    """
    Two identities should hit their own caps independently — saturating
    user A doesn't affect user B.
    """
    limiter = ConcurrencyLimiter(per_identity=2)
    # Saturate user A
    assert await limiter.acquire("a")
    assert await limiter.acquire("a")
    assert not await limiter.acquire("a")
    # User B should still be able to acquire 2
    assert await limiter.acquire("b")
    assert await limiter.acquire("b")
    assert not await limiter.acquire("b")


# ─── Audit sink under sustained load ────────────────────────────────────

def test_stress_audit_sink_bounded_under_load():
    """
    Write 100k entries to a sink with max_entries=1k. Capacity must
    stay at or below 1k, no unbounded growth.
    """
    sink = AuditSink(max_entries=1000)
    for i in range(100_000):
        sink.write("event", {"i": i})
    assert len(sink) <= 1000


def test_stress_audit_sink_recent_returns_latest():
    """After many writes, recent(N) returns the LAST N entries."""
    sink = AuditSink(max_entries=1000)
    for i in range(10_000):
        sink.write("event", {"i": i})
    last_5 = sink.recent(5)
    assert len(last_5) == 5
    # Last entry should have i=9999
    assert last_5[-1]["payload"]["i"] == 9999


# ─── End-to-end stress: server under mixed valid + adversarial load ─────

@pytest.fixture
def stress_server(monkeypatch):
    monkeypatch.delenv("HIVEGUARD_MCP_TOKEN", raising=False)
    tools = build_gateway_tools()
    return HiveGuardMCPServer(
        agent=None, name="stress", require_token=False,
        gateway_tools=tools, tool_timeout_s=2.0,
        max_concurrent_per_token=20,
    )


@pytest.mark.asyncio
async def test_stress_mixed_valid_and_invalid_traffic(stress_server):
    """
    Fire 100 requests: half valid hash_data calls, half malformed JSON.
    Server must handle both without crashing or leaking state.
    """
    headers = {"content-type": "application/json"}

    async def valid_call(i):
        body = jsonrpc_tool_call("hash_data",
                                  {"data": str(i), "algorithm": "sha256"},
                                  request_id=i)
        return await stress_server.handle_request(
            body, headers, source_id=f"valid-{i % 10}",
        )

    async def invalid_call(i):
        body = b'{"jsonrpc":"2.0",,malformed' + str(i).encode()
        return await stress_server.handle_request(
            body, headers, source_id=f"invalid-{i % 10}",
        )

    tasks = []
    for i in range(50):
        tasks.append(valid_call(i))
        tasks.append(invalid_call(i))

    results = await asyncio.gather(*tasks, return_exceptions=True)

    # No unhandled exceptions
    crashes = [r for r in results if isinstance(r, Exception)]
    assert crashes == []

    # Valid calls returned results
    valid_results = [r for r in results if isinstance(r, dict) and "result" in r]
    assert len(valid_results) >= 50

    # Invalid calls returned errors (not crashes)
    error_results = [r for r in results if isinstance(r, dict) and "error" in r]
    assert len(error_results) >= 50

    # Server stats stay sensible
    stats = stress_server.stats()
    assert stats["concurrency"]["in_flight_total"] == 0
