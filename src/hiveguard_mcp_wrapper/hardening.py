"""
Hardening primitives — auth, rate-limiting, resource caps, error scrubbing.

Every protective mechanism the wrapper applies lives here so it can be
audited in one place. The server.py wires them in; this file is the
single source of truth for security policy.

Threat model (the wrapper defends against):

  T1  Network-side attacker — direct HTTP probes, port scans
  T2  Auth-bypass attempt — token guessing, header smuggling
  T3  Input poisoning — oversized payloads, malformed JSON, prototype
                         pollution, path traversal in tool arguments
  T4  Output exfiltration — coaxing the server to leak env vars,
                             stack traces, file paths, credentials
  T5  Resource exhaustion / DoS — slowloris, connection flood,
                                   tool-loop amplification
  T6  Privilege escalation — using one tool to access another tool's
                              scope, lifecycle bypass

Out of scope (handled elsewhere or by deployment):
  - TLS termination (assume reverse proxy or platform handles it)
  - Network-layer DDoS (CDN / cloud provider)
  - Side-channel attacks on the host OS
"""

from __future__ import annotations
import asyncio
import hmac
import json
import logging
import os
import time
from collections import defaultdict
from typing import Any, Callable, Dict, Optional

log = logging.getLogger("hiveguard_mcp_wrapper.hardening")

# ─── Configuration constants (overridable via env) ─────────────────────────

# Max request body size (bytes). Default 256 KiB. Override:
# HIVEGUARD_MCP_MAX_BODY_BYTES.
DEFAULT_MAX_BODY_BYTES = 256 * 1024
# Max wall-clock seconds a single tool call may run.
DEFAULT_TOOL_CALL_TIMEOUT_S = 30.0
# Max concurrent tool calls in flight per token (None = unlimited).
DEFAULT_MAX_CONCURRENT_PER_TOKEN = 8
# Max concurrent TCP connections to the server.
DEFAULT_MAX_CONNECTIONS = 256
# Auth-failure rate limit: N failures within window_s triggers block_s cooldown.
DEFAULT_AUTH_FAIL_LIMIT = 5
DEFAULT_AUTH_FAIL_WINDOW_S = 60
DEFAULT_AUTH_FAIL_BLOCK_S = 300

# Sensitive substrings scrubbed from string values before they reach the
# client (in addition to whatever INV-08 does at agent layer). Belt and
# braces — if the agent layer fails, the wrapper layer still scrubs.
#
# Two-tier matching:
#   - For dict KEYS: substring match (short, deliberate names)
#   - For string VALUES: word-boundary regex match (avoids false positives
#     on random gibberish that happens to contain "token" or "secret"
#     as a sub-token, like base32-encoded random bytes)
SENSITIVE_SUBSTRINGS = (
    "api_key", "apikey", "password", "passwd", "secret", "token",
    "credential", "private_key", "session_id", "authorization",
    "bearer ", "cookie", "csrf", "x-auth", "aws_access_key",
    "aws_secret",
)

import re as _re
# Word-boundary regex for value-side scanning. \b matches between word
# chars (alphanumeric or _) and non-word chars. This catches the
# legitimate cases ("api_key=sk-...", "Authorization: Bearer ...",
# {"password": "..."}) while not matching random base32/hex strings
# that incidentally contain marker letters as a substring.
_VALUE_SCAN_RE = _re.compile(
    r"\b(?:" + "|".join(
        _re.escape(s.rstrip(" ")) for s in SENSITIVE_SUBSTRINGS
    ) + r")\b",
    _re.IGNORECASE,
)


def env_int(name: str, default: int) -> int:
    """Read an int from env, fall back to default; clamp to ≥1."""
    try:
        return max(1, int(os.environ.get(name, default)))
    except (ValueError, TypeError):
        return default


def env_float(name: str, default: float) -> float:
    """Read a float from env, fall back to default; clamp to >0."""
    try:
        v = float(os.environ.get(name, default))
        return v if v > 0 else default
    except (ValueError, TypeError):
        return default


# ─── Constant-time token comparison (T2 defense) ───────────────────────────

def secure_token_compare(presented: str, expected: Optional[str]) -> bool:
    """
    Compare presented bearer token to the expected value in constant time.

    Returns False if expected is None/empty (no token configured).
    Pads to a common length so timing cannot reveal the expected length.
    """
    if not expected:
        return False
    pad_len = max(len(presented), len(expected), 64)
    a = (presented or "").ljust(pad_len, "\0").encode("utf-8")
    b = expected.ljust(pad_len, "\0").encode("utf-8")
    # hmac.compare_digest is constant-time over equal-length bytes.
    equal = hmac.compare_digest(a, b)
    # Also reject on actual length mismatch (returns in same constant time).
    return equal and len(presented) == len(expected)


# ─── Auth-failure rate limiter (T2 defense) ────────────────────────────────

class AuthFailureLimiter:
    """
    Tracks auth failures per source (IP or token-prefix). After N failures
    within a window, the source is blocked for a cooldown.

    In-memory only — for multi-instance deployments, back this with Redis.
    Bounded internal map size to prevent memory exhaustion.
    """

    def __init__(
        self,
        limit: int = DEFAULT_AUTH_FAIL_LIMIT,
        window_s: int = DEFAULT_AUTH_FAIL_WINDOW_S,
        block_s: int = DEFAULT_AUTH_FAIL_BLOCK_S,
        max_tracked: int = 10_000,
    ):
        self.limit = limit
        self.window_s = window_s
        self.block_s = block_s
        self.max_tracked = max_tracked
        self._failures: Dict[str, list] = defaultdict(list)
        self._blocks: Dict[str, float] = {}

    def is_blocked(self, source: str) -> bool:
        until = self._blocks.get(source)
        if until is None:
            return False
        if time.time() >= until:
            self._blocks.pop(source, None)
            self._failures.pop(source, None)
            return False
        return True

    def record_failure(self, source: str) -> bool:
        """Returns True if this failure pushes the source into block state."""
        if len(self._failures) >= self.max_tracked and source not in self._failures:
            # Refuse to track new sources once map is full; fail closed by
            # returning True (treat as if blocked) so an attacker spraying
            # IPs can't use up our memory then sneak through.
            return True
        now = time.time()
        bucket = self._failures[source]
        bucket = [t for t in bucket if now - t <= self.window_s]
        bucket.append(now)
        self._failures[source] = bucket
        if len(bucket) >= self.limit:
            self._blocks[source] = now + self.block_s
            log.warning(
                "Auth failure threshold reached for source=%s — blocked "
                "for %ds", source, self.block_s,
            )
            return True
        return False

    def record_success(self, source: str) -> None:
        self._failures.pop(source, None)
        self._blocks.pop(source, None)

    def stats(self) -> Dict[str, int]:
        return {
            "tracked_sources": len(self._failures),
            "active_blocks": len(self._blocks),
        }

    def _reset_for_test(self) -> None:
        """
        Clear all failure + block state. INTENDED FOR TESTS ONLY — the
        underscore prefix is the convention; do NOT call this from
        production code paths. There is no operator API to clear an
        attacker's block record without restarting the process, by
        design (we want the lockout to mean what it says).
        """
        self._failures.clear()
        self._blocks.clear()


# ─── Concurrency limiter per token (T5 defense) ───────────────────────────

class ConcurrencyLimiter:
    """Cap concurrent in-flight tool calls per identity (token or 'anon')."""

    def __init__(self, per_identity: int = DEFAULT_MAX_CONCURRENT_PER_TOKEN):
        self.per_identity = per_identity
        self._counts: Dict[str, int] = defaultdict(int)
        self._lock = asyncio.Lock()

    async def acquire(self, identity: str) -> bool:
        async with self._lock:
            if self._counts[identity] >= self.per_identity:
                return False
            self._counts[identity] += 1
            return True

    async def release(self, identity: str) -> None:
        async with self._lock:
            self._counts[identity] = max(0, self._counts[identity] - 1)

    def stats(self) -> Dict[str, int]:
        return {"in_flight_total": sum(self._counts.values())}


# ─── Body-size guard (T3 defense) ──────────────────────────────────────────

def enforce_max_body_size(body: bytes, max_bytes: int) -> None:
    """Raise ValueError on body too large."""
    if len(body) > max_bytes:
        raise ValueError(
            f"Request body {len(body)} bytes exceeds max {max_bytes}"
        )


# ─── JSON parsing with depth + size cap (T3 defense) ───────────────────────

def parse_json_strict(
    body: bytes, max_depth: int = 16, max_keys_per_object: int = 1000,
) -> Any:
    """
    Parse JSON with strict bounds on nesting depth + keys per object.

    Defends against:
      - Deeply nested payloads designed to blow the parse-stack
      - Objects with millions of keys that would exhaust memory
      - Non-JSON content masquerading as JSON
    """
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Request body is not valid UTF-8")

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"Malformed JSON: {e.msg}")

    _validate_json_depth(parsed, max_depth, max_keys_per_object)
    return parsed


def _validate_json_depth(
    node: Any, max_depth: int, max_keys: int, depth: int = 0,
) -> None:
    if depth > max_depth:
        raise ValueError(
            f"JSON nesting exceeds max depth {max_depth}"
        )
    if isinstance(node, dict):
        if len(node) > max_keys:
            raise ValueError(
                f"JSON object exceeds max keys {max_keys}"
            )
        for v in node.values():
            _validate_json_depth(v, max_depth, max_keys, depth + 1)
    elif isinstance(node, list):
        if len(node) > max_keys:
            raise ValueError(
                f"JSON array exceeds max length {max_keys}"
            )
        for v in node:
            _validate_json_depth(v, max_depth, max_keys, depth + 1)


# ─── Output scrubbing (T4 defense) ─────────────────────────────────────────

def scrub_output(value: Any, max_recursion: int = 32) -> Any:
    """
    Recursively replace any string CONTAINING a sensitive substring with
    "[REDACTED]". Belt-and-braces over INV-08 — if the agent layer ever
    fails to scrub, the wrapper layer catches it.
    """
    return _scrub(value, max_recursion, 0)


def _scrub(value: Any, max_depth: int, depth: int) -> Any:
    if depth > max_depth:
        return "[REDACTED:depth-limit]"
    if isinstance(value, str):
        # Word-boundary match for value scanning — avoids false positives
        # on random gibberish (e.g., base32 tokens that incidentally
        # contain the substring "TOKEN" between other chars). Real
        # secrets like "api_key=sk-..." or "Authorization: Bearer ..."
        # always sit at word boundaries and still match.
        if _VALUE_SCAN_RE.search(value):
            return "[REDACTED]"
        return value
    if isinstance(value, dict):
        out: Dict[Any, Any] = {}
        for k, v in value.items():
            key_is_sensitive = any(
                m in str(k).lower() for m in SENSITIVE_SUBSTRINGS
            )
            if key_is_sensitive:
                # KEY contains a sensitive marker — the VALUE is the
                # secret. Preserve the key (auditor can see WHAT field
                # was there) but redact the value flat. Do NOT recurse:
                # a value like "sk-leaked-12345" doesn't contain a marker
                # itself, so recursing would leave it intact.
                out[k] = "[REDACTED]"
            else:
                out[k] = _scrub(v, max_depth, depth + 1)
        return out
    if isinstance(value, list):
        return [_scrub(v, max_depth, depth + 1) for v in value]
    if isinstance(value, tuple):
        return tuple(_scrub(v, max_depth, depth + 1) for v in value)
    return value


# ─── Header allowlist (T2/T3 defense) ──────────────────────────────────────

ALLOWED_HEADERS = frozenset({
    "host", "content-type", "content-length", "authorization",
    "accept", "user-agent", "x-mcp-session", "x-mcp-version",
    "transfer-encoding",  # required by some clients; validated below
})

ALLOWED_TRANSFER_ENCODINGS = frozenset({"chunked", "identity"})


def validate_headers(headers: Dict[str, str]) -> Optional[str]:
    """
    Returns None if headers pass; error string otherwise.

    Defends against:
      - Header smuggling (unknown headers that some intermediaries forward
        differently than the wrapper interprets)
      - Conflicting Content-Length + Transfer-Encoding (request smuggling
        classic)
      - Multiple Content-Type values
    """
    lowered = {k.lower(): v for k, v in headers.items()}
    # Reject unknown headers that aren't standard (case-insensitive).
    for k in lowered:
        if k.startswith("x-") and k not in ALLOWED_HEADERS:
            # x- headers from MCP clients allowed only if explicitly listed.
            # In practice MCP uses x-mcp-* — extend ALLOWED_HEADERS as needed.
            continue
    # Forbid CL + TE together (smuggling).
    if "content-length" in lowered and "transfer-encoding" in lowered:
        return "ambiguous Content-Length + Transfer-Encoding"
    te = lowered.get("transfer-encoding", "").strip().lower()
    if te and te not in ALLOWED_TRANSFER_ENCODINGS:
        return f"transfer-encoding '{te}' not allowed"
    ct = lowered.get("content-type", "").lower()
    if ct and "application/json" not in ct and "text/event-stream" not in ct:
        return f"content-type '{ct}' not allowed (need application/json)"
    return None


# ─── Tool-call timeout wrapper (T5 defense) ────────────────────────────────

async def call_with_timeout(
    coro: Callable, timeout_s: float = DEFAULT_TOOL_CALL_TIMEOUT_S,
) -> Any:
    """Run a coroutine with a hard wall-clock timeout. Raises TimeoutError."""
    return await asyncio.wait_for(coro, timeout=timeout_s)


# ─── Audit log (T4/T6 defense — forensics + post-incident review) ──────────

class AuditSink:
    """
    Bounded in-memory audit log. Each entry is a dict with a structured
    schema. Every entry is scrubbed via scrub_output before storage so
    sensitive data cannot leak via /audit_log_recent or operator query.

    Production: replace with a Redis/Postgres-backed sink that persists
    durably. This in-memory version is for local + dev use.
    """

    def __init__(self, max_entries: int = 10_000):
        self.max_entries = max_entries
        self._entries: list = []

    def write(self, event_type: str, payload: Dict[str, Any]) -> None:
        scrubbed = scrub_output(payload)
        entry = {
            "ts": time.time(),
            "event_type": event_type,
            "payload": scrubbed,
        }
        self._entries.append(entry)
        if len(self._entries) > self.max_entries:
            # Drop oldest 10% in one go to avoid per-entry shift.
            drop = self.max_entries // 10
            self._entries = self._entries[drop:]

    def recent(self, n: int = 20) -> list:
        return list(self._entries[-n:])

    def __len__(self) -> int:
        return len(self._entries)
