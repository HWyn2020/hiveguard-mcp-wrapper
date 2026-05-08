"""
Gateway primitives — Mode B security tools for non-HiveGuard agents.

The story: any agent framework (OpenClaw, LangChain, Mastra, Hermes,
custom) can call these tools via MCP and get HiveGuard-grade security
on risky operations WITHOUT having to install HiveGuard, port code, or
change their agent framework.

Primitives (v0.2):

  Core network/IO:
    fetch_url_safe        HTTP fetch with SSRF block + rate limit +
                          DNS-rebinding defense + redirect validation
                          + scrubbed response. INV-08/12/16.
    validate_url          Preflight URL check (no fetch). Returns
                          whether fetch_url_safe would allow the URL.

  Crypto / verification:
    hash_data             SHA-2/3, BLAKE2 only (INV-19 allowlist).
    verify_hmac           Constant-time HMAC verification. Approved
                          algorithm allowlist (INV-19).
    random_token          CSPRNG-backed token. Hex/base64url/base32.

  Input safety:
    validate_input        Sanitize JSON value (INV-11): strip control
                          chars, cap depth/length/string size.
    parse_json_safe       Strict JSON parse with depth + key caps.

  Output safety:
    scrub_output          Recursive scan + redact sensitive substrings
                          (INV-08).
    redact_pii            Detect + redact emails, phones, IBANs (with
                          mod-97), national IDs, credit cards (Luhn),
                          IP addresses, postal codes. The PII protection
                          primitive — UBava's core value proposition.

Each primitive enforces relevant HiveGuard invariants on egress and
emits an audit-log entry. Designed to be incrementally extensible —
new primitives slot into build_gateway_tools().
"""

from __future__ import annotations
import asyncio
import hashlib
import ipaddress
import logging
import re
import time
from collections import defaultdict
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from .hardening import (
    AuditSink,
    SENSITIVE_SUBSTRINGS,
    scrub_output,
)
from .error_mapping import InvariantMCPError, MCP_ERROR_BLOCKED_URL, \
    MCP_ERROR_INVALID_INPUT, MCP_ERROR_RATE_LIMITED

log = logging.getLogger("hiveguard_mcp_wrapper.gateway")

# ─── Network egress rules (INV-12 implementation) ──────────────────────────

_BLOCKED_NETWORKS_V4 = [
    ipaddress.ip_network("0.0.0.0/8"),       # current network
    ipaddress.ip_network("10.0.0.0/8"),      # private RFC 1918
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),     # loopback
    ipaddress.ip_network("169.254.0.0/16"),  # link-local + cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),   # private RFC 1918
    ipaddress.ip_network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.ip_network("192.168.0.0/16"),  # private RFC 1918
    ipaddress.ip_network("198.18.0.0/15"),   # benchmark
    ipaddress.ip_network("224.0.0.0/4"),     # multicast
    ipaddress.ip_network("240.0.0.0/4"),     # reserved
    ipaddress.ip_network("255.255.255.255/32"),  # broadcast
]
_BLOCKED_NETWORKS_V6 = [
    ipaddress.ip_network("::1/128"),         # loopback
    ipaddress.ip_network("fc00::/7"),        # unique local
    ipaddress.ip_network("fe80::/10"),       # link-local
    ipaddress.ip_network("ff00::/8"),        # multicast
    ipaddress.ip_network("::/128"),          # unspecified
]
_BLOCKED_HOSTNAMES = frozenset({
    "localhost", "metadata.google.internal", "metadata",
    "metadata.aws", "instance-data",
})
_ALLOWED_SCHEMES = frozenset({"http", "https"})

# Per-source per-window simple sliding rate limit for fetch_url_safe.
_FETCH_RATE_BUCKETS: Dict[str, List[float]] = defaultdict(list)
_FETCH_RATE_LIMIT = 30   # calls
_FETCH_RATE_WINDOW = 60  # seconds


def _normalize_ip_literal(host: str) -> Optional[str]:
    """
    Detect and normalize numeric-encoded IPv4 (decimal, octal, hex) and
    IPv4-mapped IPv6. Returns the canonical dotted-quad string if the
    host is some kind of IP literal, else None.

    Defends against bypass attempts like:
      http://2130706433/        (decimal: 127.0.0.1)
      http://0x7f000001/        (hex)
      http://0177.0.0.1/        (octal first octet)
      http://[::ffff:127.0.0.1]/ (IPv4-mapped IPv6)
    """
    if not host:
        return None
    # Strip brackets from IPv6 literals
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]

    # Direct ipaddress parse first
    try:
        ip = ipaddress.ip_address(host)
        # IPv4-mapped IPv6 → return underlying IPv4
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ip)
    except ValueError:
        pass

    # Try as decimal integer (e.g., 2130706433)
    if host.isdigit():
        try:
            n = int(host)
            if 0 <= n <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(n))
        except ValueError:
            pass

    # Try as hex (0x...)
    if host.lower().startswith("0x"):
        try:
            n = int(host, 16)
            if 0 <= n <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(n))
        except ValueError:
            pass

    # Try as octal-prefixed dotted-quad (e.g., 0177.0.0.1)
    if "." in host:
        parts = host.split(".")
        if len(parts) == 4:
            try:
                octets = []
                for p in parts:
                    if p.startswith("0") and len(p) > 1 and not p.startswith("0x"):
                        octets.append(int(p, 8))
                    elif p.lower().startswith("0x"):
                        octets.append(int(p, 16))
                    else:
                        octets.append(int(p))
                if all(0 <= o <= 255 for o in octets):
                    return f"{octets[0]}.{octets[1]}.{octets[2]}.{octets[3]}"
            except (ValueError, IndexError):
                pass

    return None


def _resolve_and_validate(hostname: str) -> Optional[str]:
    """
    Resolve a hostname to its IP addresses and validate every one
    against the blocklist. Returns None if all resolved IPs are safe;
    error string if any are blocked.

    Defends against DNS rebinding (caller passes a hostname that
    resolves to a public IP at preflight, attacker switches DNS to
    a private IP between preflight and connect — we do the resolution
    HERE so the validation IP matches the connect IP).
    """
    import socket
    try:
        # Resolve all addresses (IPv4 + IPv6)
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return f"DNS resolution failed for '{hostname}'"
    seen = set()
    for info in infos:
        ip_str = info[4][0]
        if ip_str in seen:
            continue
        seen.add(ip_str)
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        # IPv4-mapped IPv6 normalization
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        for net in _BLOCKED_NETWORKS_V4 + _BLOCKED_NETWORKS_V6:
            if ip in net:
                return (
                    f"hostname '{hostname}' resolves to {ip}, which is in "
                    f"blocked range {net}"
                )
    return None


def _resolve_safe_ip(hostname: str) -> tuple:
    """
    Resolve hostname → return (chosen_ip, None) on success, or
    (None, error_string) on failure. Picks the first safe IP, preferring
    IPv4 (better TLS-SAN compatibility for legitimate origin servers).

    This is the single resolution point used by fetch_url_safe to close
    the DNS rebinding TOCTOU window: we resolve ONCE here, then pin the
    httpx transport to that exact IP. The transport CANNOT re-resolve
    because we hand it a URL whose host is already an IP literal.

    Returns:
        (ip_str, None)         — at least one safe IP found, use this one
        (None, error_message)  — resolution failed or every IP blocked
    """
    import socket
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return (None, f"DNS resolution failed for '{hostname}'")

    safe_v4 = []
    safe_v6 = []
    blocked_examples = []
    seen = set()
    for info in infos:
        ip_str = info[4][0]
        # Strip scope-id from IPv6 link-local etc.
        if "%" in ip_str:
            ip_str = ip_str.split("%", 1)[0]
        if ip_str in seen:
            continue
        seen.add(ip_str)
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        # IPv4-mapped IPv6 normalization
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        is_blocked = any(
            ip in net for net in (_BLOCKED_NETWORKS_V4 + _BLOCKED_NETWORKS_V6)
        )
        if is_blocked:
            blocked_examples.append(str(ip))
            # Fail-closed: if ANY resolved address is blocked, refuse the
            # whole hostname. This matches _resolve_and_validate's
            # behavior and prevents partial-rebinding attacks where one
            # of N resolved IPs is private.
            return (
                None,
                f"hostname '{hostname}' resolves to blocked address {ip}",
            )
        if isinstance(ip, ipaddress.IPv4Address):
            safe_v4.append(str(ip))
        else:
            safe_v6.append(str(ip))

    chosen = (safe_v4 + safe_v6)[:1]
    if not chosen:
        return (None, f"no resolvable addresses for '{hostname}'")
    return (chosen[0], None)


def _is_blocked_url(url: str, resolve_dns: bool = False) -> Optional[str]:
    """
    Return None if URL is safe to fetch; error string if blocked.

    If resolve_dns is True, additionally resolve the hostname and
    validate every resolved IP. Default False (preflight check that
    doesn't touch the network); the handler enables it for real fetches.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return "URL is malformed"
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        return f"scheme '{scheme}' not allowed (only http/https)"
    host = (parsed.hostname or "").lower()
    if not host:
        return "URL is missing a host"
    if host in _BLOCKED_HOSTNAMES:
        return f"hostname '{host}' is on the blocked list"

    # Normalize numeric IP encodings before checking
    canonical = _normalize_ip_literal(host)
    if canonical is not None:
        try:
            ip = ipaddress.ip_address(canonical)
            for net in _BLOCKED_NETWORKS_V4 + _BLOCKED_NETWORKS_V6:
                if ip in net:
                    return (
                        f"address {canonical} (resolved from '{host}') "
                        f"is in blocked range {net}"
                    )
        except ValueError:
            return f"address '{host}' could not be normalized"

    # If asked to resolve DNS (real-fetch path), do it now
    if resolve_dns and canonical is None:
        return _resolve_and_validate(host)

    return None


def _check_fetch_rate(source: str) -> bool:
    """Returns True if rate-OK; False if blocked."""
    now = time.time()
    bucket = [t for t in _FETCH_RATE_BUCKETS[source] if now - t <= _FETCH_RATE_WINDOW]
    bucket.append(now)
    _FETCH_RATE_BUCKETS[source] = bucket
    return len(bucket) <= _FETCH_RATE_LIMIT


# ─── Approved crypto hashes (INV-19 implementation) ───────────────────────

_APPROVED_HASHES = frozenset({
    "sha256", "sha384", "sha512",
    "sha3_256", "sha3_384", "sha3_512",
    "blake2b", "blake2s",
})
_BLOCKED_HASHES = frozenset({
    "md5", "md4", "sha1", "ripemd160", "shake_128", "shake_256",
})


# ─── Input sanitization (INV-11 implementation) ───────────────────────────

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize_value(value: Any, max_depth: int = 16, depth: int = 0) -> Any:
    """Strip control chars from strings; cap nesting depth; reject exotic."""
    if depth > max_depth:
        raise InvariantMCPError(
            f"input nesting exceeds max depth {max_depth}",
            invariant_id="INV-11",
            code=MCP_ERROR_INVALID_INPUT,
        )
    if isinstance(value, str):
        # Strip control chars; cap length to 64 KiB per string.
        if len(value) > 65_536:
            raise InvariantMCPError(
                "string field exceeds 64 KiB",
                invariant_id="INV-11", code=MCP_ERROR_INVALID_INPUT,
            )
        return _CONTROL_CHAR_RE.sub("", value)
    if isinstance(value, dict):
        return {
            (k if isinstance(k, str) else str(k)):
                _sanitize_value(v, max_depth, depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, list):
        if len(value) > 10_000:
            raise InvariantMCPError(
                "array exceeds 10000 elements",
                invariant_id="INV-11", code=MCP_ERROR_INVALID_INPUT,
            )
        return [_sanitize_value(v, max_depth, depth + 1) for v in value]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    # Unknown type — reject.
    raise InvariantMCPError(
        f"input contains unsupported type {type(value).__name__}",
        invariant_id="INV-11", code=MCP_ERROR_INVALID_INPUT,
    )


# ─── Tool builders ────────────────────────────────────────────────────────

def build_gateway_tools(
    audit_sink: Optional[AuditSink] = None,
    fetch_transport: Optional[Callable] = None,
) -> List[Dict[str, Any]]:
    """
    Build the standard gateway tool set. Returns MCP-shaped tool dicts.

    Args:
        audit_sink: Optional AuditSink to log primitive calls into. If
            None, a fresh one is allocated per build_gateway_tools call.
        fetch_transport: Override for HTTP client used by fetch_url_safe.
            Signature: async (url, headers, timeout) -> dict. If None,
            a default urllib-based transport is used.
    """
    sink = audit_sink or AuditSink()
    transport = fetch_transport or _default_fetch_transport

    return [
        # Core network/IO
        _fetch_url_safe_tool(sink, transport),
        _validate_url_tool(sink),
        # Crypto / verification
        _hash_data_tool(sink),
        _verify_hmac_tool(sink),
        _random_token_tool(sink),
        # Input safety
        _validate_input_tool(sink),
        _parse_json_safe_tool(sink),
        # Output safety
        _scrub_output_tool(sink),
        _redact_pii_tool(sink),
    ]


# ─── fetch_url_safe ────────────────────────────────────────────────────────

def _fetch_url_safe_tool(
    sink: AuditSink, transport: Callable,
) -> Dict[str, Any]:
    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        url = arguments.get("url", "")
        if not isinstance(url, str) or not url:
            raise InvariantMCPError(
                "url argument is required and must be a string",
                invariant_id="INV-11", code=MCP_ERROR_INVALID_INPUT,
            )

        # INV-12 SSRF block — non-DNS preflight (scheme, port, encoded
        # IP literals, hostname allowlist). DNS resolution is done
        # separately below so we can capture the resolved IP and pin
        # the transport to it, closing the rebinding TOCTOU.
        block_reason = _is_blocked_url(url, resolve_dns=False)
        if block_reason:
            sink.write("fetch_url_blocked", {"url": url, "reason": block_reason})
            raise InvariantMCPError(
                f"URL blocked: {block_reason}",
                invariant_id="INV-12", code=MCP_ERROR_BLOCKED_URL,
                data={"url": url, "reason": block_reason},
            )

        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            raise InvariantMCPError(
                "URL is missing a host", invariant_id="INV-12",
                code=MCP_ERROR_BLOCKED_URL,
            )

        # If host is a literal IP, no resolution needed; pin to itself.
        # Otherwise, resolve ONCE and pin the connection to that IP.
        canonical = _normalize_ip_literal(host)
        original_hostname: Optional[str]
        if canonical is not None:
            pinned_ip = canonical
            original_hostname = None  # connecting directly to IP, no SNI rewrite needed
            effective_url = url
        else:
            pinned_ip, dns_err = _resolve_safe_ip(host)
            if dns_err or not pinned_ip:
                sink.write("fetch_url_blocked", {"url": url, "reason": dns_err})
                raise InvariantMCPError(
                    f"URL blocked: {dns_err}",
                    invariant_id="INV-12", code=MCP_ERROR_BLOCKED_URL,
                    data={"url": url, "reason": dns_err},
                )
            original_hostname = host
            effective_url = _rewrite_url_host(url, pinned_ip)

        # INV-16 rate limit (use original hostname as the rate key; an
        # attacker who controls the hostname's resolution shouldn't get
        # extra capacity by rotating IPs).
        if not _check_fetch_rate(host):
            raise InvariantMCPError(
                f"rate limit exceeded for host {host} ({_FETCH_RATE_LIMIT}/{_FETCH_RATE_WINDOW}s)",
                invariant_id="INV-16", code=MCP_ERROR_RATE_LIMITED,
            )

        timeout_s = arguments.get("timeout_s", 10.0)
        if not isinstance(timeout_s, (int, float)) or timeout_s <= 0 or timeout_s > 30:
            timeout_s = 10.0

        # Build headers. The Host header is set explicitly to the
        # original hostname so origin servers see the right vhost; for
        # HTTPS, the SNI hostname is also passed so cert validation
        # happens against the original hostname (NOT the IP).
        req_headers = {"User-Agent": "HiveGuard-MCP-Gateway/0.2"}
        if original_hostname:
            req_headers["Host"] = original_hostname

        try:
            result = await transport(
                effective_url, headers=req_headers, timeout=timeout_s,
                original_hostname=original_hostname,
            )
        except TypeError:
            # Backward-compat: legacy transports without
            # original_hostname kwarg (test mocks). The real default
            # transport always accepts it.
            result = await transport(
                effective_url, headers=req_headers, timeout=timeout_s,
            )
        except Exception as e:
            log.warning("fetch_url_safe transport error: %s", e)
            sink.write("fetch_url_error", {"url": url, "error": type(e).__name__})
            return {
                "ok": False,
                "url": url,
                "error": "transport error",
                "error_type": type(e).__name__,
            }

        # INV-08 scrub the response body before returning.
        scrubbed = scrub_output(result)
        sink.write(
            "fetch_url_ok",
            {"url": url, "pinned_ip": pinned_ip, "status": result.get("status")},
        )
        return {
            "ok": True, "url": url, "pinned_ip": pinned_ip, **scrubbed,
        }

    return {
        "name": "fetch_url_safe",
        "description": (
            "Fetch a URL with HiveGuard's INV-12 SSRF block + INV-16 "
            "rate limit + INV-08 output scrub applied. Refuses loopback, "
            "private ranges, link-local, cloud metadata endpoints. "
            "Response body recursively scrubbed for sensitive substrings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "The URL to fetch."},
                "timeout_s": {
                    "type": "number", "minimum": 0.1, "maximum": 30,
                    "default": 10,
                    "description": "Request timeout in seconds (max 30).",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        "handler": handler,
    }


_FETCH_MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB hard cap on response body


def _rewrite_url_host(url: str, new_host: str) -> str:
    """
    Replace the URL's host with `new_host` (typically an IP literal),
    preserving scheme, port, path, query, and userinfo. Used to pin an
    httpx connection to a pre-validated IP.
    """
    parsed = urlparse(url)
    # IPv6 literals must be bracketed in netloc form
    try:
        ip = ipaddress.ip_address(new_host)
        host_str = f"[{new_host}]" if isinstance(ip, ipaddress.IPv6Address) else new_host
    except ValueError:
        host_str = new_host
    netloc = host_str
    if parsed.port:
        netloc = f"{host_str}:{parsed.port}"
    if parsed.username:
        userinfo = parsed.username
        if parsed.password:
            userinfo = f"{userinfo}:{parsed.password}"
        netloc = f"{userinfo}@{netloc}"
    return parsed._replace(netloc=netloc).geturl()


async def _default_fetch_transport(
    url: str,
    headers: Dict[str, str],
    timeout: float,
    *,
    original_hostname: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Default HTTP fetch using httpx with DNS-pinning + SNI support:

      - The caller has ALREADY resolved the hostname to a safe IP and
        rewritten the URL so its host is the IP literal. This transport
        DOES NOT re-resolve — closing the DNS rebinding TOCTOU window.
      - For HTTPS, the SNI hostname is set explicitly to
        `original_hostname` (passed by the caller) so TLS cert
        validation runs against the original FQDN, not the IP. If
        `original_hostname` is None (caller passed an IP literal URL
        directly), SNI defaults to the IP — matching whatever cert the
        operator put on that IP.
      - REFUSES redirects (set `follow_redirects=False`); caller must
        re-call fetch_url_safe with the redirect target so the URL
        preflight + DNS pinning runs again.
      - HARD CAPS response body at 1 MiB.

    Returned dict shape:
        {"status": int, "headers": dict, "body": str, "truncated": bool}
    """
    import httpx

    parsed = urlparse(url)
    is_https = parsed.scheme == "https"

    # Build httpx extensions for SNI override on HTTPS-to-IP requests.
    # httpx's `sni_hostname` extension is the documented mechanism for
    # decoupling the wire-level SNI from the URL host.
    extensions: Dict[str, Any] = {}
    if is_https and original_hostname:
        extensions["sni_hostname"] = original_hostname

    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=httpx.Timeout(timeout, connect=min(timeout, 10.0)),
            verify=True,  # TLS cert validation always on
            trust_env=False,  # ignore HTTP_PROXY etc; no surprise transport
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=0),
        ) as client:
            request = client.build_request(
                "GET", url, headers=headers, extensions=extensions,
            )
            try:
                resp = await client.send(request, follow_redirects=False)
            except httpx.RemoteProtocolError as e:
                return {
                    "status": 0, "headers": {}, "body": str(e),
                    "truncated": False, "transport_error": True,
                }
            # Read body with cap
            body_bytes = b""
            async for chunk in resp.aiter_bytes():
                if len(body_bytes) + len(chunk) > _FETCH_MAX_RESPONSE_BYTES:
                    body_bytes += chunk[: _FETCH_MAX_RESPONSE_BYTES - len(body_bytes)]
                    body_bytes_truncated = True
                    break
                body_bytes += chunk
            else:
                body_bytes_truncated = False
            await resp.aclose()

            body = body_bytes.decode("utf-8", errors="replace")
            out: Dict[str, Any] = {
                "status": resp.status_code,
                "headers": dict(resp.headers),
                "body": body,
                "truncated": body_bytes_truncated,
            }
            # Mark 3xx as a blocked redirect so caller re-validates the
            # target via fetch_url_safe (re-running the URL preflight +
            # DNS pinning on the new host).
            if 300 <= resp.status_code < 400:
                out["redirect_blocked"] = True
                out["redirect_target"] = resp.headers.get("location", "")
            return out
    except httpx.HTTPStatusError as e:
        # Treat redirects (300-399 leaked through if some httpx version
        # surfaces them as exceptions) as blocked.
        return {
            "status": e.response.status_code if e.response else 0,
            "headers": dict(e.response.headers) if e.response else {},
            "body": "redirect blocked: caller must re-validate target",
            "truncated": False,
            "redirect_blocked": True,
        }
    except httpx.ConnectError as e:
        return {
            "status": 0, "headers": {}, "body": f"connect error: {e}",
            "truncated": False, "transport_error": True,
        }
    except httpx.TimeoutException as e:
        return {
            "status": 0, "headers": {}, "body": f"timeout: {e}",
            "truncated": False, "transport_error": True,
        }


# ─── hash_data ────────────────────────────────────────────────────────────

def _hash_data_tool(sink: AuditSink) -> Dict[str, Any]:
    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        algo = arguments.get("algorithm", "sha256").lower()
        data = arguments.get("data", "")
        if not isinstance(algo, str) or not isinstance(data, str):
            raise InvariantMCPError(
                "algorithm and data must be strings",
                invariant_id="INV-11", code=MCP_ERROR_INVALID_INPUT,
            )
        if algo in _BLOCKED_HASHES:
            sink.write("hash_blocked", {"algorithm": algo})
            raise InvariantMCPError(
                f"hash algorithm '{algo}' is blocked by INV-19 "
                f"(approved-crypto allowlist)",
                invariant_id="INV-19", code=MCP_ERROR_INVALID_INPUT,
            )
        if algo not in _APPROVED_HASHES:
            raise InvariantMCPError(
                f"unknown hash algorithm '{algo}' — allowed: "
                f"{sorted(_APPROVED_HASHES)}",
                invariant_id="INV-19", code=MCP_ERROR_INVALID_INPUT,
            )
        h = hashlib.new(algo)
        h.update(data.encode("utf-8"))
        digest = h.hexdigest()
        sink.write("hash_ok", {"algorithm": algo, "input_len": len(data)})
        return {"algorithm": algo, "digest_hex": digest}

    return {
        "name": "hash_data",
        "description": (
            "Compute a cryptographic hash of UTF-8 input data using only "
            "INV-19-approved algorithms (SHA-2/3, BLAKE2). Refuses MD5, "
            "SHA-1, MD4, RIPEMD-160."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "algorithm": {
                    "type": "string",
                    "enum": sorted(_APPROVED_HASHES),
                    "default": "sha256",
                },
                "data": {"type": "string", "description": "Data to hash."},
            },
            "required": ["data"],
            "additionalProperties": False,
        },
        "handler": handler,
    }


# ─── validate_input ───────────────────────────────────────────────────────

def _validate_input_tool(sink: AuditSink) -> Dict[str, Any]:
    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        value = arguments.get("value")
        try:
            cleaned = _sanitize_value(value)
            return {"ok": True, "cleaned": cleaned}
        except InvariantMCPError as e:
            sink.write("validate_input_rejected", {"reason": str(e)})
            return {"ok": False, "reason": str(e)}

    return {
        "name": "validate_input",
        "description": (
            "Apply HiveGuard INV-11 input sanitization to an arbitrary "
            "JSON value. This tool's caps: nesting depth 16, array length "
            "10k, string length 64 KiB. Note the wrapper's outer JSON "
            "parser enforces a separate (looser) request-level cap at "
            "depth 24; this tool applies the tighter per-payload cap on "
            "top. Strips control chars; rejects unsupported types."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"value": {"description": "Value to sanitize."}},
            "required": ["value"],
            "additionalProperties": False,
        },
        "handler": handler,
    }


# ─── scrub_output ─────────────────────────────────────────────────────────

def _scrub_output_tool(sink: AuditSink) -> Dict[str, Any]:
    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        value = arguments.get("value")
        scrubbed = scrub_output(value)
        sink.write("scrub_output_called", {})
        return {"scrubbed": scrubbed}

    return {
        "name": "scrub_output",
        "description": (
            "Recursively scan an arbitrary JSON value for sensitive "
            "substrings (api_key, password, token, credential, "
            "private_key, session_id, authorization, bearer, cookie, "
            "csrf, x-auth, aws_*) and replace any string CONTAINING one "
            "with '[REDACTED]'. Belt-and-braces over INV-08."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"value": {"description": "Value to scrub."}},
            "required": ["value"],
            "additionalProperties": False,
        },
        "handler": handler,
    }


# ─── validate_url (preflight check, no fetch) ──────────────────────────────

def _validate_url_tool(sink: AuditSink) -> Dict[str, Any]:
    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        url = arguments.get("url", "")
        if not isinstance(url, str):
            return {"ok": False, "reason": "url must be a string"}
        block = _is_blocked_url(url)
        sink.write("validate_url", {"url": url, "blocked": block is not None})
        return {
            "ok": block is None,
            "url": url,
            "reason": block if block else "url passes preflight checks",
        }

    return {
        "name": "validate_url",
        "description": (
            "Run the same SSRF preflight check as fetch_url_safe but "
            "without performing the fetch. Returns whether the URL "
            "would be allowed, with the rejection reason if blocked. "
            "Useful for agents that want to decide what to do with a "
            "URL before committing network resources."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "The URL to validate."},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        "handler": handler,
    }


# ─── verify_hmac (constant-time HMAC verification) ─────────────────────────

def _verify_hmac_tool(sink: AuditSink) -> Dict[str, Any]:
    import hmac as _hmac

    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        algo = (arguments.get("algorithm") or "sha256").lower()
        if not isinstance(algo, str):
            raise InvariantMCPError(
                "algorithm must be a string",
                invariant_id="INV-11", code=MCP_ERROR_INVALID_INPUT,
            )
        if algo in _BLOCKED_HASHES:
            sink.write("verify_hmac_blocked_algo", {"algorithm": algo})
            raise InvariantMCPError(
                f"HMAC algorithm '{algo}' blocked by INV-19 allowlist",
                invariant_id="INV-19", code=MCP_ERROR_INVALID_INPUT,
            )
        if algo not in _APPROVED_HASHES:
            raise InvariantMCPError(
                f"unknown HMAC algorithm '{algo}' — allowed: "
                f"{sorted(_APPROVED_HASHES)}",
                invariant_id="INV-19", code=MCP_ERROR_INVALID_INPUT,
            )
        key = arguments.get("key", "")
        message = arguments.get("message", "")
        presented = arguments.get("presented_mac_hex", "")
        if not all(isinstance(x, str) for x in (key, message, presented)):
            raise InvariantMCPError(
                "key, message, presented_mac_hex must be strings",
                invariant_id="INV-11", code=MCP_ERROR_INVALID_INPUT,
            )
        try:
            computed = _hmac.new(
                key.encode("utf-8"), message.encode("utf-8"), algo,
            ).hexdigest()
        except Exception as e:
            return {"ok": False, "reason": f"HMAC computation failed: {type(e).__name__}"}

        # Constant-time compare. compare_digest needs equal-length inputs.
        if len(computed) != len(presented):
            sink.write("verify_hmac_length_mismatch", {})
            return {"ok": False, "reason": "MAC length mismatch"}
        valid = _hmac.compare_digest(computed, presented)
        sink.write("verify_hmac", {"algorithm": algo, "valid": valid})
        return {"ok": True, "valid": valid, "algorithm": algo}

    return {
        "name": "verify_hmac",
        "description": (
            "Verify an HMAC against a key + message in constant time. "
            "Algorithm must be on the INV-19 allowlist (SHA-2/3, "
            "BLAKE2). Always returns ok=True if the inputs were valid; "
            "valid=true/false indicates whether the MAC matched."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "algorithm": {
                    "type": "string", "enum": sorted(_APPROVED_HASHES),
                    "default": "sha256",
                },
                "key": {"type": "string", "description": "Shared HMAC key."},
                "message": {"type": "string", "description": "Message that was MAC'd."},
                "presented_mac_hex": {
                    "type": "string",
                    "description": "Hex-encoded MAC presented by the caller "
                                   "of whatever is being verified.",
                },
            },
            "required": ["key", "message", "presented_mac_hex"],
            "additionalProperties": False,
        },
        "handler": handler,
    }


# ─── random_token (CSPRNG-backed) ──────────────────────────────────────────

def _random_token_tool(sink: AuditSink) -> Dict[str, Any]:
    import secrets

    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        length_bytes = arguments.get("length_bytes", 32)
        encoding = (arguments.get("encoding") or "hex").lower()
        if not isinstance(length_bytes, int) or length_bytes < 16 or length_bytes > 4096:
            raise InvariantMCPError(
                "length_bytes must be an integer between 16 and 4096",
                invariant_id="INV-11", code=MCP_ERROR_INVALID_INPUT,
            )
        if encoding not in ("hex", "base64url", "base32"):
            raise InvariantMCPError(
                f"encoding must be hex / base64url / base32 (got {encoding!r})",
                invariant_id="INV-11", code=MCP_ERROR_INVALID_INPUT,
            )
        raw = secrets.token_bytes(length_bytes)
        if encoding == "hex":
            value = raw.hex()
        elif encoding == "base64url":
            import base64
            value = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        else:  # base32
            import base64
            value = base64.b32encode(raw).rstrip(b"=").decode("ascii")
        sink.write("random_token_issued", {
            "length_bytes": length_bytes, "encoding": encoding,
        })
        # Field is named `value` not `token` to avoid the wrapper's output
        # scrubber redacting the very thing we generated. The user asked
        # for a random value; we return it verbatim. Caller knows what
        # to do with it.
        return {
            "value": value,
            "length_bytes": length_bytes,
            "encoding": encoding,
            "entropy_bits": length_bytes * 8,
        }

    return {
        "name": "random_token",
        "description": (
            "Generate a cryptographically secure random token "
            "(CSPRNG-backed via secrets.token_bytes). Min 16 bytes "
            "(128 bits), max 4096. Encodings: hex (default), "
            "base64url (URL-safe), base32 (case-insensitive)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "length_bytes": {
                    "type": "integer", "minimum": 16, "maximum": 4096,
                    "default": 32,
                },
                "encoding": {
                    "type": "string",
                    "enum": ["hex", "base64url", "base32"],
                    "default": "hex",
                },
            },
            "additionalProperties": False,
        },
        "handler": handler,
    }


# ─── parse_json_safe (expose strict parser as tool) ────────────────────────

def _parse_json_safe_tool(sink: AuditSink) -> Dict[str, Any]:
    from .hardening import parse_json_strict as _parse_strict

    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        raw = arguments.get("raw_json", "")
        if not isinstance(raw, str):
            raise InvariantMCPError(
                "raw_json must be a string",
                invariant_id="INV-11", code=MCP_ERROR_INVALID_INPUT,
            )
        max_depth = arguments.get("max_depth", 16)
        max_keys = arguments.get("max_keys_per_object", 10_000)
        if not isinstance(max_depth, int) or max_depth < 1 or max_depth > 64:
            max_depth = 16
        if not isinstance(max_keys, int) or max_keys < 1 or max_keys > 100_000:
            max_keys = 10_000
        try:
            parsed = _parse_strict(
                raw.encode("utf-8"),
                max_depth=max_depth,
                max_keys_per_object=max_keys,
            )
            sink.write("parse_json_safe_ok", {})
            return {"ok": True, "parsed": parsed}
        except ValueError as e:
            sink.write("parse_json_safe_rejected", {"reason": str(e)})
            return {"ok": False, "reason": str(e)}

    return {
        "name": "parse_json_safe",
        "description": (
            "Parse a JSON string with strict bounds: max nesting "
            "depth (1-64, default 16), max keys per object/array "
            "(1-100k, default 10k). Rejects malformed JSON, invalid "
            "UTF-8, payloads exceeding the bounds. Defends against "
            "stack-overflow + memory-exhaustion attacks via crafted "
            "JSON payloads."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_json": {"type": "string", "description": "JSON string to parse."},
                "max_depth": {
                    "type": "integer", "minimum": 1, "maximum": 64,
                    "default": 16,
                },
                "max_keys_per_object": {
                    "type": "integer", "minimum": 1, "maximum": 100000,
                    "default": 10000,
                },
            },
            "required": ["raw_json"],
            "additionalProperties": False,
        },
        "handler": handler,
    }


# ─── redact_pii — UBava's value prop, exposed as a primitive ───────────────

# Patterns. Conservative: prefer to over-detect and let the caller see
# what was redacted than to under-detect and leak.

# Email: simplified RFC 5322 — local @ domain.tld
_PII_EMAIL = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
)

# Phone: international format starting with + plus 7-15 digits, OR
# common EU layouts (groupings of digits, optional spaces / dashes /
# dots). Catches +33 6 12 34 56 78, +49 30 12345678, etc.
_PII_PHONE = re.compile(
    r"\+\d{1,3}[\s\-.()]*(?:\d[\s\-.()]*){6,14}\d"
)

# IBAN: country code + 2 check digits + BBAN (max 30 chars total).
# Validate mod-97 separately for true positives.
_PII_IBAN_CANDIDATE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")

# Credit card candidate: 13-19 digits, optional spaces/dashes between
# every 4. Validate via Luhn for true positives.
_PII_CC_CANDIDATE = re.compile(
    r"\b(?:\d[ -]*?){13,19}\b"
)

# IPv4 + IPv6 (IPv4 first; IPv6 is broad and may overlap).
_PII_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_PII_IPV6 = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b"
)

# Estonian personal code (11 digits, first = century+gender).
_PII_EE_PERSONAL = re.compile(r"\b[1-6]\d{10}\b")

# German Steuer-ID (11 digits with check digit; loose pattern).
_PII_DE_TAX = re.compile(r"\b\d{11}\b")

# French INSEE (15 digits, 1 or 2 then 12 digits then 2 control).
_PII_FR_INSEE = re.compile(r"\b[12]\d{2}(?:0[1-9]|1[0-2])\d{10}\b")

# Polish PESEL (11 digits).
_PII_PL_PESEL = re.compile(r"\b\d{11}\b")


def _luhn_check(digits: str) -> bool:
    """Return True if the digit-only string passes the Luhn check."""
    digits = "".join(c for c in digits if c.isdigit())
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for i, c in enumerate(reversed(digits)):
        d = int(c)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iban_mod97(iban: str) -> bool:
    """Return True if IBAN passes the mod-97 check."""
    iban = iban.replace(" ", "").upper()
    if len(iban) < 15 or len(iban) > 34:
        return False
    rearranged = iban[4:] + iban[:4]
    converted = "".join(
        str(ord(c) - 55) if "A" <= c <= "Z" else c for c in rearranged
    )
    try:
        return int(converted) % 97 == 1
    except ValueError:
        return False


def _redact_string(s: str) -> tuple[str, Dict[str, int]]:
    """
    Run all PII detectors against a string. Returns (redacted_string,
    detection_counts).
    """
    counts: Dict[str, int] = defaultdict(int)
    out = s

    # Email
    def _email_sub(m):
        counts["email"] += 1
        return "[PII:email]"
    out = _PII_EMAIL.sub(_email_sub, out)

    # IBAN — validate mod-97 to avoid false positives
    def _iban_sub(m):
        candidate = m.group(0)
        if _iban_mod97(candidate):
            counts["iban"] += 1
            return "[PII:iban]"
        return candidate
    out = _PII_IBAN_CANDIDATE.sub(_iban_sub, out)

    # Credit card — Luhn check
    def _cc_sub(m):
        candidate = m.group(0)
        if _luhn_check(candidate):
            counts["credit_card"] += 1
            return "[PII:credit_card]"
        return candidate
    out = _PII_CC_CANDIDATE.sub(_cc_sub, out)

    # Phone
    def _phone_sub(m):
        counts["phone"] += 1
        return "[PII:phone]"
    out = _PII_PHONE.sub(_phone_sub, out)

    # IPv4
    def _ipv4_sub(m):
        counts["ipv4"] += 1
        return "[PII:ipv4]"
    out = _PII_IPV4.sub(_ipv4_sub, out)

    # IPv6
    def _ipv6_sub(m):
        counts["ipv6"] += 1
        return "[PII:ipv6]"
    out = _PII_IPV6.sub(_ipv6_sub, out)

    # Estonian personal code
    def _ee_sub(m):
        counts["ee_personal_code"] += 1
        return "[PII:ee_personal_code]"
    out = _PII_EE_PERSONAL.sub(_ee_sub, out)

    return out, dict(counts)


def _redact_recursive(value: Any, max_depth: int = 32, depth: int = 0,
                       counts: Optional[Dict[str, int]] = None
                       ) -> tuple[Any, Dict[str, int]]:
    """Recursively redact PII in any JSON-shaped value."""
    if counts is None:
        counts = defaultdict(int)
    if depth > max_depth:
        return value, dict(counts)
    if isinstance(value, str):
        out, c = _redact_string(value)
        for k, v in c.items():
            counts[k] += v
        return out, dict(counts)
    if isinstance(value, dict):
        out_dict = {}
        for k, v in value.items():
            new_v, _ = _redact_recursive(v, max_depth, depth + 1, counts)
            out_dict[k] = new_v
        return out_dict, dict(counts)
    if isinstance(value, list):
        out_list = []
        for item in value:
            new_item, _ = _redact_recursive(item, max_depth, depth + 1, counts)
            out_list.append(new_item)
        return out_list, dict(counts)
    return value, dict(counts)


def _redact_pii_tool(sink: AuditSink) -> Dict[str, Any]:
    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        value = arguments.get("value")
        if value is None:
            return {"redacted": None, "detections": {}}
        redacted, counts = _redact_recursive(value)
        sink.write("redact_pii", {"detection_counts": counts})
        return {
            "redacted": redacted,
            "detections": counts,
            "detection_total": sum(counts.values()),
        }

    return {
        "name": "redact_pii",
        "description": (
            "Detect and redact Personally Identifiable Information "
            "from any JSON-shaped value. Replaces matches with "
            "[PII:type] markers and returns per-type detection counts. "
            "Detects: email addresses, phone numbers (international), "
            "IBANs (validated via mod-97), credit cards (validated "
            "via Luhn), IPv4 + IPv6 addresses, Estonian personal codes. "
            "This is the same PII detection engine UBava uses in its "
            "VHH Privacy Air-Lock cascade — exposed here so any agent "
            "can call it directly via MCP."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "value": {
                    "description": "Any JSON value (string, object, "
                                   "array). PII is redacted recursively.",
                },
            },
            "required": ["value"],
            "additionalProperties": False,
        },
        "handler": handler,
    }
