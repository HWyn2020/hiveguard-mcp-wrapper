"""
HTTP transport for HiveGuardMCPServer.

Minimal Starlette/uvicorn-based server that:

  - Routes POST /mcp → HiveGuardMCPServer.handle_request
  - Captures source IP for the AuthFailureLimiter
  - Enforces method allowlist (POST only)
  - Caps body size at the transport layer (defense in depth — server.py
    also enforces, this is belt-and-braces)
  - Connection cap via uvicorn's `limit_concurrency` knob
  - Returns JSON-RPC 2.0 wrapped responses

This file is intentionally thin. All security policy lives in
hardening.py + server.py. If the transport breaks, the security
pipeline above it still runs every check on every request.
"""

from __future__ import annotations
import json
import logging
from typing import Any

try:
    import uvicorn  # type: ignore
    from starlette.applications import Starlette  # type: ignore
    from starlette.requests import Request  # type: ignore
    from starlette.responses import JSONResponse, Response  # type: ignore
    from starlette.routing import Route  # type: ignore
    _HTTP_AVAILABLE = True
except ImportError:  # pragma: no cover
    _HTTP_AVAILABLE = False

from .server import HiveGuardMCPServer

log = logging.getLogger("hiveguard_mcp_wrapper.transport_http")

# Hard cap on the transport-layer body size (in bytes). Server.py
# enforces another cap; this one is the outermost guard so we never
# even READ a payload larger than this.
TRANSPORT_MAX_BODY = 4 * 1024 * 1024  # 4 MiB
TRANSPORT_MAX_CONCURRENCY = 256


def serve_http(
    server: HiveGuardMCPServer,
    host: str = "127.0.0.1",
    port: int = 7301,
) -> None:
    """Start the HTTP transport. Blocks until SIGINT/SIGTERM."""
    if not _HTTP_AVAILABLE:
        raise ImportError(
            "uvicorn + starlette required for HTTP transport. Install with "
            "`pip install uvicorn starlette` or "
            "`pip install hiveguard-mcp-wrapper[http]`."
        )

    async def mcp_handler(request: Request) -> Response:
        # Method allowlist
        if request.method != "POST":
            return JSONResponse(
                {"error": "method not allowed"}, status_code=405,
            )

        # Read body with hard cap (transport-layer guard)
        body = b""
        try:
            async for chunk in request.stream():
                body += chunk
                if len(body) > TRANSPORT_MAX_BODY:
                    return JSONResponse(
                        {"error": "request body too large"},
                        status_code=413,
                    )
        except Exception as e:  # pragma: no cover
            log.warning("Transport read error: %s", e)
            return JSONResponse(
                {"error": "transport read failed"}, status_code=400,
            )

        # Source identifier for rate limiting
        source_id = (
            request.client.host if request.client else "unknown"
        )

        # Headers as a plain dict — server.py does its own validation
        headers = {k.lower(): v for k, v in request.headers.items()}

        # Route through the hardened pipeline
        result = await server.handle_request(
            body=body, headers=headers, source_id=source_id,
        )

        status_code = 200 if "result" in result else 200  # JSON-RPC errors are still HTTP 200
        return JSONResponse(result, status_code=status_code)

    async def health(request: Request) -> Response:
        return JSONResponse({"status": "ok", "name": server.name})

    app = Starlette(routes=[
        Route("/mcp", mcp_handler, methods=["POST"]),
        Route("/health", health, methods=["GET"]),
    ])

    log.info(
        "Starting HTTP transport on %s:%d (max body %d, "
        "max concurrency %d)",
        host, port, TRANSPORT_MAX_BODY, TRANSPORT_MAX_CONCURRENCY,
    )
    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="warning",  # uvicorn's own log; ours is separate
        limit_concurrency=TRANSPORT_MAX_CONCURRENCY,
        timeout_keep_alive=5,
    )
