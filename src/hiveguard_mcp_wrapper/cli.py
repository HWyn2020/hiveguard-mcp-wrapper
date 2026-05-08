"""
hiveguard-mcp-serve — CLI entry point.

Usage:

    # Mode A — wrap a HiveGuard agent
    hiveguard-mcp-serve \\
        --agent my_package.agents:MyAgent \\
        --port 7301

    # Mode B — pure security gateway (no agent required)
    hiveguard-mcp-serve \\
        --gateway-only \\
        --port 7301

    # Both modes on the same server
    hiveguard-mcp-serve \\
        --agent my_package.agents:MyAgent \\
        --with-gateway \\
        --port 7301

Environment:
    HIVEGUARD_MCP_TOKEN              required if --bind is non-loopback
    HIVEGUARD_MCP_MAX_BODY_BYTES     override max request body
    HIVEGUARD_MCP_TOOL_TIMEOUT_S     override per-tool timeout
"""

from __future__ import annotations
import argparse
import importlib
import logging
import sys
from typing import Any

from . import __version__
from .server import HiveGuardMCPServer
from .gateway import build_gateway_tools

log = logging.getLogger("hiveguard_mcp_wrapper.cli")


def _parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="hiveguard-mcp-serve",
        description="Expose a HiveGuard BaseAgent (or run as a security "
                    "gateway) over the Model Context Protocol.",
    )
    p.add_argument(
        "--agent",
        help="Module path to agent: 'my_package.agents:MyAgent'. "
             "Required unless --gateway-only.",
    )
    p.add_argument(
        "--agent-args", default="{}",
        help='JSON dict of constructor kwargs for the agent. '
             'Example: \'{"agent_id": "my-agent", "port": 3201}\'',
    )
    p.add_argument(
        "--gateway-only", action="store_true",
        help="Skip agent loading; expose only the gateway primitives "
             "(fetch_url_safe, hash_data, validate_input, scrub_output).",
    )
    p.add_argument(
        "--with-gateway", action="store_true",
        help="Add gateway primitives alongside the wrapped agent's "
             "tools (default for Mode A).",
    )
    p.add_argument(
        "--bind", default="127.0.0.1",
        help="Bind address (default 127.0.0.1 = loopback only). "
             "Non-loopback REQUIRES HIVEGUARD_MCP_TOKEN env var.",
    )
    p.add_argument(
        "--port", type=int, default=7301,
        help="Listen port (default 7301).",
    )
    p.add_argument(
        "--name", default=None,
        help="Server name surfaced in MCP capability negotiation.",
    )
    p.add_argument(
        "--require-token", action="store_true",
        help="Force bearer-token auth regardless of bind address.",
    )
    p.add_argument(
        "--log-level", default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Log verbosity (default INFO).",
    )
    p.add_argument(
        "--version", action="version",
        version=f"hiveguard-mcp-serve {__version__}",
    )
    return p.parse_args(argv)


def _load_agent(spec: str, ctor_args_json: str) -> Any:
    """Load 'pkg.module:ClassName' and instantiate with kwargs."""
    import json
    if ":" not in spec:
        raise ValueError(
            f"--agent must be 'module.path:ClassName' (got {spec!r})"
        )
    module_path, class_name = spec.split(":", 1)
    try:
        module = importlib.import_module(module_path)
    except ImportError as e:
        raise SystemExit(f"Cannot import module {module_path!r}: {e}")
    cls = getattr(module, class_name, None)
    if cls is None:
        raise SystemExit(
            f"Module {module_path!r} has no attribute {class_name!r}"
        )
    try:
        kwargs = json.loads(ctor_args_json)
    except json.JSONDecodeError as e:
        raise SystemExit(f"--agent-args is not valid JSON: {e}")
    if not isinstance(kwargs, dict):
        raise SystemExit("--agent-args must be a JSON object")
    return cls(**kwargs)


def main(argv=None) -> int:
    args = _parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
    )

    if not args.gateway_only and not args.agent:
        log.error(
            "Either --agent must be set or --gateway-only must be passed."
        )
        return 2

    agent = None
    if args.agent and not args.gateway_only:
        log.info("Loading agent: %s", args.agent)
        agent = _load_agent(args.agent, args.agent_args)

    gateway_tools = None
    if args.gateway_only or args.with_gateway:
        log.info("Building gateway primitive tool set")
        gateway_tools = build_gateway_tools()

    require_token = True if args.require_token else None  # auto otherwise

    server = HiveGuardMCPServer(
        agent=agent,
        name=args.name,
        require_token=require_token,
        gateway_tools=gateway_tools,
    )

    log.info(
        "HiveGuard MCP server: name=%s tools=%d bind=%s:%d",
        server.name, len(server.tools), args.bind, args.port,
    )

    # NOTE: the actual transport is left to a follow-up commit. For now
    # the server.handle_request() function can be called directly by
    # tests OR an HTTP/stdio adapter that the operator wires up. A
    # minimal HTTP transport is in transport_http.py (separate file —
    # so transport bugs don't compromise the security pipeline).

    try:
        from .transport_http import serve_http
        serve_http(server, host=args.bind, port=args.port)
    except ImportError:
        log.error(
            "transport_http not available — install with [http] extra: "
            "`pip install hiveguard-mcp-wrapper[http]`"
        )
        return 1
    except KeyboardInterrupt:
        log.info("Shutting down")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
