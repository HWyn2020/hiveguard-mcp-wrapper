"""
HiveGuardMCPServer — wrap any HiveGuard BaseAgent subclass as an MCP server.

Hardened build. All security policy lives in hardening.py; this file
wires it into the request/response pipeline.

Two operational modes:

  Mode A (default) — Wrap a HiveGuard BaseAgent subclass. Methods marked
                     with @expose_as_mcp_tool become MCP tools. Default
                     tools (health, lifecycle, audit, invariants) always
                     exposed.
  Mode B (gateway) — Expose security-primitive tools for non-HG agents.
                     fetch_url_safe, get_credential_scoped,
                     execute_command_sandboxed, etc. Apply HiveGuard
                     invariants on egress regardless of caller.

Either mode can run alone or both can run on the same server (default).
"""

from __future__ import annotations
import asyncio
import inspect
import logging
import time
from typing import Any, Callable, Dict, Iterable, List, Optional

from .decorator import is_mcp_exposed, get_mcp_metadata
from .default_tools import build_default_tools
from .error_mapping import (
    invariant_to_mcp_error,
    lifecycle_to_mcp_error,
    generic_to_mcp_error,
    InvariantMCPError,
    MCP_ERROR_TOOL_NOT_FOUND,
    MCP_ERROR_INVALID_INPUT,
    MCP_ERROR_AGENT_NOT_AVAILABLE,
)
from .hardening import (
    AuditSink,
    AuthFailureLimiter,
    ConcurrencyLimiter,
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_TOOL_CALL_TIMEOUT_S,
    call_with_timeout,
    enforce_max_body_size,
    env_int,
    env_float,
    parse_json_strict,
    scrub_output,
    secure_token_compare,
    validate_headers,
)

# Defensive import of HiveGuard.
try:
    from framework.security.enforcement import InvariantViolation  # type: ignore
except ImportError:  # pragma: no cover
    class InvariantViolation(Exception):  # type: ignore[no-redef]
        invariant_id: Optional[str] = None

log = logging.getLogger("hiveguard_mcp_wrapper")

LIFECYCLE_BLOCKED_STATES = frozenset({
    "FROZEN", "DECOMMISSIONED", "ESCALATED",
})


class HiveGuardMCPServer:
    """
    Hardened MCP server wrapping a HiveGuard BaseAgent.

    Args:
        agent: BaseAgent subclass instance (Mode A). Pass None to run as
            pure gateway (Mode B only — caller must add gateway tools).
        expose: Optional list of method names to expose as MCP tools in
            addition to those marked with @expose_as_mcp_tool.
        name: Server name surfaced in MCP capability negotiation.
        require_token: If True, require Bearer auth on every call. If
            None (default), auto-enabled when binding to non-loopback.
        gateway_tools: Optional list of gateway tool definitions (from
            gateway.py) to expose. Enables Mode B.
        max_body_bytes: Max request body size. Defaults from env.
        tool_timeout_s: Max wall-clock per tool call. Defaults from env.
        max_concurrent_per_token: In-flight cap per identity. From env.

    Attributes:
        tools (List[Dict]): Registered MCP tool definitions.
        audit (AuditSink): The wrapper's own audit sink (separate from
            agent's).
        auth_limiter (AuthFailureLimiter): Rate-limits failed auth.
        concurrency (ConcurrencyLimiter): Caps in-flight per identity.
    """

    def __init__(
        self,
        agent: Optional[Any] = None,
        expose: Optional[Iterable[str]] = None,
        name: Optional[str] = None,
        require_token: Optional[bool] = None,
        gateway_tools: Optional[List[Dict[str, Any]]] = None,
        max_body_bytes: Optional[int] = None,
        tool_timeout_s: Optional[float] = None,
        max_concurrent_per_token: Optional[int] = None,
    ):
        if agent is None and not gateway_tools:
            raise ValueError(
                "Either `agent` (Mode A) or `gateway_tools` (Mode B) "
                "must be provided. Both is fine."
            )
        self.agent = agent
        self.name = name or (
            getattr(agent, "agent_id", None) or "hiveguard-gateway"
        )
        self._explicit_expose = list(expose) if expose else []
        self._require_token_explicit = require_token
        self._gateway_tools = list(gateway_tools or [])

        self.max_body_bytes = max_body_bytes or env_int(
            "HIVEGUARD_MCP_MAX_BODY_BYTES", DEFAULT_MAX_BODY_BYTES,
        )
        self.tool_timeout_s = tool_timeout_s or env_float(
            "HIVEGUARD_MCP_TOOL_TIMEOUT_S", DEFAULT_TOOL_CALL_TIMEOUT_S,
        )
        self.max_concurrent_per_token = (
            max_concurrent_per_token
            or env_int("HIVEGUARD_MCP_MAX_CONCURRENT_PER_TOKEN", 8)
        )

        self.audit = AuditSink()
        self.auth_limiter = AuthFailureLimiter()
        self.concurrency = ConcurrencyLimiter(
            per_identity=self.max_concurrent_per_token,
        )

        self.tools: List[Dict[str, Any]] = []
        self._tools_by_name: Dict[str, Dict[str, Any]] = {}
        self._build_tools()

        self._stop_event: Optional[asyncio.Event] = None

    # ─── Tool discovery + registration ──────────────────────────────────

    def _build_tools(self) -> None:
        """Populate self.tools from default tools + agent + gateway."""
        # Default tools (Mode A only — they read agent state).
        if self.agent is not None:
            self.tools.extend(build_default_tools(self.agent))

        # Agent methods marked via @expose_as_mcp_tool.
        if self.agent is not None:
            for name, method in inspect.getmembers(
                self.agent, inspect.ismethod
            ):
                fn = getattr(method, "__func__", method)
                if is_mcp_exposed(fn):
                    self.tools.append(
                        self._build_tool_from_method(name, method)
                    )

        # Methods named in expose=[...] (additive to decorator-only set).
        if self.agent is not None:
            for method_name in self._explicit_expose:
                method = getattr(self.agent, method_name, None)
                if method is None or not callable(method):
                    log.warning(
                        "Method %s not on agent — skipping.", method_name,
                    )
                    continue
                if any(t["name"] == method_name for t in self.tools):
                    continue
                self.tools.append(
                    self._build_tool_from_method(method_name, method)
                )

        # Gateway tools (Mode B).
        for gw_tool in self._gateway_tools:
            self.tools.append(gw_tool)

        # Build name index. Reject duplicates.
        for t in self.tools:
            if t["name"] in self._tools_by_name:
                raise ValueError(
                    f"Duplicate tool name: {t['name']}"
                )
            self._tools_by_name[t["name"]] = t

        log.info(
            "Wrapper initialized: %d tools registered (agent=%s, "
            "gateway=%d)",
            len(self.tools),
            getattr(self.agent, "agent_id", "none"),
            len(self._gateway_tools),
        )

    def _build_tool_from_method(
        self, method_name: str, method: Callable,
    ) -> Dict[str, Any]:
        """Convert a bound agent method into an MCP tool dict."""
        fn = getattr(method, "__func__", method)
        meta = get_mcp_metadata(fn)
        tool_name = meta.get("name") or method_name
        description = (
            meta.get("description")
            or (method.__doc__.strip().split("\n", 1)[0]
                if method.__doc__ else "")
            or f"Wrapped agent method: {method_name}"
        )
        if meta.get("schema_override"):
            input_schema = meta["schema_override"]
        else:
            input_schema = self._derive_schema(method)

        async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
            return await self._invoke_agent_method(
                method_name, method, arguments,
            )

        return {
            "name": tool_name,
            "description": description,
            "inputSchema": input_schema,
            "handler": handler,
        }

    @staticmethod
    def _derive_schema(method: Callable) -> Dict[str, Any]:
        """JSON schema from method type hints."""
        sig = inspect.signature(method)
        properties: Dict[str, Any] = {}
        required: List[str] = []
        type_map = {
            str: "string", int: "integer", float: "number",
            bool: "boolean", list: "array", dict: "object",
        }
        for param_name, param in sig.parameters.items():
            if param_name in ("self", "cls"):
                continue
            json_type = type_map.get(param.annotation)
            properties[param_name] = (
                {"type": json_type, "description": f"Parameter: {param_name}"}
                if json_type
                else {"description": f"Parameter: {param_name}"}
            )
            if param.default is inspect.Parameter.empty:
                required.append(param_name)
        return {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        }

    # ─── Request pipeline ───────────────────────────────────────────────

    async def handle_request(
        self,
        body: bytes,
        headers: Dict[str, str],
        source_id: str = "anon",
    ) -> Dict[str, Any]:
        """
        Single-entry request handler. Applies the full hardening pipeline
        before routing to a tool.

        This is the function the HTTP transport (or stdio adapter) calls
        for every inbound MCP request. It does:

          1. Header validation (smuggling defense)
          2. Body-size cap (memory exhaustion defense)
          3. Auth check (with rate-limited failures)
          4. JSON parsing with depth/size cap
          5. Tool name lookup
          6. Concurrency limit acquire
          7. Tool invocation with timeout
          8. Output scrubbing (belt-and-braces over INV-08)
          9. Concurrency limit release
         10. Audit log entry
        """
        # 1. Headers
        hdr_err = validate_headers(headers)
        if hdr_err:
            self.audit.write("header_rejected", {"source": source_id, "reason": hdr_err})
            return self._error_response(MCP_ERROR_INVALID_INPUT, f"invalid headers: {hdr_err}")

        # 2. Body size
        try:
            enforce_max_body_size(body, self.max_body_bytes)
        except ValueError as e:
            self.audit.write("body_oversize", {"source": source_id, "reason": str(e)})
            return self._error_response(MCP_ERROR_INVALID_INPUT, str(e))

        # 3. Auth
        require_token = self._require_token_explicit
        if require_token is None:
            # Caller didn't override; assume non-loopback transport
            # always requires token. For loopback, transport layer
            # passes require_token=False explicitly.
            require_token = True
        if require_token:
            auth_err = self._check_auth(headers, source_id)
            if auth_err:
                return self._error_response(auth_err["code"], auth_err["message"])

        # 4. Parse JSON. The outer cap (max_keys_per_object) is a
        # request-level DoS guard — set generously high so per-tool
        # input validation (validate_input, etc.) stays the binding
        # cap for tool-payload size. Outer 100k = ~MBs of JSON, well
        # below the body-size cap above.
        try:
            payload = parse_json_strict(
                body, max_depth=24, max_keys_per_object=100_000,
            )
        except ValueError as e:
            self.audit.write("malformed_json", {"source": source_id, "reason": str(e)})
            return self._error_response(MCP_ERROR_INVALID_INPUT, str(e))

        if not isinstance(payload, dict):
            return self._error_response(MCP_ERROR_INVALID_INPUT, "JSON-RPC payload must be an object")

        method = payload.get("method", "")
        request_id = payload.get("id")
        params = payload.get("params", {}) or {}

        # MCP protocol: dispatch on method name.
        if method == "tools/list":
            return self._jsonrpc_result(request_id, self._list_tools_response())
        if method == "initialize":
            return self._jsonrpc_result(request_id, self._initialize_response())
        if method != "tools/call":
            return self._error_response(
                MCP_ERROR_TOOL_NOT_FOUND,
                f"unsupported MCP method: {method}",
                request_id=request_id,
            )

        # tools/call routing
        tool_name = params.get("name")
        arguments = params.get("arguments", {}) or {}
        if not tool_name or tool_name not in self._tools_by_name:
            # Audit unknown-tool attempts — operators want to see
            # tool-name probing (attackers enumerating admin-shaped
            # names like set_lifecycle_state, shutdown, etc.).
            self.audit.write(
                "unknown_tool_attempt",
                {"source": source_id, "tool": str(tool_name)[:120]},
            )
            return self._error_response(
                MCP_ERROR_TOOL_NOT_FOUND,
                f"unknown tool: {tool_name!r}",
                request_id=request_id,
            )

        tool = self._tools_by_name[tool_name]

        # 6. Concurrency
        if not await self.concurrency.acquire(source_id):
            self.audit.write("concurrency_limit", {"source": source_id, "tool": tool_name})
            return self._error_response(
                MCP_ERROR_INVALID_INPUT,
                f"concurrent in-flight limit reached for source",
                request_id=request_id,
            )

        try:
            # 7. Invoke with timeout
            try:
                raw_result = await call_with_timeout(
                    tool["handler"](arguments),
                    timeout_s=self.tool_timeout_s,
                )
            except asyncio.TimeoutError:
                self.audit.write("tool_timeout", {"source": source_id, "tool": tool_name})
                return self._error_response(
                    MCP_ERROR_INVALID_INPUT,
                    f"tool '{tool_name}' exceeded {self.tool_timeout_s}s timeout",
                    request_id=request_id,
                )
            except InvariantMCPError as e:
                self.audit.write(
                    "invariant_blocked",
                    {
                        "source": source_id, "tool": tool_name,
                        "invariant_id": e.invariant_id, "code": e.code,
                    },
                )
                return self._error_response(
                    e.code, str(e), request_id=request_id, data=e.data,
                )
            except InvariantViolation as e:
                err = invariant_to_mcp_error(e)
                self.audit.write(
                    "invariant_blocked",
                    {
                        "source": source_id, "tool": tool_name,
                        "invariant_id": err["data"].get("invariant_id"),
                    },
                )
                return self._error_response(
                    err["code"], err["message"],
                    request_id=request_id, data=err["data"],
                )
            except Exception as e:
                err = generic_to_mcp_error(e)
                log.exception("Tool handler raised: tool=%s", tool_name)
                self.audit.write(
                    "tool_internal_error",
                    {"source": source_id, "tool": tool_name, "type": type(e).__name__},
                )
                return self._error_response(
                    err["code"], err["message"], request_id=request_id,
                )

            # 8. Output scrub
            scrubbed = scrub_output(raw_result)
            self.audit.write(
                "tool_call_ok",
                {"source": source_id, "tool": tool_name},
            )
            return self._jsonrpc_result(
                request_id, self._wrap_call_tool_result(scrubbed),
            )
        finally:
            await self.concurrency.release(source_id)

    async def _invoke_agent_method(
        self, method_name: str, method: Callable, arguments: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Run an agent method with lifecycle gate. Wrapped per-call."""
        state = self._current_lifecycle_state()
        if state in LIFECYCLE_BLOCKED_STATES:
            err = lifecycle_to_mcp_error(state)
            raise InvariantMCPError(
                err["message"], code=err["code"], data=err["data"],
            )
        try:
            if asyncio.iscoroutinefunction(method):
                result = await method(**arguments)
            else:
                result = method(**arguments)
        except InvariantViolation as e:
            err = invariant_to_mcp_error(e)
            raise InvariantMCPError(
                err["message"],
                invariant_id=err["data"].get("invariant_id"),
                code=err["code"],
                data=err["data"],
            )
        return self._normalize_result(result)

    @staticmethod
    def _normalize_result(result: Any) -> Dict[str, Any]:
        if isinstance(result, dict):
            return result
        if isinstance(result, (str, int, float, bool, list)):
            return {"result": result}
        if result is None:
            return {"result": None}
        return {"result": str(result)}

    def _current_lifecycle_state(self) -> str:
        if self.agent is None:
            return "GATEWAY"  # No agent → no lifecycle. Always available.
        state = (
            getattr(self.agent, "lifecycle_state", None)
            or getattr(self.agent, "state", None)
        )
        if state is None:
            return "UNKNOWN"
        return getattr(state, "name", str(state))

    # ─── Auth ────────────────────────────────────────────────────────────

    def _check_auth(
        self, headers: Dict[str, str], source_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Returns None on success, error dict on failure."""
        import os
        if self.auth_limiter.is_blocked(source_id):
            return {
                "code": MCP_ERROR_AGENT_NOT_AVAILABLE,
                "message": "auth temporarily blocked due to repeated failures",
            }
        expected = os.environ.get("HIVEGUARD_MCP_TOKEN", "")
        header = headers.get("authorization") or headers.get("Authorization") or ""
        if not header.startswith("Bearer "):
            self.auth_limiter.record_failure(source_id)
            self.audit.write("auth_missing_header", {"source": source_id})
            return {"code": -31200, "message": "missing or non-Bearer authorization header"}
        token = header[len("Bearer "):].strip()
        if not secure_token_compare(token, expected):
            self.auth_limiter.record_failure(source_id)
            self.audit.write("auth_failed", {"source": source_id})
            return {"code": -31200, "message": "invalid bearer token"}
        self.auth_limiter.record_success(source_id)
        return None

    # ─── MCP protocol response helpers ──────────────────────────────────

    def _list_tools_response(self) -> Dict[str, Any]:
        """tools/list returns the tool catalog (without handlers)."""
        return {
            "tools": [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "inputSchema": t["inputSchema"],
                }
                for t in self.tools
            ],
        }

    @staticmethod
    def _wrap_call_tool_result(scrubbed: Any) -> Dict[str, Any]:
        """
        Wrap a tool's structured payload into an MCP-spec CallToolResult.

        MCP spec (`mcp.types.CallToolResult`) REQUIRES a `content` array;
        `structuredContent` is the typed authoritative payload that
        modern clients prefer. We provide both:
          - content[0]: a TextContent with JSON-serialized payload (so
            string-only clients still see the data)
          - structuredContent: the full structured dict for typed clients
          - isError: False (tool-internal errors are JSON-RPC errors;
            see test_conformance_call_tool_error_is_isError_true)
        """
        import json as _json
        try:
            text = _json.dumps(scrubbed, default=str, ensure_ascii=False)
        except Exception:
            text = str(scrubbed)
        # structuredContent must be an object (dict). Wrap scalars/lists.
        if isinstance(scrubbed, dict):
            structured = scrubbed
        else:
            structured = {"value": scrubbed}
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": structured,
            "isError": False,
        }

    def _initialize_response(self) -> Dict[str, Any]:
        """initialize handshake — declare wrapper capabilities."""
        return {
            "protocolVersion": "2024-11-05",
            "serverInfo": {
                "name": self.name,
                "version": "0.1.0",
                "vendor": "UBava OÜ",
            },
            "capabilities": {
                "tools": {"listChanged": False},
                "logging": {},
            },
        }

    @staticmethod
    def _jsonrpc_result(request_id: Any, result: Any) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    @staticmethod
    def _error_response(
        code: int,
        message: str,
        request_id: Any = None,
        data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        err: Dict[str, Any] = {"code": code, "message": message}
        if data:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": request_id, "error": err}

    # ─── Stats / introspection (operator) ───────────────────────────────

    def stats(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "tools": len(self.tools),
            "audit_entries": len(self.audit),
            "auth": self.auth_limiter.stats(),
            "concurrency": self.concurrency.stats(),
            "lifecycle_state": self._current_lifecycle_state(),
        }
