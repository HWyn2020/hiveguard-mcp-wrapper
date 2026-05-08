"""
Map HiveGuard enforcement violations + lifecycle errors to MCP error
responses.

The promise: when a tool call is blocked by a HiveGuard invariant, the
MCP client (e.g. OpenClaw) receives a STRUCTURED ERROR identifying which
invariant fired — not a silent failure, not a generic 500.

Usage from the server:

    try:
        result = await call_tool(...)
    except InvariantViolation as e:
        return invariant_to_mcp_error(e)
    except Exception as e:
        return generic_to_mcp_error(e)

If hiveguard-security-core's InvariantViolation type changes, only this
file needs updating.
"""

from __future__ import annotations
from typing import Any, Dict, Optional

# Defensive import — hiveguard-security-core may not be installed during
# wrapper-package unit tests. Fall back to a stand-in.
try:
    from framework.security.enforcement import InvariantViolation
except ImportError:  # pragma: no cover
    class InvariantViolation(Exception):  # type: ignore[no-redef]
        """Fallback type when hiveguard-security-core is not installed."""
        invariant_id: Optional[str] = None


# MCP error codes follow JSON-RPC 2.0 conventions for the protocol layer
# (-32600 to -32700 reserved). Tool-level errors live above -31999.
MCP_ERROR_INVARIANT_BLOCKED = -31000   # HiveGuard enforcement triggered
MCP_ERROR_AGENT_NOT_AVAILABLE = -31001 # Lifecycle gate (FROZEN, DECOMMISSIONED)
MCP_ERROR_RATE_LIMITED = -31002        # Specific subclass of invariant-blocked
MCP_ERROR_INVALID_INPUT = -31003       # INV-11 sanitization rejected input
MCP_ERROR_BLOCKED_URL = -31004         # INV-12 SSRF block
MCP_ERROR_TOOL_NOT_FOUND = -31100
MCP_ERROR_INTERNAL = -31999            # Catch-all wrapper bug


class InvariantMCPError(Exception):
    """
    Raised by the wrapper when an underlying HiveGuard invariant blocks
    a tool call. Carries the invariant ID + structured detail so the MCP
    response is informative without leaking sensitive context.
    """

    def __init__(
        self,
        message: str,
        invariant_id: Optional[str] = None,
        code: int = MCP_ERROR_INVARIANT_BLOCKED,
        data: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.invariant_id = invariant_id
        self.code = code
        self.data = data or {}


def invariant_to_mcp_error(exc: InvariantViolation) -> Dict[str, Any]:
    """
    Convert a HiveGuard InvariantViolation to a JSON-RPC error payload.

    The shape matches MCP's expected error response so the client sees:
        {
            "code": -31000,
            "message": "HiveGuard invariant INV-12 blocked this call",
            "data": {
                "invariant_id": "INV-12",
                "category": "egress-control",
                "details": "URL https://169.254.169.254 matches blocked range"
            }
        }
    """
    inv_id = getattr(exc, "invariant_id", None) or "unknown"
    code = _code_for_invariant(inv_id)
    return {
        "code": code,
        "message": f"HiveGuard invariant {inv_id} blocked this call",
        "data": {
            "invariant_id": inv_id,
            "category": _category_for_invariant(inv_id),
            "details": str(exc),
        },
    }


def lifecycle_to_mcp_error(state_name: str) -> Dict[str, Any]:
    """
    Convert a lifecycle gate failure to a JSON-RPC error payload.
    Used when the wrapped agent is in a state that doesn't accept tasks
    (FROZEN, DECOMMISSIONED, ESCALATED).
    """
    return {
        "code": MCP_ERROR_AGENT_NOT_AVAILABLE,
        "message": f"Agent is in lifecycle state '{state_name}' — tool calls "
                   "are not accepted in this state.",
        "data": {
            "lifecycle_state": state_name,
            "retryable": state_name in ("HIBERNATING", "PAUSED"),
        },
    }


def generic_to_mcp_error(exc: Exception) -> Dict[str, Any]:
    """
    Catch-all for unexpected exceptions inside the wrapper. Returns a
    structured error WITHOUT leaking the exception's full message — the
    full detail is logged server-side for the operator, but the client
    only sees the type.
    """
    return {
        "code": MCP_ERROR_INTERNAL,
        "message": f"Internal wrapper error ({type(exc).__name__})",
        "data": {
            "exception_type": type(exc).__name__,
        },
    }


def _code_for_invariant(inv_id: str) -> int:
    """Map specific invariants to their dedicated MCP error codes."""
    return {
        "INV-11": MCP_ERROR_INVALID_INPUT,
        "INV-12": MCP_ERROR_BLOCKED_URL,
        "INV-16": MCP_ERROR_RATE_LIMITED,
    }.get(inv_id, MCP_ERROR_INVARIANT_BLOCKED)


def _category_for_invariant(inv_id: str) -> str:
    """Human-readable category label for the structured error."""
    categories = {
        "INV-01": "llm-gating",
        "INV-03": "memory-hygiene",
        "INV-05": "resource-bounds",
        "INV-06": "audit",
        "INV-08": "output-scrubbing",
        "INV-09": "lifecycle",
        "INV-10": "credential-hygiene",
        "INV-11": "input-safety",
        "INV-12": "egress-control",
        "INV-15": "error-handling",
        "INV-16": "throttling",
        "INV-19": "crypto-policy",
        "INV-20": "regulatory",
    }
    return categories.get(inv_id, "unknown")
