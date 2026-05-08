"""
Default tools always exposed by HiveGuardMCPServer regardless of which
agent methods the operator opts in.

These give the MCP client (OpenClaw, Claude Desktop, etc.) introspection
into the wrapped agent's state without requiring the agent author to
expose anything specifically. They're the "free" auditability guarantee.

Tools:
    health           — minimal {"status": "ok", "agent_id": ..., "uptime": ...}
    lifecycle_state  — current state + transition history (bounded)
    audit_log_recent — last N audit entries (PII-scrubbed before return)
    invariant_inventory — list 12 enforced invariants (the spec)

None of these expose sensitive content. The audit_log tool relies on
INV-08 recursive scrubbing applied at agent layer; the wrapper enforces
a final pass before returning.
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional
import time

# Defensive import — same pattern as error_mapping.
try:
    from framework.security.enforcement import no_sensitive_in_output
    from framework.security.invariants import list_invariants
except ImportError:  # pragma: no cover
    def no_sensitive_in_output(fn):
        return fn

    def list_invariants():
        return []


def build_default_tools(agent: Any) -> List[Dict[str, Any]]:
    """
    Return MCP tool definitions for the default tool set.

    Each entry is the MCP-protocol-shaped dict:
        {
            "name": str,
            "description": str,
            "inputSchema": dict,
            "handler": async callable
        }

    The handler signature is `async def handler(arguments: dict) -> dict`.
    """
    return [
        _health_tool(agent),
        _lifecycle_state_tool(agent),
        _audit_log_recent_tool(agent),
        _invariant_inventory_tool(),
    ]


# ─── Tool definitions ────────────────────────────────────────────────────

def _health_tool(agent: Any) -> Dict[str, Any]:
    started_at = time.time()

    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        # `event_loop_active` is the agent's internal _run_loop flag —
        # NOT the same as `lifecycle_state`. Keep them as distinct
        # fields so consumers don't conflate "the event loop is
        # running" with "the agent is in lifecycle state RUNNING."
        # Both can be queried; both have different meanings.
        state = getattr(agent, "lifecycle_state", None) or getattr(agent, "state", None)
        state_name = getattr(state, "name", str(state) if state else "UNKNOWN")
        return {
            "status": "ok",
            "agent_id": getattr(agent, "agent_id", "unknown"),
            "agent_type": getattr(agent, "agent_type", "unknown"),
            "uptime_seconds": int(time.time() - started_at),
            "lifecycle_state": state_name,
            "event_loop_active": getattr(agent, "_running", False),
        }

    return {
        "name": "health",
        "description": (
            "Wrapped agent's health: status, uptime, lifecycle state, "
            "and event-loop activity. Note: `lifecycle_state` (RUNNING/"
            "FROZEN/etc.) and `event_loop_active` (boolean) are distinct "
            "— call `lifecycle_state` tool for full state details."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "handler": handler,
    }


def _lifecycle_state_tool(agent: Any) -> Dict[str, Any]:
    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        # Try common lifecycle attribute names; tolerate absence.
        state = (
            getattr(agent, "lifecycle_state", None)
            or getattr(agent, "state", None)
            or "UNKNOWN"
        )
        # Convert enum to its name if necessary.
        state_name = getattr(state, "name", str(state))
        return {
            "current_state": state_name,
            "agent_id": getattr(agent, "agent_id", "unknown"),
        }

    return {
        "name": "lifecycle_state",
        "description": "Current lifecycle state of the wrapped agent "
                       "(DORMANT / RUNNING / HIBERNATING / PAUSED / "
                       "FROZEN / ESCALATED / RESTING / DECOMMISSIONED).",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "handler": handler,
    }


def _audit_log_recent_tool(agent: Any) -> Dict[str, Any]:
    @no_sensitive_in_output
    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        n = arguments.get("limit", 20)
        if not isinstance(n, int) or n < 1 or n > 200:
            n = 20
        # Try to read agent-local audit sink; fall back to empty list.
        audit_log = getattr(agent, "audit_log", None) or getattr(
            agent, "_audit_log", None
        )
        if audit_log is None:
            entries: List[Any] = []
        else:
            try:
                entries = list(audit_log)[-n:]
            except TypeError:
                entries = []
        return {
            "agent_id": getattr(agent, "agent_id", "unknown"),
            "count": len(entries),
            "entries": entries,
        }

    return {
        "name": "audit_log_recent",
        "description": "Recent audit log entries from the wrapped agent. "
                       "Returns up to 'limit' entries (default 20, max 200). "
                       "Output is recursively scrubbed for sensitive keys "
                       "(api_key/password/token/credential/private_key).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 20,
                    "description": "Max audit entries to return.",
                },
            },
            "additionalProperties": False,
        },
        "handler": handler,
    }


def _invariant_inventory_tool() -> Dict[str, Any]:
    async def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        invariants = list_invariants()
        # Convert to plain dict shape — list_invariants returns dataclasses
        # in real hiveguard-security-core. Be defensive.
        result = []
        for inv in invariants:
            if hasattr(inv, "id"):
                result.append({
                    "id": inv.id,
                    "name": getattr(inv, "name", ""),
                    "description": getattr(inv, "description", ""),
                    "enforced": getattr(inv, "enforced", False),
                })
            else:
                result.append({"raw": str(inv)})
        return {
            "spec_version": "v1",
            "count": len(result),
            "invariants": result,
        }

    return {
        "name": "invariant_inventory",
        "description": "List of HiveGuard security invariants the wrapped "
                       "agent satisfies (the spec). Useful for auditors + "
                       "compliance tooling.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "handler": handler,
    }
