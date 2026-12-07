"""Declarative tool-role access registry for the Mulder MCP surface.

Tools self-declare which pipeline roles may invoke them via the
``@tool_access`` decorator. The ``get_tools_for_role`` function
builds allowlists at import time so ``phases.py`` never needs manual
tool list maintenance.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from enum import Flag, auto
from typing import TypeVar

F = TypeVar("F", bound=Callable[..., object])


class Role(Flag):
    """Pipeline roles that can invoke MCP tools."""

    CATALOG = auto()
    EXTRACT_PLANNER = auto()
    EXTRACT_EXECUTOR = auto()
    EXTRACT_ANALYST = auto()
    CROSS_PLANNER = auto()
    CROSS_EXECUTOR = auto()
    CROSS_ANALYST = auto()
    NARRATIVE_PLANNER = auto()
    NARRATIVE_EXECUTOR = auto()
    NARRATIVE_ANALYST = auto()
    REPORT = auto()


PLANNERS = Role.EXTRACT_PLANNER | Role.CROSS_PLANNER | Role.NARRATIVE_PLANNER
EXECUTORS = Role.EXTRACT_EXECUTOR | Role.CROSS_EXECUTOR | Role.NARRATIVE_EXECUTOR
ANALYSTS = Role.EXTRACT_ANALYST | Role.CROSS_ANALYST | Role.NARRATIVE_ANALYST
ALL_ROLES = Role.CATALOG | PLANNERS | EXECUTORS | ANALYSTS | Role.REPORT

_registry: dict[str, Role] = {}

# Tools that skip the memory/CPU resource gate and the worker CapacityLimiter
# in ``app._wrap_sync_tool``. Only for cheap control/query tools (job polling,
# small DB reads); never for anything that runs a binary or scans a source.
UNTHROTTLED: set[str] = set()


def tool_access(*roles: Role, unthrottled: bool = False) -> Callable[[F], F]:
    """Declare which pipeline roles may call this tool.

    Place this decorator BELOW ``@mcp.tool()`` so it runs first
    and registers the function before MCPServer wraps it.

    ``unthrottled=True`` exempts the tool from the resource gate and
    the tool thread limiter (see ``UNTHROTTLED``).

    Example::

        @mcp.tool()
        @tool_access(EXECUTORS)
        def run_volatility(...):
            ...
    """
    combined = Role(0)
    for r in roles:
        combined |= r

    def decorator(fn: F) -> F:
        _registry[fn.__name__] = combined
        if unthrottled:
            UNTHROTTLED.add(fn.__name__)
        return fn

    return decorator


def get_tools_for_role(role: Role) -> list[str]:
    """Return sorted MCP tool names accessible by a given role."""
    # Phase definitions can be the first consumer in a fresh CLI process.
    # Import the registrations without creating a case context or JobStore.
    from mulder.server import app as _app  # noqa: F401

    return sorted(f"mcp__mulder__{name}" for name, allowed in _registry.items() if role & allowed)


#: Env var carrying the calling session's allowed tool names (comma-separated,
#: fully qualified ``mcp__mulder__<tool>``). The orchestrator sets it on the
#: ``mulder serve`` entry it hands each session, so the server can tell which
#: tools *this* session may call.
ALLOWED_TOOLS_ENV = "MULDER_ALLOWED_TOOLS"


def may_dispatch(tool_name: str) -> bool:
    """Return True if the calling session may run ``tool_name`` through a batch.

    ``run_parallel`` and ``start_extraction_batch`` call other tools on the
    session's behalf, so they must not reach a tool the session could not
    call directly. The session's own allowlist is read from
    ``MULDER_ALLOWED_TOOLS``; when it is unset (a standalone ``mulder serve``)
    nothing is restricted.
    """
    from mulder.server.app import managed_case
    from mulder.server.managed_access import principal

    if managed_case() is not None:
        caller = principal.get()
        return caller is not None and tool_name in caller.tools
    raw = os.environ.get(ALLOWED_TOOLS_ENV)
    if raw is None:
        return True
    return f"mcp__mulder__{tool_name}" in raw.split(",")
