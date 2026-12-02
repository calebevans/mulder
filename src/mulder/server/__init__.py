"""Mulder MCP server: typed, read-only forensic tool surface."""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mulder.server.app import ServerContext, get_ctx, init_server, mcp

__all__ = [
    "ServerContext",
    "get_ctx",
    "init_server",
    "mcp",
]


def __getattr__(name: str) -> Any:
    if name not in __all__:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from mulder.server import app

    return getattr(app, name)
