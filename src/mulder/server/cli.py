"""Shared Click commands for the full and MCP-only distributions."""

from __future__ import annotations

import hmac
import logging
import os
from pathlib import Path
from typing import TYPE_CHECKING

import click

from mulder import __version__
from mulder.patterns import DB_DIR_ENV_VAR, DEFAULT_DB_DIR

if TYPE_CHECKING:
    from starlette.types import ASGIApp, Receive, Scope, Send


#: Bind addresses the MCP SDK treats as loopback (and guards against DNS rebinding).
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

#: Env var holding the bearer token the streamable-http transport requires.
HTTP_TOKEN_ENV_VAR = "MULDER_HTTP_TOKEN"

#: ``MCPServer.run``'s default port for the streamable-http transport.
_HTTP_PORT = 8000

_UNAUTHORIZED_BODY = b'{"error": "unauthorized"}'


def _require_bearer(app: ASGIApp, token: str) -> ASGIApp:
    """Wrap an ASGI app so HTTP requests need ``Authorization: Bearer <token>``.

    Args:
        app: The ASGI application to protect.
        token: The expected bearer token.

    Returns:
        An ASGI application that answers 401 to requests without the token
        and passes everything else (including lifespan events) to ``app``.
    """
    expected = f"Bearer {token}".encode()

    async def guarded(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            supplied = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(supplied, expected):
                if scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 1008})
                    return
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(_UNAUTHORIZED_BODY)).encode()),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": _UNAUTHORIZED_BODY})
                return
        await app(scope, receive, send)

    return guarded


def create_cli() -> click.Group:
    """Create a fresh command group with the shared MCP server command."""

    @click.group()
    @click.version_option(version=__version__, prog_name="mulder")
    def cli() -> None:
        """Mulder: forensic MCP server for the SANS SIFT Workstation."""

    cli.add_command(serve)
    return cli


@click.command()
@click.option("--case-id", default=None, help="Pre-load this case on startup.")
@click.option(
    "--db-dir",
    default=DEFAULT_DB_DIR,
    envvar=DB_DIR_ENV_VAR,
    show_default=True,
    help="Directory containing per-case databases (env: MULDER_DB_DIR).",
)
@click.option(
    "--transport",
    default="stdio",
    show_default=True,
    type=click.Choice(["stdio", "streamable-http"]),
    help="MCP transport to use.",
)
@click.option(
    "--host",
    default="127.0.0.1",
    show_default=True,
    help="Bind address for --transport streamable-http (ignored for stdio). "
    f"Set {HTTP_TOKEN_ENV_VAR} to require a bearer token on that transport.",
)
@click.option(
    "--workers",
    default=8,
    show_default=True,
    help="Number of parallel extraction workers for ingestion.",
)
@click.option(
    "--mem-limit",
    default=90.0,
    show_default=True,
    help="Memory usage %% threshold; tools wait when exceeded (0 to disable).",
)
@click.option(
    "--cpu-limit",
    default=90.0,
    show_default=True,
    help="CPU usage %% threshold; tools wait when exceeded (0 to disable).",
)
def serve(
    case_id: str | None,
    db_dir: str,
    transport: str,
    host: str,
    workers: int,
    mem_limit: float,
    cpu_limit: float,
) -> None:
    """Start the Mulder MCP server.

    Without --case-id, starts in ready state. The agent can then call
    scan_evidence() to create a new case, or open_case() to load an
    existing one.  The agent drives extraction by calling Tier 2 tools
    (run_volatility, run_fls, run_plaso, etc.) on demand.

    With --case-id, pre-loads that case so analysis tools work immediately.
    """
    from mulder.server.app import get_job_store, init_server
    from mulder.server.app import mcp as mcp_server

    db_dir_path = Path(db_dir).expanduser()
    db_dir_path.mkdir(parents=True, exist_ok=True)

    log_file = db_dir_path / "mulder.log"
    file_handler = logging.FileHandler(str(log_file), mode="a")
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(threadName)s] %(levelname)s %(name)s: %(message)s")
    )
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    root_logger.addHandler(file_handler)

    if case_id:
        click.echo(f"Initialising MCP server for case '{case_id}' ...", err=True)
    else:
        click.echo("Initialising MCP server (no case pre-loaded) ...", err=True)
    click.echo(f"Logging to {log_file}", err=True)

    init_server(
        db_dir=db_dir_path,
        case_id=case_id,
        max_workers=workers,
        mem_percent_limit=mem_limit,
        cpu_percent_limit=cpu_limit,
    )

    click.echo(f"Starting MCP server (transport={transport}) ...", err=True)
    # ``MCPServer.run`` is overloaded per transport, so the literal has to
    # reach it directly rather than through the click-supplied ``str``.
    if transport == "streamable-http":
        token = os.environ.get(HTTP_TOKEN_ENV_VAR)
        if token:
            import uvicorn

            # Same app, bind and DNS-rebinding defaults as ``MCPServer.run``,
            # with a bearer-token check in front of every request.
            app = mcp_server.streamable_http_app(host=host)
            uvicorn.run(
                _require_bearer(app, token),
                host=host,
                port=_HTTP_PORT,
                log_level=mcp_server.settings.log_level.lower(),
            )
            return
        warning = (
            f"WARNING: the MCP HTTP transport on {host} has no authentication: "
            "any client that can reach it can call every Mulder tool. "
            f"Set {HTTP_TOKEN_ENV_VAR} to require a bearer token."
        )
        if host not in _LOOPBACK_HOSTS:
            warning += " DNS-rebinding protection is also off for non-loopback hosts."
        click.echo(warning, err=True)
        logging.getLogger(__name__).warning(warning)
        mcp_server.run(transport="streamable-http", host=host)
    else:
        try:
            mcp_server.run(transport="stdio")
        finally:
            get_job_store().shutdown(wait=True)
