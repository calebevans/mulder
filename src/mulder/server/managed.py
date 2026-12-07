"""Private entry point for one investigation's Streamable HTTP MCP server."""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import inspect
import logging
import os
import signal
import socket
import sys
import threading
import time
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any

from mulder.extractors import managed_fuse
from mulder.server.managed_access import Principal, principal
from mulder.server.managed_protocol import DRAIN_TIMEOUT, KILL_GRACE, frame, receive

logger = logging.getLogger(__name__)
_REQUEST_PRINCIPAL = "mulder.invocation"


class Grants:
    """Resolve headers once and count admitted requests across revocation."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.tokens: dict[bytes, Principal] = {}
        self.readers: Counter[str] = Counter()
        self.retired: set[str] = set()
        self.stopping = threading.Event()

    def register(self, message: dict[str, Any]) -> None:
        caller = Principal(
            message["invocation"],
            frozenset(message["tools"]),
            message["scope"],
            frozenset(message["observations"]),
            frozenset(message["discovery"]),
        )
        with self.lock:
            if self.stopping.is_set():
                raise RuntimeError("Managed MCP is shutting down")
            self.tokens[b"Bearer " + message["token"].encode("ascii")] = caller

    def revoke(self, invocation: str) -> None:
        with self.lock:
            for token, caller in list(self.tokens.items()):
                if caller.invocation == invocation:
                    del self.tokens[token]
                    self.retired.add(invocation)
                    break

    def fence(self) -> None:
        with self.lock:
            self.tokens.clear()
            self.stopping.set()

    def collect_retired(self) -> set[str]:
        with self.lock:
            settled = self.retired.difference(self.readers)
            self.retired.difference_update(settled)
            return settled

    def guard(self, app: Any) -> Any:
        async def guarded(scope: Any, receive: Any, send: Any) -> None:
            if scope["type"] != "http":
                await app(scope, receive, send)
                return
            headers = [value for key, value in scope["headers"] if key == b"authorization"]
            with self.lock:
                caller = self.tokens.get(headers[0]) if len(headers) == 1 else None
                if caller is not None:
                    self.readers[caller.invocation] += 1
            if caller is None:
                await send({"type": "http.response.start", "status": 401, "headers": []})
                await send({"type": "http.response.body", "body": b""})
                return
            try:
                scope.setdefault("state", {})[_REQUEST_PRINCIPAL] = caller
                await app(scope, receive, send)
            finally:
                with self.lock:
                    self.readers[caller.invocation] -= 1
                    if not self.readers[caller.invocation]:
                        del self.readers[caller.invocation]

        return guarded


async def authorize(ctx: Any, call_next: Any) -> Any:
    """MCP 2.3 carries the Starlette request through stateless dispatch."""
    from mcp.shared.exceptions import MCPError
    from mcp_types import INVALID_PARAMS

    from mulder.server.app import _tool_dispatch_sync, managed_case

    caller = getattr(getattr(ctx.request, "state", None), _REQUEST_PRINCIPAL, None)
    if caller is None:
        raise MCPError(INVALID_PARAMS, "Missing investigation grant")
    if ctx.method == "tools/call":
        name = (ctx.params or {}).get("name")
        if not isinstance(name, str) or name not in caller.tools:
            raise MCPError(INVALID_PARAMS, "Tool unavailable to this invocation")
        arguments = (ctx.params or {}).get("arguments", {})
        fn = _tool_dispatch_sync.get(name)
        if (
            fn is not None
            and isinstance(arguments, dict)
            and "case_id" not in arguments
            and "case_id" in inspect.signature(fn).parameters
        ):
            ctx = replace(
                ctx,
                params={
                    **(ctx.params or {}),
                    "arguments": {**arguments, "case_id": managed_case()},
                },
            )
        logger.info(
            "Managed MCP invocation %s called %s (pid=%d)", caller.invocation, name, os.getpid()
        )
    token = principal.set(caller)
    try:
        result = await call_next(ctx)
        if ctx.method == "tools/list":
            # The 2.3 context middleware surrounds the serialized wire result.
            if not isinstance(result, dict):
                raise RuntimeError("Managed MCP expected a serialized tool listing")
            return {
                **result,
                "tools": [tool for tool in result["tools"] if tool["name"] in caller.discovery],
            }
        return result
    finally:
        principal.reset(token)


class Control:
    def __init__(self, sock: socket.socket, grants: Grants) -> None:
        self.sock = sock
        self.reader = sock.makefile("rb")
        self.grants = grants
        self.send_lock = threading.Lock()
        self.owner_lost = False

    def send(self, **message: Any) -> None:
        with self.send_lock:
            self.sock.sendall(frame(message))

    def supervise(self) -> None:
        try:
            while True:
                message = receive(self.reader)
                operation = message["op"]
                if operation == "register":
                    self.grants.register(message)
                elif operation == "revoke":
                    self.grants.revoke(message["invocation"])
                elif operation == "stop":
                    self.stop()
                else:
                    raise ValueError("Unknown managed MCP control operation")
                self.send(id=message["id"])
        except (OSError, ValueError, KeyError, RuntimeError):
            self.owner_lost = True
            self.stop()
        finally:
            self.reader.close()

    def stop(self) -> None:
        if not self.grants.stopping.is_set():
            self.grants.fence()
            watchdog = threading.Timer(DRAIN_TIMEOUT, self._kill_group)
            watchdog.daemon = True
            watchdog.start()

    @staticmethod
    def _kill_group() -> None:
        # If the parent is gone, this watchdog is the last surviving owner.
        # Detach positively identified mounts before killing the FUSE helpers.
        try:
            managed_fuse.detach_owned(managed_fuse.snapshot(), time.monotonic() + KILL_GRACE)
        finally:
            Control._terminate_group()

    @staticmethod
    def _terminate_group() -> None:
        group = os.getpgrp()
        os.killpg(group, signal.SIGTERM)
        # The leader survives SIGTERM during bootstrap and while Uvicorn
        # drains, so it can deliver SIGKILL without a parent.
        threading.Event().wait(KILL_GRACE)
        os.killpg(group, signal.SIGKILL)


async def serve(listener: socket.socket, control: Control, config: dict[str, Any]) -> None:
    import uvicorn

    from mulder.job_status import SCOPE_ENV
    from mulder.patterns import DB_DIR_ENV_VAR
    from mulder.report.provenance import RUN_ID_ENV
    from mulder.server.app import (
        _close_current_ctx,
        get_job_store,
        init_server,
        load_case,
        mcp,
        validate_case_id,
    )
    from mulder.server.managed_protocol import TOKEN_ENV

    case = validate_case_id(config["case"])
    root = Path(config["root"]).resolve()
    root.mkdir(parents=True, exist_ok=True)
    # The child owns the lock before attaching, until all writers have exited.
    log_handler = logging.FileHandler(root / "mulder.log", encoding="utf-8")
    log_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(threadName)s] %(levelname)s %(name)s: %(message)s")
    )
    logging.getLogger().addHandler(log_handler)
    logging.getLogger().setLevel(logging.INFO)
    lock_fd = os.open(root / f"{case}.investigation.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError(f"An investigation already owns case {case!r}") from None

        os.environ["MULDER_CASE_ID"] = case
        os.environ[DB_DIR_ENV_VAR] = str(root)
        os.environ[RUN_ID_ENV] = config["run"]
        os.environ.pop(SCOPE_ENV, None)
        os.environ.pop(TOKEN_ENV, None)
        init_server(
            root, case_id=case, managed=True, cpu_percent_limit=config["cpu_percent_limit"]
        )
        store = get_job_store()
        managed_fuse.enable(
            lambda path, identity: control.send(event="mount", path=str(path), identity=identity)
        )
        try:
            attach_error = None
            if (root / f"{case}.db").exists():
                try:
                    load_case(case)
                except Exception as exc:
                    logger.warning("Managed MCP could not attach its case", exc_info=True)
                    attach_error = f"{type(exc).__name__}: {exc}"

            middleware = getattr(mcp, "middleware", None)
            if middleware is None:
                raise RuntimeError(
                    "The installed MCP runtime lacks investigation request middleware"
                )
            middleware.append(authorize)
            app = control.grants.guard(
                mcp.streamable_http_app(host="127.0.0.1", stateless_http=True, json_response=True)
            )
            server = uvicorn.Server(
                uvicorn.Config(
                    app,
                    lifespan="on",
                    log_level="warning",
                    access_log=False,
                    proxy_headers=False,
                    timeout_graceful_shutdown=None,
                )
            )
            serving = asyncio.create_task(server.serve(sockets=[listener]))
            announced = False
            while not serving.done():
                if control.grants.stopping.is_set():
                    server.should_exit = True
                elif server.started and not announced:
                    control.send(ready=True, attach_error=attach_error)
                    announced = True
                for invocation in control.grants.collect_retired():
                    await asyncio.to_thread(store.retire_reader, invocation)
                await asyncio.wait({serving}, timeout=0.025)
            await serving
            if not server.started:
                raise RuntimeError("Managed MCP web server did not start")
        finally:
            await asyncio.to_thread(store.shutdown, wait=True)
            try:
                await asyncio.to_thread(managed_fuse.drain)
            finally:
                _close_current_ctx()
    finally:
        os.close(lock_fd)


def main() -> None:
    # The startup/EOF watchdog must keep its leader alive through escalation.
    # Uvicorn temporarily supplies its own handler once serving starts.
    signal.signal(signal.SIGTERM, lambda *_: None)
    listener_fd, control_fd = map(int, sys.argv[1:])
    with socket.socket(fileno=listener_fd) as listener, socket.socket(fileno=control_fd) as sock:
        listener.set_inheritable(False)
        sock.set_inheritable(False)
        control = Control(sock, Grants())
        try:
            config = receive(control.reader)
            threading.Thread(target=control.supervise, daemon=True, name="mcp-owner").start()
            asyncio.run(serve(listener, control, config))
        except Exception as exc:
            with contextlib.suppress(OSError):
                control.send(error=f"{type(exc).__name__}: {exc}")
            raise
        finally:
            if control.owner_lost:
                # A clean drain can still leave a native descendant with no
                # leader. Without the parent, clean the group before exiting.
                os.killpg(os.getpgrp(), signal.SIGKILL)


if __name__ == "__main__":
    main()
