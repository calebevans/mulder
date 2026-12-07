"""Own a private Mulder MCP endpoint and issue grants for individual queries."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import anyio

from mulder.extractors.managed_fuse import detach_owned
from mulder.orchestrator.errors import ManagedMCPError
from mulder.server.managed_protocol import (
    DRAIN_TIMEOUT,
    KILL_GRACE,
    MAX_FRAME,
    START_TIMEOUT,
    TOKEN_ENV,
    decode,
    frame,
)

logger = logging.getLogger(__name__)
_GUIDE = "get_tool_guide"
_CONTROL_TIMEOUT = 2.0


async def settle(task: asyncio.Task[Any]) -> Any:
    """Finish ownership cleanup before propagating caller cancellation."""
    cancelled = False
    with anyio.CancelScope(shield=True):
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                if task.cancelled():
                    raise
                cancelled = True
    if cancelled:
        if not task.cancelled() and (error := task.exception()) is not None:
            logger.error("Cleanup failed during cancellation: %s", error)
        raise asyncio.CancelledError
    return task.result()


class ManagedMCP:
    def __init__(
        self, root: Path, case: str, run: str, *, cpu_percent_limit: float = 90.0
    ) -> None:
        self.root = root
        self.case = case
        self.run = run
        self.cpu_percent_limit = cpu_percent_limit
        self.url = ""
        self.process: subprocess.Popen[bytes] | None = None
        self.scopes: set[str] = set()
        self._mounts: dict[Path, str] = {}
        self.failure = asyncio.Event()
        self.failure_reason = "Managed MCP server connection was lost"
        self.attach_error: str | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._exit_task: asyncio.Task[None] | None = None
        self._fence_task: asyncio.Task[None] | None = None
        self._cleanup_task: asyncio.Task[None] | None = None
        self._pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._stopping = False
        self._term_sent: float | None = None

    def _fail(self, reason: str) -> None:
        if not self.failure.is_set():
            self.failure_reason = reason
            self.failure.set()
        for pending in self._pending.values():
            if not pending.done():
                pending.set_exception(ManagedMCPError(self.failure_reason))

    async def _receive(self, reader: asyncio.StreamReader) -> None:
        try:
            while True:
                reply = decode(await reader.readline())
                if reply.get("event") == "mount":
                    path = reply.get("path")
                    identity = reply.get("identity")
                    if (
                        not isinstance(path, str)
                        or not Path(path).is_absolute()
                        or not isinstance(identity, str)
                    ):
                        raise ManagedMCPError("Invalid managed MCP mount registration")
                    self._mounts[Path(path)] = identity
                    continue
                if "error" in reply:
                    raise ManagedMCPError(reply["error"])
                pending = self._pending.get(reply.get("id", "ready"))
                if pending is None or pending.done():
                    raise ManagedMCPError("Unexpected managed MCP control acknowledgement")
                pending.set_result(reply)
        except (OSError, ValueError, ManagedMCPError) as exc:
            if not self._stopping:
                message = str(exc) if isinstance(exc, ManagedMCPError) else self.failure_reason
                self._fail(message)

    def _exited(self) -> bool:
        assert self.process is not None
        info = os.waitid(os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        return info is not None

    async def _watch_exit(self) -> None:
        while not self._exited():
            await asyncio.sleep(0.05)
        if not self._stopping:
            self._terminate()
            self._fail("Managed MCP server exited during the investigation")

    async def start(self) -> None:
        if self.process is not None or self._cleanup_task is not None:
            raise ManagedMCPError("The managed MCP server has already been started or closed")
        try:
            await self._start()
        except BaseException:
            try:
                await self.close()
            except Exception:
                logger.exception("Managed MCP startup cleanup failed")
            raise

    async def _start(self) -> None:
        if not hasattr(os, "WNOWAIT"):
            raise ManagedMCPError("Investigations require POSIX process ownership support")
        owner, child = socket.socketpair()
        try:
            with child, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                self.url = f"http://127.0.0.1:{listener.getsockname()[1]}/mcp"
                env = os.environ.copy()
                env.pop(TOKEN_ENV, None)
                self.process = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "mulder.server.managed",
                        str(listener.fileno()),
                        str(child.fileno()),
                    ],
                    env=env,
                    close_fds=True,
                    pass_fds=(listener.fileno(), child.fileno()),
                    start_new_session=True,
                )
            self._exit_task = asyncio.create_task(self._watch_exit())
            reader, self._writer = await asyncio.open_connection(sock=owner, limit=MAX_FRAME)
        except BaseException:
            owner.close()
            raise

        try:
            async with asyncio.timeout(START_TIMEOUT):
                self._pending["ready"] = ready = asyncio.get_running_loop().create_future()
                self._reader_task = asyncio.create_task(self._receive(reader))
                self._writer.write(
                    frame(
                        {
                            "case": self.case,
                            "run": self.run,
                            "root": str(self.root),
                            "cpu_percent_limit": self.cpu_percent_limit,
                        }
                    )
                )
                reply = await ready
                if reply.get("ready") is not True:
                    raise ManagedMCPError("Invalid managed MCP readiness acknowledgement")
                self.attach_error = reply["attach_error"]
                async with self.grant(frozenset(), discovery=frozenset({_GUIDE})) as token:
                    discovery = asyncio.create_task(self._discover(token))
                    lost = asyncio.create_task(self.failure.wait())
                    try:
                        await asyncio.wait({discovery, lost}, return_when=asyncio.FIRST_COMPLETED)
                        self.check()
                        discovery.result()
                    finally:
                        for task in (discovery, lost):
                            task.cancel()
                        await asyncio.gather(discovery, lost, return_exceptions=True)
                self.check()
        except (OSError, TimeoutError) as exc:
            raise ManagedMCPError("Managed MCP startup or discovery failed") from exc
        finally:
            self._pending.pop("ready", None)

    async def _discover(self, token: str) -> None:
        import httpx2
        from mcp import ClientSession
        from mcp.client.streamable_http import streamable_http_client

        try:
            async with (
                httpx2.AsyncClient(
                    headers={"Authorization": f"Bearer {token}"}, trust_env=False
                ) as http,
                streamable_http_client(self.url, http_client=http) as (read, write),
                ClientSession(read, write) as client,
            ):
                init = await client.initialize()
                listing = await client.list_tools()
                if init.server_info.name != "Mulder" or {t.name for t in listing.tools} != {
                    _GUIDE
                }:
                    raise ManagedMCPError("Managed MCP discovery returned unexpected tools")
        except Exception as exc:
            raise ManagedMCPError(f"Managed MCP discovery failed ({type(exc).__name__})") from None

    def check(self) -> None:
        if self.failure.is_set():
            raise ManagedMCPError(self.failure_reason)

    async def _command(self, op: str, **message: Any) -> None:
        if self._writer is None:
            raise ManagedMCPError("Managed MCP control socket is unavailable")
        self.check()
        command_id = uuid4().hex
        pending = self._pending[command_id] = asyncio.get_running_loop().create_future()
        try:
            self._writer.write(frame({"op": op, "id": command_id, **message}))
            async with asyncio.timeout(_CONTROL_TIMEOUT):
                await pending
        except asyncio.CancelledError:
            self._fail("Managed MCP control command was cancelled")
            raise
        except (OSError, TimeoutError) as exc:
            self._fail("Managed MCP control command did not complete")
            raise ManagedMCPError(self.failure_reason) from exc
        finally:
            self._pending.pop(command_id, None)

    @contextlib.asynccontextmanager
    async def grant(
        self,
        tools: frozenset[str],
        scope: str = "",
        *,
        discovery: frozenset[str] | None = None,
    ) -> AsyncIterator[str]:
        self.check()
        invocation = uuid4().hex
        token = secrets.token_hex(32)
        if scope:
            self.scopes.add(scope)
        try:
            await settle(
                asyncio.create_task(
                    self._command(
                        "register",
                        invocation=invocation,
                        token=token,
                        tools=sorted(tools),
                        scope=scope,
                        observations=[scope] if scope else [],
                        discovery=sorted(tools if discovery is None else discovery),
                    )
                )
            )
            yield token
        finally:
            if not self._stopping and not self.failure.is_set():
                await settle(asyncio.create_task(self._command("revoke", invocation=invocation)))

    async def fence(self) -> None:
        if self._fence_task is None:
            self._stopping = True
            self._fence_task = asyncio.create_task(self._fence())
        await settle(self._fence_task)

    async def _fence(self) -> None:
        if self._writer is None:
            return
        try:
            await self._command("stop")
        except (ManagedMCPError, OSError, TimeoutError):
            # EOF also fences admission and starts the child's watchdog.
            logger.warning("Managed MCP stop was not acknowledged")
            self._writer.close()

    def _signal(self, sig: signal.Signals) -> None:
        assert self.process is not None
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.process.pid, sig)

    def _terminate(self) -> None:
        if self._term_sent is None:
            self._signal(signal.SIGTERM)
            self._term_sent = time.monotonic()

    async def _close(self) -> None:
        deadline = asyncio.get_running_loop().time() + DRAIN_TIMEOUT
        try:
            await self.fence()
            if self.process is None:
                return
            while not self._exited() and asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.05)
            if not self._exited():
                self._terminate()
        finally:
            try:
                if self.process is not None:
                    if self._term_sent is not None:
                        remaining = self._term_sent + KILL_GRACE - time.monotonic()
                        if remaining > 0:
                            await asyncio.sleep(remaining)
                    # Retain the unreaped leader until group signaling is done.
                    self._signal(signal.SIGKILL)
                    try:
                        await asyncio.to_thread(self.process.wait, KILL_GRACE)
                    except subprocess.TimeoutExpired as exc:
                        raise ManagedMCPError("Managed MCP process could not be reaped") from exc
            finally:
                await self._close_control()

    async def _close_control(self) -> None:
        if self._reader_task is not None:
            # Collect registrations in the pipe before checking for
            # abandoned mounts in the surviving mount namespace.
            await asyncio.wait({self._reader_task}, timeout=KILL_GRACE)
        await asyncio.to_thread(detach_owned, self._mounts, time.monotonic() + 1)
        tasks = [task for task in (self._reader_task, self._exit_task) if task is not None]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if self._writer is not None:
            self._writer.close()
            with contextlib.suppress(Exception):
                async with asyncio.timeout(KILL_GRACE):
                    await self._writer.wait_closed()

    async def close(self) -> None:
        if self._cleanup_task is None:
            self._cleanup_task = asyncio.create_task(self._close())
        await settle(self._cleanup_task)
