"""Own foreground FUSE helpers for the lifetime of a managed MCP process."""

from __future__ import annotations

import contextlib
import logging
import subprocess
import tempfile
import threading
import time
from pathlib import Path

logger = logging.getLogger(__name__)
_lock = threading.Lock()
_mounts: dict[Path, subprocess.Popen[bytes]] | None = None


def enable() -> None:
    global _mounts
    _mounts = {}


def enabled() -> bool:
    return _mounts is not None


def _reap(process: subprocess.Popen[bytes]) -> None:
    try:
        process.wait(timeout=0.25)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=1)


def mount(
    command: list[str], path: Path, timeout: float, *, input_text: str | None = None
) -> bool:
    """Wait for a foreground helper's mount, retaining its process until unmount."""
    mounts = _mounts
    assert mounts is not None
    if path.is_mount():
        return False
    deadline = time.monotonic() + timeout
    try:
        with contextlib.ExitStack() as stack:
            stdin = subprocess.DEVNULL
            if input_text is not None:
                # The native password prompt reads stdin. Use an unnamed file
                # so the caller can start the long-lived process without a
                # blocking pipe write or storing the password in its argv.
                input_file = stack.enter_context(tempfile.TemporaryFile())
                input_file.write(input_text.encode())
                input_file.seek(0)
                stdin = input_file.fileno()
            process = subprocess.Popen(
                command,
                stdin=stdin,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    except OSError as exc:
        logger.warning("Failed to start foreground %s: %s", command[0], exc.strerror)
        return False
    ready = False
    try:
        while process.poll() is None and time.monotonic() < deadline:
            if path.is_mount() and process.poll() is None:
                with _lock:
                    mounts[path] = process
                ready = True
                return True
            time.sleep(0.05)
        logger.warning("Foreground %s did not mount %s", command[0], path)
        return False
    finally:
        if not ready:
            try:
                if path.is_mount():
                    from mulder.extractors.disk import _unmount_path

                    _unmount_path(path, lazy=True)
            finally:
                _reap(process)


def finish_unmount(path: Path) -> None:
    """Reap the owned helper after the unmount attempt."""
    if _mounts is None:
        return
    with _lock:
        process = _mounts.pop(path, None)
    if process is not None:
        _reap(process)


def drain() -> None:
    """Unmount any run-lifetime mounts after SDK calls and jobs have drained."""
    from mulder.extractors.disk import _unmount_path

    with _lock:
        paths = list(reversed(_mounts or {}))
    for path in paths:
        _unmount_path(path, lazy=True)
        with contextlib.suppress(OSError):
            path.rmdir()
