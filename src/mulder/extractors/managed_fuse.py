"""Own foreground FUSE helpers for the lifetime of a managed MCP process."""

from __future__ import annotations

import contextlib
import logging
import os
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path

logger = logging.getLogger(__name__)
_lock = threading.Lock()
_mounts: dict[Path, subprocess.Popen[bytes]] | None = None
_identities: dict[Path, str] = {}
_publish: Callable[[Path, str], None] | None = None
_MOUNT_INFO = Path("/proc/self/mountinfo")


def enable(publish: Callable[[Path, str], None] | None = None) -> None:
    global _mounts, _publish
    _mounts = {}
    _identities.clear()
    _publish = publish


def enabled() -> bool:
    return _mounts is not None


def mount_identity(path: Path) -> str | None:
    """Read an unambiguous kernel mount identity without touching the filesystem."""
    escaped = os.fspath(path)
    for char, replacement in (("\\", r"\134"), (" ", r"\040"), ("\t", r"\011"), ("\n", r"\012")):
        escaped = escaped.replace(char, replacement)
    identity = None
    try:
        for line in _MOUNT_INFO.read_text(errors="surrogateescape").splitlines():
            fields, separator, filesystem = line.partition(" - ")
            details = fields.split()
            if not separator or len(details) < 5 or details[4] != escaped:
                continue
            if identity is not None:
                return None  # Stacked mounts make the visible owner ambiguous.
            identity = " ".join((details[0], details[2], details[3], *filesystem.split()[:2]))
    except OSError:
        return None
    return identity


def snapshot() -> dict[Path, str]:
    with _lock:
        return dict(_identities)


def detach_owned(mounts: Mapping[Path, str], deadline: float) -> None:
    """Lazily detach matching mounts only, with one deadline for the whole run."""
    for path, identity in reversed(list(mounts.items())):
        for command in (["fusermount", "-u", "-z"], ["umount", "-l"]):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                logger.warning("Timed out detaching managed FUSE mounts")
                return
            if mount_identity(path) != identity:
                break
            try:
                subprocess.run(
                    [*command, os.fspath(path)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=True,
                    timeout=min(0.25, remaining),
                )
            except (OSError, subprocess.SubprocessError):
                continue
            break
        if mount_identity(path) == identity:
            logger.warning("Could not detach managed mount %s", path)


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
    path = path.absolute()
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
                identity = mount_identity(path)
                with _lock:
                    mounts[path] = process
                    if identity is not None:
                        _identities[path] = identity
                if identity is not None and _publish is not None:
                    _publish(path, identity)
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
    path = path.absolute()
    with _lock:
        process = _mounts.pop(path, None)
        identity = _identities.get(path)
    if process is not None:
        _reap(process)
    if identity is not None and mount_identity(path) != identity:
        with _lock:
            if _identities.get(path) == identity:
                _identities.pop(path, None)


def drain() -> None:
    """Unmount any run-lifetime mounts after SDK calls and jobs have drained."""
    from mulder.extractors.disk import _unmount_path

    with _lock:
        paths = list(reversed(_mounts or {}))
    for path in paths:
        with _lock:
            identity = _identities.get(path)
        if identity is not None and mount_identity(path) != identity:
            finish_unmount(path)
            continue
        _unmount_path(path, lazy=True)
        with contextlib.suppress(OSError):
            path.rmdir()
    detach_owned(snapshot(), time.monotonic() + 0.5)
