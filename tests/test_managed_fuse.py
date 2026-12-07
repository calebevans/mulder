"""Check managed foreground commands and ownership with benign process fixtures."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from mulder.extractors import disk, managed_fuse
from mulder.server.tools.extract import misc


def test_managed_mount_commands_keep_helpers_in_foreground(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(managed_fuse, "_mounts", {})
    calls: list[tuple[list[str], Path, str | None]] = []

    def mount(
        args: list[str], path: Path, timeout: float, *, input_text: str | None = None
    ) -> bool:
        calls.append((args, path, input_text))
        return True

    monkeypatch.setattr(managed_fuse, "mount", mount)
    raw = tmp_path / "raw.dd"
    raw.touch()
    target = tmp_path / "mount"
    assert disk._mount_raw(["xmount", "--out", "raw", str(target)], target)
    assert disk._mount_filesystem(disk._FUSE_DRIVERS[0], raw, target)
    assert disk._mount_filesystem(disk._FUSE_DRIVERS[1], raw, target)
    monkeypatch.setattr(misc, "require_binary", lambda _: True)
    monkeypatch.setattr(misc, "extract_and_index", lambda *_: {})
    response = misc.run_dislocker.__wrapped__(  # type: ignore[attr-defined]
        str(raw),
        password="fixture-only-password",
    )
    decrypt_cmd, decrypted, stdin = calls[3]
    try:
        assert calls[0][0] == ["xmount", "-d", "--out", "raw", str(target)]
        assert calls[1][0] == [
            "ntfs-3g",
            "-o",
            "ro,noexec,no_def_opts,no_detach",
            str(raw),
            str(target),
        ]
        assert calls[2][0] == ["fuse2fs", "-f", "-o", "ro,noexec", str(raw), str(target)]
        assert decrypt_cmd == ["dislocker-fuse", "-u", "--", str(raw), "-f", str(decrypted)]
        assert stdin == "fixture-only-password\n"
        assert str(decrypted / "dislocker-file") in str(response)
    finally:
        decrypted.rmdir()


def test_foreground_helper_remains_usable_until_its_own_unmount(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mounts: dict[Path, subprocess.Popen[bytes]] = {}
    monkeypatch.setattr(managed_fuse, "_mounts", mounts)
    monkeypatch.setattr(Path, "is_mount", lambda self: (self / "ready").exists())
    mount = tmp_path / "owned"
    mount.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    helper = """
import sys
import time
from pathlib import Path

path = Path(sys.argv[1]) / "ready"
path.write_text("disposable evidence")
while path.exists():
    time.sleep(0.01)
"""
    unrelated = subprocess.Popen([sys.executable, "-c", helper, str(other)])
    try:
        assert managed_fuse.mount([sys.executable, "-c", helper, str(mount)], mount, timeout=10)
        process = mounts[mount]
        assert os.getpgid(process.pid) == os.getpgrp()
        assert process.poll() is None
        assert (mount / "ready").read_text() == "disposable evidence"

        def unmount(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            assert process.poll() is None
            assert command == ["fusermount", "-u", "-z", str(mount)]
            (mount / "ready").unlink()
            return subprocess.CompletedProcess(command, 0, b"", b"")

        monkeypatch.setattr(subprocess, "run", unmount)
        managed_fuse.drain()
        assert process.returncode == 0
        assert not mounts and not mount.exists()
        assert unrelated.poll() is None
    finally:
        managed_fuse.finish_unmount(mount)
        unrelated.terminate()
        unrelated.wait(timeout=5)


def test_mount_readiness_timeout_reaps_unready_helper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(managed_fuse, "_mounts", {})
    real_popen = subprocess.Popen
    started: list[subprocess.Popen[bytes]] = []

    def popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        process = real_popen(*args, **kwargs)
        started.append(process)
        return process

    monkeypatch.setattr(subprocess, "Popen", popen)
    begin = time.monotonic()
    assert not managed_fuse.mount(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        tmp_path,
        timeout=0.1,
    )
    assert time.monotonic() - begin < 5
    assert len(started) == 1 and started[0].returncode is not None


def test_detach_only_matching_owned_mounts_in_reverse_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    table = tmp_path / "mountinfo"
    monkeypatch.setattr(managed_fuse, "_MOUNT_INFO", table)
    raw = tmp_path / "raw with space"
    filesystem = tmp_path / "fs"
    sibling = tmp_path / "other-investigation"
    reused = tmp_path / "reused"
    stacked = tmp_path / "stacked"
    rows = [
        f"100 1 0:50 / {str(raw).replace(' ', chr(92) + '040')} rw - fuse.xmount xmount rw",
        f"101 1 0:51 / {filesystem} ro - fuse.fuse2fs disk ro",
        f"102 1 0:52 / {sibling} ro - fuse.fuse2fs sibling ro",
        f"103 1 0:53 / {reused} ro - fuse.fuse2fs first ro",
        f"104 1 0:54 / {stacked} ro - fuse.fuse2fs first ro",
    ]
    table.write_text("\n".join(rows))
    owned: dict[Path, str] = {}
    for path in (raw, filesystem, reused, stacked):
        identity = managed_fuse.mount_identity(path)
        assert identity is not None
        owned[path] = identity
    rows[3] = rows[3].replace("first", "replacement").replace("0:53", "0:55")
    rows.append(f"105 104 0:56 / {stacked} ro - fuse.fuse2fs second ro")
    table.write_text("\n".join(rows))
    calls: list[Path] = []

    def unmount(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        assert command[:3] == ["fusermount", "-u", "-z"]
        target = Path(command[-1])
        calls.append(target)
        path_field = str(target).replace(" ", r"\040")
        rows[:] = [row for row in rows if row.split()[4] != path_field]
        table.write_text("\n".join(rows))
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", unmount)
    managed_fuse.detach_owned(owned, time.monotonic() + 1)
    assert calls == [filesystem, raw]
    assert managed_fuse.mount_identity(sibling) is not None
    assert managed_fuse.mount_identity(reused) != owned[reused]
    assert any(str(stacked) in row for row in rows)
