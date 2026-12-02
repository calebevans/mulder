#!/usr/bin/env python3
"""Exercise synthetic disk images on a runner with SYS_ADMIN and /dev/fuse.

For the MCP target, pass --entrypoint python3 before IMAGE, followed by '-'.
For the full target, pass IMAGE python3 - to keep its usual nonroot entrypoint.
Without the device, verify that the default container refuses the mount.
"""

import errno
import logging
import subprocess
import tempfile
from pathlib import Path

from mulder.extractors.disk import _mount_image, _unmount_image

MARKER = "synthetic forensic fixture\n"
DISK_SIZE = 16 * 1024 * 1024


def make_disk(path: Path) -> None:
    with path.open("wb") as disk:
        disk.truncate(DISK_SIZE)


def check_mount(disk: Path, mount: Path) -> None:
    assert _mount_image(disk, mount), f"Cannot mount {disk.name}"
    try:
        evidence = mount / "marker"
        assert evidence.read_text() == MARKER
        try:
            with evidence.open("a") as output:
                output.write("write probe")
        except OSError as error:
            assert error.errno in (errno.EROFS, errno.EACCES, errno.EPERM), error
        else:
            raise AssertionError(f"{disk.name} is writable")
        assert evidence.read_text() == MARKER
    finally:
        _unmount_image(mount)
    print(f"PASS {disk.name} read-only FUSE mount")


def main() -> None:
    logging.basicConfig(level=logging.WARNING)
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        files = work / "files"
        files.mkdir()
        marker = files / "marker"
        marker.write_text(MARKER)
        ext = work / "ext.raw"
        make_disk(ext)
        subprocess.run(["mkfs.ext4", "-q", "-d", files, ext], check=True)
        mount = work / "mounted"
        mount.mkdir()
        if not Path("/dev/fuse").exists():
            assert not _mount_image(ext, mount), "FUSE mounted without /dev/fuse"
            print("PASS default container refused FUSE mount")
            return

        ewf = work / "ext-ewf"
        subprocess.run(["ewfacquire", "-u", "-q", "-t", ewf, ext], check=True)
        ntfs = work / "ntfs.raw"
        make_disk(ntfs)
        subprocess.run(["mkntfs", "-F", "-Q", ntfs], check=True, capture_output=True)
        subprocess.run(["ntfscp", ntfs, marker, "/marker"], check=True)
        for disk in (ext, ewf.with_suffix(".E01"), ntfs):
            check_mount(disk, mount)


if __name__ == "__main__":
    main()
