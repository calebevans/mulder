"""Attach a Linux parent-death signal before execing the SDK's Claude host."""

from __future__ import annotations

import ctypes
import os
import signal
import sys

PYTHON_ENV = "MULDER_MANAGED_PYTHON"
OWNER_ENV = "MULDER_MANAGED_OWNER_PID"
CLI_ENV = "MULDER_MANAGED_CLAUDE_PATH"
_PR_SET_PDEATHSIG = 1


def main() -> None:
    owner = int(os.environ.pop(OWNER_ENV))
    cli = os.environ.pop(CLI_ENV)
    os.environ.pop(PYTHON_ENV)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))
    # Check after installing the hook so a parent that exited between spawn
    # and prctl cannot leave a running host behind.
    if os.getppid() != owner:
        return
    os.execv(cli, [cli, *sys.argv[1:]])


if __name__ == "__main__":
    main()
