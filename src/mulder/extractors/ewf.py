"""Discover physical EWF-E01 segments for catalog hashing."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

_NUMERIC_SUFFIX = re.compile(r"\.e(0[1-9]|[1-9][0-9])")
_ALPHABETIC_SUFFIX = re.compile(r"\.[e-z][a-z]{2}")
_EWF_HEADER_PREFIX = b"EVF\x09\r\n\xff\x00\x01"
_FIRST_ALPHA_ORDINAL = 100


def _segment_number(suffix: str) -> int | None:
    suffix = suffix.lower()
    if match := _NUMERIC_SUFFIX.fullmatch(suffix):
        return int(match[1])
    if _ALPHABETIC_SUFFIX.fullmatch(suffix):
        first, second, third = map(ord, suffix[1:])
        return (
            _FIRST_ALPHA_ORDINAL
            + (first - ord("e")) * 26**2
            + (second - ord("a")) * 26
            + third
            - ord("a")
        )
    return None


def _has_segment_header(path: Path, number: int) -> bool:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            return False
        header = stream.read(11)
    return (
        len(header) == 11
        and header[:9] == _EWF_HEADER_PREFIX
        and int.from_bytes(header[9:11], "little") == number
    )


def is_ewf_rollover(path: Path) -> bool:
    """Identify a confirmed alphabetic continuation despite extension collisions."""
    number = _segment_number(path.suffix)
    if number is None or number < _FIRST_ALPHA_ORDINAL or path.is_symlink():
        return False
    try:
        return _has_segment_header(path, number)
    except OSError:
        return False


def direct_ewf_anchor(path: Path) -> Path | None:
    """Find the same-stem E01 anchor for an explicitly supplied segment."""
    number = _segment_number(path.suffix)
    if number is None or number == 1:
        return None
    if number >= _FIRST_ALPHA_ORDINAL and not is_ewf_rollover(path):
        return None
    try:
        anchors = sorted(
            p
            for p in path.parent.iterdir()
            if p.stem == path.stem
            and p.suffix.lower() == ".e01"
            and not p.is_symlink()
            and p.is_file()
        )
        if anchors:
            return anchors[0]
    except OSError:
        pass
    return None


def discover_ewf_segments(anchor: Path) -> tuple[list[tuple[int, Path]], list[str]]:
    """Inventory matching siblings, including files beyond gaps and case variants."""
    segments = [(1, anchor)]
    discovery_failures: list[str] = []
    try:
        siblings = sorted(anchor.parent.iterdir())
    except OSError:
        return segments, [str(anchor.parent)]

    for path in siblings:
        if path == anchor or path.stem != anchor.stem:
            continue
        number = _segment_number(path.suffix)
        if number is None or path.is_symlink():
            continue
        try:
            if not stat.S_ISREG(path.stat(follow_symlinks=False).st_mode):
                continue
            # Alphabetic suffixes overlap everyday extensions such as ENV and ZIP.
            if number >= _FIRST_ALPHA_ORDINAL and not _has_segment_header(path, number):
                continue
        except OSError:
            discovery_failures.append(str(path))
            continue
        segments.append((number, path))

    return sorted(segments), discovery_failures
