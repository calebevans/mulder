"""MCP tools for case management and evidence scanning.

Tier 1 tools: help the agent orient before running any extractions.
"""

from __future__ import annotations

import bz2
import contextlib
import gzip
import hashlib
import json
import logging
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
import time
import uuid
import zipfile
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from mulder.dirroot import detect_collection
from mulder.extractors.classifier import ClassifiedEvidence
from mulder.extractors.ewf import discover_ewf_segments, is_ewf_symlink
from mulder.extractors.optical import probe_optical
from mulder.linuxvol import probe, route
from mulder.models import EWFHashCoverage
from mulder.path_policy import PathPolicyError, resolve_allowed_path
from mulder.patterns import EXTRACTION_MARKER, case_extract_dir
from mulder.server.app import (
    create_case,
    get_cfg,
    get_ctx,
    has_ctx,
    load_case,
    managed_case,
    mcp,
    slugify,
    validate_case_id,
)
from mulder.server.helpers import error_response, hash_output, make_tool_call_id
from mulder.server.managed_access import check_evidence_path
from mulder.server.tool_access import ALL_ROLES, Role, tool_access

if TYPE_CHECKING:
    from mulder.db import CaseDB

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows; mulder is Linux-first
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_EXTRACT_TIMEOUT = 600

_EXTRACT_RESERVE_BYTES = 1024**3
"""Free space left untouched on the destination filesystem (1 GiB).

Same floor ``carving._MIN_FREE_SPACE_BYTES`` uses: the case database and the
orchestrator log live on this disk too, and must keep working after an
extraction.
"""

_STREAM_CHUNK = 1024**2

_SIZED_7Z_TYPES = frozenset({"7z", "zip", "rar", "rar5", "tar", "split"})
"""7-Zip format names whose listing is trusted to give each member's size.

These are the formats ``extract_archive`` sends to ``7z`` (``.7z``, ``.rar``,
split ``.7z.001`` volumes, and zips the zipfile module cannot read).  Anything
else ``7z`` recognizes under those names is refused rather than trusted: a
single compressed stream records its uncompressed size as a hint at best
(gzip keeps it mod 2**32 in a trailer anyone can rewrite, bzip2 records none),
so its listing cannot establish how much ``7z x`` will write.  An allowlist
fails closed for formats nobody thought about.
"""


class InsufficientSpaceError(Exception):
    """An archive would not fit on the destination filesystem."""

    advice = "free disk space or extract to a larger filesystem."


class UnknownExpandedSizeError(InsufficientSpaceError):
    """An archive's expanded size cannot be established, so it cannot be bounded.

    A failed ``7z l`` does not mean ``7z x`` fails before writing: a zip with
    a falsified central directory lists as an error yet extracts its whole
    stream.  A listing that succeeds can still leave a size blank (a bzip2
    stream renamed ``.7z``) or report one from a single compressed stream that
    the stream itself does not bind (a gzip with a rewritten ISIZE trailer).
    Without a trustworthy size there is nothing to check against free space.
    """

    advice = (
        "the archive is probably damaged or misnamed; repair or rename it, or extract it by hand."
    )


_EXTRACTION_LOCK = threading.Lock()
"""Fallback for :func:`_extraction_slot` where ``fcntl`` is unavailable."""


_COMPLETION_MARKER = EXTRACTION_MARKER
"""Written only after an extraction runs to completion.

The presence of *files* in a destination proves only that an extraction
started.  A run killed by a timeout, a full disk or a crash leaves a partial
tree behind that is indistinguishable from a finished one by that test.
"""


@mcp.tool()
@tool_access(Role.CATALOG)
def scan_evidence(
    evidence_path: str,
    case_id: str | None = None,
    replace: bool = False,
) -> dict[str, object]:
    """Scan an evidence directory and create a new case for investigation.

    Walks the evidence directory recursively, classifies files by type
    (disk images, memory dumps, EVTX logs, log files), and returns a
    manifest describing what is available.  Creates an empty case database
    so subsequent extraction tools can populate it incrementally.

    Does NOT run any extractors or perform any analysis.  The agent
    decides which tools to run based on the manifest.  Fails while other
    tool calls or batch jobs are still running on the open case.

    Args:
        evidence_path: Directory (or file) containing forensic evidence.
        case_id: Unique case identifier.  Auto-derived from directory name
            if omitted.
        replace: If True and the case already exists, delete and recreate
            it.  If False (default), returns info about the existing case
            so the caller can decide whether to replace or resume.
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()
    params: dict[str, object] = {
        "evidence_path": evidence_path,
        "case_id": case_id,
        "replace": replace,
    }

    ev_path = Path(evidence_path).expanduser()
    if is_ewf_symlink(ev_path):
        ev_path = ev_path.parent.resolve() / ev_path.name
    else:
        ev_path = ev_path.resolve()

    if not ev_path.exists():
        return error_response(
            tc_id,
            "scan_evidence",
            params,
            f"Evidence path does not exist: {ev_path}",
            (time.monotonic() - t0) * 1000,
            error_type="file_not_found",
        )

    enforced_id = os.environ.get("MULDER_CASE_ID", "")
    if enforced_id:
        if case_id is not None and case_id != enforced_id:
            logger.warning(
                "Overriding requested case_id '%s' with MULDER_CASE_ID='%s'",
                case_id,
                enforced_id,
            )
        case_id = enforced_id
    elif case_id is None:
        case_id = slugify(ev_path.name)

    # slugify guarantees a safe path segment, but only for IDs mulder derives.
    # One supplied by an agent has to be checked before it becomes a path.
    try:
        validate_case_id(case_id)
    except ValueError as exc:
        return error_response(
            tc_id,
            "scan_evidence",
            params,
            str(exc),
            (time.monotonic() - t0) * 1000,
            error_type="invalid_input",
        )

    try:
        result = _scan_evidence_inner(ev_path, case_id, replace)
    except Exception as exc:
        logger.exception("scan_evidence failed for %r", ev_path)
        return error_response(
            tc_id,
            "scan_evidence",
            params,
            f"scan_evidence failed: {exc}",
            (time.monotonic() - t0) * 1000,
        )

    elapsed = (time.monotonic() - t0) * 1000
    result["tool_call_id"] = tc_id
    if has_ctx():
        ctx = get_ctx()
        ctx.audit.log_tool_call(
            tool_call_id=tc_id,
            tool_name="scan_evidence",
            params=params,
            output_hash=hash_output(result),
            duration_ms=elapsed,
        )
    return result


def _digest_evidence_file(path: Path, *, segment: bool) -> dict[str, object]:
    """Hash one regular file; do not follow replacement symlinks for EWF segments."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if segment:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise OSError("Evidence path is no longer a regular file")
        while chunk := stream.read(65536):
            digest.update(chunk)
            size += len(chunk)
        after = os.fstat(stream.fileno())
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
        size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        raise OSError("Evidence file changed during hashing")
    return {"file_path": str(path), "sha256": digest.hexdigest(), "size_bytes": size}


def _hash_and_register_evidence(
    db: CaseDB,
    manifest: list[dict[str, object]],
) -> tuple[list[str], list[EWFHashCoverage]]:
    """Hash each physical path once and store coverage with the digests."""
    files: dict[Path, dict[str, object]] = {}
    failed_files: list[str] = []
    attempted: set[Path] = set()
    coverage: list[EWFHashCoverage] = []

    def record(path: Path, *, segment: bool) -> None:
        if path in attempted:
            return
        attempted.add(path)
        try:
            files[path] = _digest_evidence_file(path, segment=segment)
        except OSError as exc:
            logger.warning("Failed to hash evidence file %s: %s", path, exc)
            failed_files.append(str(path))

    for item in manifest:
        path = Path(str(item["path"]))
        if item["artifact_type"] != "disk_image" or path.suffix.lower() != ".e01":
            if path.is_file():
                record(path, segment=False)
            continue

        segments, discovery_failures = discover_ewf_segments(path)
        for _, segment_path in segments:
            record(segment_path, segment=True)
        ordinals = Counter(number for number, _ in segments)
        numbers = sorted(ordinals)
        unrecorded = [
            str(segment_path) for _, segment_path in segments if segment_path not in files
        ]
        coverage.append(
            EWFHashCoverage(
                anchor=str(path),
                observed=len(segments),
                hashed=len(segments) - len(unrecorded),
                missing_ranges=[
                    (left + 1, right - 1)
                    for left, right in zip(numbers, numbers[1:], strict=False)
                    if right > left + 1
                ],
                duplicate_ordinals=[number for number in numbers if ordinals[number] > 1],
                failed_files=unrecorded,
                discovery_failures=discovery_failures,
            )
        )
    db.record_catalog_hashes(list(files.values()), coverage)
    return failed_files, coverage


def _manifest_entry(item: ClassifiedEvidence) -> dict[str, object]:
    """One evidence manifest row; disk images are probed for an optical signature."""
    entry: dict[str, object] = {
        "path": str(item.path),
        "artifact_type": item.artifact_type,
    }
    try:
        if item.path.is_file():
            size = item.path.stat().st_size
            entry["size_bytes"] = size
            entry["size_human"] = _human_size(size)
    except OSError:
        pass
    if item.artifact_type == "disk_image":
        media = probe_optical(str(item.path))
        if media is not None:
            entry["media"] = f"optical ({media})"
            entry["note"] = "CD/DVD image: use run_optical_listing, not run_fls/run_mmls"
        elif how := route(str(item.path)):
            entry["media"] = "; ".join(map(str, probe(str(item.path))))
            entry["note"] = {
                "export": "Sleuth Kit cannot read this volume: export_linux_files, not run_fls",
                "also": "Sleuth Kit cannot read this volume: export_linux_files for it, the "
                "usual disk tools for the rest of the image",
                "rest": "No tool here reads this volume; the usual disk tools read the rest "
                "of the image",
                "none": "No tool here reads this volume",
            }[how]
    if item.artifact_type == "triage_collection":
        collection = detect_collection(item.path)
        if collection is not None:
            entry["collection"] = collection.description
            entry["note"] = "Files copied from one live system, not a disk image"
    return entry


def _scan_evidence_inner(ev_path: Path, case_id: str, replace: bool) -> dict[str, object]:
    """Inner implementation of scan_evidence with full error propagation."""
    from mulder.extractors.classifier import ClassifierConfig, EvidenceClassifier

    classifier = EvidenceClassifier(ClassifierConfig())
    classified = classifier.classify(ev_path)

    manifest: list[dict[str, object]] = []
    pin = managed_case()
    for item in classified:
        if pin is not None:
            try:
                check_evidence_path(item.path, get_cfg().db_dir, pin)
            except PathPolicyError:
                continue
        manifest.append(_manifest_entry(item))

    type_counts: dict[str, int] = {}
    for mi in manifest:
        t = str(mi["artifact_type"])
        type_counts[t] = type_counts.get(t, 0) + 1

    tree_lines: list[str] = [str(ev_path) + "/"]
    for mi in manifest:
        try:
            rel = str(Path(str(mi["path"])).relative_to(ev_path))
        except ValueError:
            rel = str(mi["path"])
        depth = rel.count("/") + rel.count("\\")
        indent = "  " * depth
        # The path relative to the evidence root, not the bare name: which
        # directory a file sits in is how systems are told apart.
        name = rel
        size_label = mi.get("size_human", "")
        atype = mi["artifact_type"]
        if "media" in mi:
            atype = f"{atype}, {mi['media']}"
        if "collection" in mi:
            atype = f"{atype}, {mi['collection']}"
        tree_lines.append(f"{indent}{name}  [{atype}] {size_label}")

    result = create_case(case_id, str(ev_path), replace=replace)

    if isinstance(result, dict):
        if result.get("status") == "case_exists":
            result["evidence_tree"] = "\n".join(tree_lines)
            result["type_summary"] = type_counts
            result["total_items"] = len(manifest)
            if has_ctx():
                saved_coverage = get_ctx().db.get_case_metadata().ewf_hash_coverage
                result["ewf_hash_coverage"] = (
                    [group.model_dump() for group in saved_coverage]
                    if saved_coverage is not None
                    else None
                )
        return result

    failed_files, coverage = _hash_and_register_evidence(result.db, manifest)

    archive_count = type_counts.get("compressed_archive", 0)
    message = (
        f"Case '{case_id}' created. Found {len(manifest)} evidence item(s). "
        "Recorded SHA-256 digests for files successfully read during cataloging."
    )
    if coverage:
        message += (
            " EWF hash coverage describes observed files. Acquisition completeness is unverified."
        )
    if failed_files:
        message += f" WARNING: {len(failed_files)} file(s) failed to hash."
    if type_counts.get("triage_collection"):
        message += (
            f" NOTE: {type_counts['triage_collection']} triage collection(s) are directories "
            "and were not hashed: of the files inside, only those listed above as items of "
            "their own are in the evidence registry."
        )
    if archive_count > 0:
        message += (
            f" NOTE: {archive_count} compressed archive(s) detected. "
            "If you need to unpack them, use extract_archive with the "
            "full path shown in the evidence tree. If archives were already "
            "extracted by a prior phase, skip this step and proceed with "
            "analysis tools directly."
        )

    response: dict[str, object] = {
        "status": "success",
        "case_id": case_id,
        "evidence_path": str(ev_path),
        "evidence_tree": "\n".join(tree_lines),
        "type_summary": type_counts,
        "total_items": len(manifest),
        "ewf_hash_coverage": [group.model_dump() for group in coverage],
        "message": message,
    }
    if failed_files:
        response["failed_files"] = failed_files
    return response


@mcp.tool()
@tool_access(Role.CATALOG | Role.EXTRACT_PLANNER | Role.REPORT, unthrottled=True)
def list_cases() -> dict[str, object]:
    """List all cases in the database directory.

    Returns case IDs, evidence paths, source counts, and creation dates
    for every case that has been created or ingested.
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()

    cfg = get_cfg()
    cases: list[dict[str, object]] = []

    paths = (
        [cfg.db_dir / f"{cfg.intended_case}.db"]
        if managed_case() is not None
        else sorted(cfg.db_dir.glob("*.db"))
    )
    for db_path in paths:
        if managed_case() is not None and not db_path.is_file():
            continue
        cid = db_path.stem
        try:
            from mulder.db import CaseDB

            # ``with``, not a trailing close(): CaseDB.open starts a writer
            # thread and holds an engine, and if get_case_metadata() raises --
            # a corrupt file, a schema older than the migrations -- the close()
            # below it never runs. Listing a directory of such cases leaked one
            # thread per case, and list_cases is called repeatedly.
            with CaseDB.open(cid, cfg.db_dir) as db:
                meta = db.get_case_metadata()
                count = db.get_source_count()
            cases.append(
                {
                    "case_id": cid,
                    "evidence_root": meta.evidence_root,
                    "source_count": count,
                    "ingested_at": meta.ingested_at,
                }
            )
        except Exception as exc:
            logger.warning("Failed to read case '%s': %s", cid, exc)
            cases.append({"case_id": cid, "error": str(exc)})

    active = None
    if has_ctx():
        active = get_ctx().case_id

    result: dict[str, object] = {
        "tool_call_id": tc_id,
        "status": "success",
        "results": cases,
        "result_count": len(cases),
        "active_case": active,
    }

    elapsed = (time.monotonic() - t0) * 1000
    if has_ctx():
        ctx = get_ctx()
        ctx.audit.log_tool_call(
            tool_call_id=tc_id,
            tool_name="list_cases",
            params={},
            output_hash=hash_output(result),
            duration_ms=elapsed,
        )
    return result


@mcp.tool()
@tool_access(ALL_ROLES, unthrottled=True)
def open_case(case_id: str) -> dict[str, object]:
    """Switch the active case to an already-existing case.

    All subsequent tool calls will operate on this case.  Refused with
    ``case_in_use`` while other tool calls or batch jobs are still running.

    Args:
        case_id: The case identifier to load (must already exist).
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()
    params: dict[str, object] = {"case_id": case_id}

    try:
        validate_case_id(case_id)
    except ValueError as exc:
        return error_response(
            tc_id,
            "open_case",
            params,
            str(exc),
            (time.monotonic() - t0) * 1000,
            error_type="invalid_input",
        )

    # scan_evidence and create_case both honour MULDER_CASE_ID; open_case did
    # not, so an agent pinned to one case could attach to another and every
    # later finding, note and export would be written there instead.
    enforced_id = os.environ.get("MULDER_CASE_ID", "")
    if enforced_id and case_id != enforced_id:
        return error_response(
            tc_id,
            "open_case",
            params,
            f"MULDER_CASE_ID enforces case '{enforced_id}'; refusing to open '{case_id}'.",
            (time.monotonic() - t0) * 1000,
            error_type="forbidden",
        )

    cfg = get_cfg()
    db_path = cfg.db_dir / f"{case_id}.db"

    if not db_path.exists():
        return error_response(
            tc_id,
            "open_case",
            params,
            f"Case '{case_id}' not found. Use list_cases() to see available cases, "
            f"or scan_evidence() to create a new one.",
            (time.monotonic() - t0) * 1000,
            error_type="not_found",
        )

    try:
        if managed_case() is not None and has_ctx():
            ctx = get_ctx()
            stat = db_path.stat()
            if ctx.db.file_identity != (stat.st_dev, stat.st_ino):
                raise RuntimeError("Investigation case database was replaced")
        else:
            ctx = load_case(case_id)
    except RuntimeError as exc:
        return error_response(
            tc_id,
            "open_case",
            params,
            str(exc),
            (time.monotonic() - t0) * 1000,
            error_type="case_in_use",
        )
    source_count = ctx.db.get_source_count()

    result: dict[str, object] = {
        "tool_call_id": tc_id,
        "status": "success",
        "case_id": case_id,
        "source_count": source_count,
    }

    elapsed = (time.monotonic() - t0) * 1000
    ctx.audit.log_tool_call(
        tool_call_id=tc_id,
        tool_name="open_case",
        params=params,
        output_hash=hash_output(result),
        duration_ms=elapsed,
    )
    return result


def _human_size(nbytes: int) -> str:
    """Convert byte count to human-readable string."""
    size = float(nbytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


@mcp.tool()
@tool_access(Role.CATALOG)
def verify_evidence_integrity() -> dict[str, object]:
    """Verify the integrity of all indexed source data.

    Recomputes BLAKE2b hashes from stored windows and compares against
    the hashes recorded at ingestion. This is a fast DB-only operation.
    Wall-clock time is included in the response since verification
    duration is meaningful for integrity auditing. A source reported as
    ``incomplete`` was not fully indexed: its indexing was interrupted or
    is still running.
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()
    ctx = get_ctx()

    results = ctx.db.verify_evidence_integrity()
    total = len(results)
    verified = sum(1 for r in results if r["status"] == "verified")
    modified = sum(1 for r in results if r["status"] == "modified")
    no_hash = sum(1 for r in results if r["status"] == "no_hash_recorded")
    incomplete = sum(1 for r in results if r["status"] == "incomplete")

    elapsed_ms = (time.monotonic() - t0) * 1000

    if total == 0:
        status = "no_sources_indexed"
    elif modified > 0 or incomplete > 0:
        status = "integrity_issues_detected"
    else:
        status = "all_verified"

    result: dict[str, object] = {
        "tool_call_id": tc_id,
        "status": status,
        "total_sources": total,
        "verified_count": verified,
        "modified_count": modified,
        "no_hash_count": no_hash,
        "incomplete_count": incomplete,
        "sources": results,
        "elapsed_ms": round(elapsed_ms, 1),
    }

    ctx.audit.log_tool_call(
        tool_call_id=tc_id,
        tool_name="verify_evidence_integrity",
        params={},
        output_hash=hash_output(result),
        duration_ms=elapsed_ms,
    )
    return result


def _free_bytes(dest: Path) -> int:
    """Return the free bytes available to extract into on *dest*'s filesystem."""
    try:
        return shutil.disk_usage(dest).free
    except OSError:
        return sys.maxsize


def _free_inodes(dest: Path) -> int | None:
    """Return the free inode count of *dest*'s filesystem, or None if unreported."""
    try:
        st = os.statvfs(dest)
    except (OSError, AttributeError):
        return None
    return st.f_favail if st.f_files > 0 else None


def _require_space(
    archive: Path, dest: Path, nbytes: int, members: int = 0, free: int | None = None
) -> None:
    """Refuse to extract *archive* if its output cannot fit on *dest*'s disk.

    The one bound every format goes through.  It is measured against the free
    space *now*, not a fixed cap, so ordinary large evidence (a zipped memory
    image, a full-filesystem tarball) is never refused while it fits, and
    successive extractions of nested archives each see what the previous ones
    left behind.  Raises before anything is written.  *free* overrides the
    measurement, for a caller that is already writing and so must compare
    against the space it started with.
    """
    if free is None:
        free = _free_bytes(dest)
    available = max(free - _EXTRACT_RESERVE_BYTES, 0)
    if nbytes > available:
        raise InsufficientSpaceError(
            f"{archive.name} expands to {_human_size(nbytes)} but only "
            f"{_human_size(available)} of free space is available on the destination "
            f"filesystem ({_human_size(_EXTRACT_RESERVE_BYTES)} is kept in reserve)"
        )
    inodes = _free_inodes(dest)
    if inodes is not None and members > inodes:
        raise InsufficientSpaceError(
            f"{archive.name} holds {members} members but the destination filesystem "
            f"has only {inodes} free inodes"
        )


@contextlib.contextmanager
def _extraction_slot(lock_dir: Path, dest: Path) -> Iterator[None]:
    """Serialize extractions onto *dest*'s filesystem, from size check to last write.

    The free-space bound only holds if nothing else extracts onto the same
    disk between the check and the end of the extraction: two archives that
    each fit the free space can both pass the check and then fill the disk
    together.  The catalog extracts archives concurrently, both in tool
    threads and in separate per-session server processes, so the lock is a
    ``flock`` on a file per filesystem, which excludes both.  The lock file
    sits in *lock_dir* (the cases directory), outside every extraction.
    """
    if fcntl is None:  # pragma: no cover - Windows
        with _EXTRACTION_LOCK:
            yield
        return
    lock_path = lock_dir / f".mulder-extract-{dest.stat().st_dev}.lock"
    with open(lock_path, "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _snapshot(dest: Path) -> dict[str, tuple[int, int] | None]:
    """Map each entry under *dest* to its file ``(size, mtime_ns)``, or None for a directory."""
    entries: dict[str, tuple[int, int] | None] = {}
    for root, dirs, names in os.walk(dest):
        for name in dirs:
            entries[os.path.join(root, name)] = None
        for name in names:
            path = os.path.join(root, name)
            with contextlib.suppress(OSError):
                st = os.lstat(path)
                entries[path] = (st.st_size, st.st_mtime_ns)
    return entries


def _discard_new_output(dest: Path, before: dict[str, tuple[int, int] | None]) -> bool:
    """Remove what an aborted extraction added under *dest*.

    Entries absent from *before* are deleted; entries that were already there
    are kept.  Returns True when *dest* is back to its earlier contents, False
    when something could not be removed, or an existing entry was overwritten
    or is gone.
    """
    restored = all(os.path.lexists(path) for path in before)
    for root, dirs, names in os.walk(dest, topdown=False):
        for name in names:
            path = os.path.join(root, name)
            if path in before:
                with contextlib.suppress(OSError):
                    st = os.lstat(path)
                    if (st.st_size, st.st_mtime_ns) != before[path]:
                        restored = False
                continue
            try:
                os.unlink(path)
            except OSError:
                restored = False
        for name in dirs:
            path = os.path.join(root, name)
            if path in before:
                continue
            try:
                if os.path.islink(path):
                    os.unlink(path)
                else:
                    os.rmdir(path)
            except OSError:
                restored = False
    return restored


def _extract_zip(archive: Path, dest: Path) -> list[str]:
    """Extract a zip archive to *dest* and return paths relative to *dest*.

    Falls back to the ``7z`` binary when Python's zipfile module cannot
    handle the compression method (e.g. deflate64, LZMA).
    """
    try:
        with zipfile.ZipFile(archive, "r") as zf:
            infos = zf.infolist()
            _require_space(archive, dest, sum(i.file_size for i in infos), len(infos))
            for member in zf.namelist():
                if member.startswith("/") or ".." in member:
                    logger.warning("Skipping unsafe zip entry: %r", member)
                    continue
                zf.extract(member, dest)
    except (NotImplementedError, zipfile.BadZipFile):
        if not shutil.which("7z"):
            raise
        return _extract_7z(archive, dest)
    return [str(f.relative_to(dest)) for f in dest.rglob("*") if f.is_file()]


def _safe_tar_filter(member: tarfile.TarInfo, path: str) -> tarfile.TarInfo | None:
    """Allow extraction but neutralize absolute symlinks and path traversal."""
    if member.name.startswith("/") or ".." in member.name:
        return None
    # FIFOs and device nodes: opening one later can block or touch hardware.
    if not (member.isreg() or member.isdir() or member.issym() or member.islnk()):
        return None
    if member.issym() or member.islnk():
        if ".." in member.linkname:
            return None
        if member.linkname.startswith("/"):
            member.linkname = member.linkname.lstrip("/")
    return member


def _extract_tar(archive: Path, dest: Path) -> list[str]:
    """Extract a tar/tar-compressed archive to *dest*; return relative file paths."""
    with tarfile.open(archive, "r:*") as tf:
        members = 0
        total = 0
        for member in tf:
            members += 1
            total += member.size
        _require_space(archive, dest, total, members)
    with tarfile.open(archive, "r:*") as tf:
        tf.extractall(dest, filter=_safe_tar_filter)
    return [str(f.relative_to(dest)) for f in dest.rglob("*") if f.is_file()]


def _extract_single_stream(archive: Path, dest: Path) -> list[str]:
    """Decompress a single-member gzip/bzip2 stream into *dest*.

    ``evidence.dd.gz`` is one compressed file, not an archive of files.  The
    output keeps the name with the compression suffix removed, so
    ``evidence.dd.gz`` becomes ``evidence.dd``.

    The uncompressed size is not recorded reliably (gzip stores it mod 2**32),
    so the copy is counted against the free space as it goes and the partial
    output is removed if it would not fit.
    """
    opener = gzip.open if archive.suffix.lower() == ".gz" else bz2.open
    out = dest / archive.stem
    # Write beside the target and move into place only once the whole stream
    # fits: with ``extract_to`` a file of the same name may already be there,
    # and a refusal must not truncate or delete it.
    partial = dest / f".{out.name}.{uuid.uuid4().hex[:8]}.partial"
    free = _free_bytes(dest)
    written = 0
    try:
        with open(partial, "wb") as dst, opener(archive, "rb") as src:
            while chunk := src.read(_STREAM_CHUNK):
                written += len(chunk)
                _require_space(archive, dest, written, free=free)
                dst.write(chunk)
        os.replace(partial, out)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    return [str(out.relative_to(dest))]


def _tar_member_count(archive: Path) -> int:
    """Return how many members *archive* yields when read as a tar, else 0.

    ``tarfile.is_tarfile`` cannot answer this for a compressed file: it sees
    the gzip wrapper and returns True for a plain ``.dd.gz`` as readily as for
    a real ``.tar.gz``.  Counting members is the only honest test.
    """
    try:
        with tarfile.open(archive, "r:*") as tf:
            return sum(1 for _ in tf)
    except (tarfile.TarError, OSError, EOFError):
        return 0


def _7z_listing_totals(archive: Path) -> tuple[int, int] | None:
    """Return ``(members, uncompressed bytes)`` from ``7z l -slt``, or None.

    None means the expanded size cannot be established: the listing failed,
    an entry's ``Size`` is blank or missing, or ``7z`` reads the input as a
    format outside :data:`_SIZED_7Z_TYPES` (a gzip or bzip2 stream renamed
    ``.7z``, say), whose recorded size the data does not bind.
    """
    try:
        proc = subprocess.run(
            ["7z", "l", "-slt", "-y", str(archive)],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=_EXTRACT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    lines = proc.stdout.splitlines()
    split = next((i for i, line in enumerate(lines) if line.startswith("----------")), None)
    if split is None:
        return None
    body = "\n".join(lines[split + 1 :])
    types = [
        line.removeprefix("Type = ").strip().lower()
        for line in lines[:split]
        if line.startswith("Type = ")
    ]
    if not types or any(kind not in _SIZED_7Z_TYPES for kind in types):
        return None
    members = 0
    total = 0
    # Entries are blank-line separated.  An entry is a block carrying a Path
    # or a Size; a bzip2 stream lists one with no Path and a blank Size.
    for block in body.split("\n\n"):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            key, eq, value = line.partition(" = ")
            if eq:
                fields[key.strip()] = value.strip()
        if "Path" not in fields and "Size" not in fields:
            continue
        members += 1
        size = fields.get("Size", "")
        if size.isdigit():
            total += int(size)
        elif fields.get("Folder") != "+":
            return None
    return members, total


def _extract_7z(archive: Path, dest: Path) -> list[str]:
    """Extract via the ``7z`` CLI to *dest*; return paths relative to *dest*.

    Also reached from the zip fallback and for ``.rar``, so the size check
    lives here.  If the listing does not establish a size, the archive is
    refused: ``7z x`` may still write the whole stream before it reports any
    damage.
    """
    totals = _7z_listing_totals(archive)
    if totals is None:
        raise UnknownExpandedSizeError(
            f"7z could not establish how large {archive.name} expands (the listing failed, "
            "left a size blank, or read it as a format such as a single gzip or bzip2 stream "
            "whose recorded size cannot be trusted), so its expanded size is unknown and it "
            "cannot be checked against the free space on the destination filesystem"
        )
    _require_space(archive, dest, totals[1], totals[0])
    cmd = ["7z", "x", f"-o{dest}", "-y", str(archive)]
    subprocess.run(cmd, capture_output=True, timeout=_EXTRACT_TIMEOUT, check=True)
    return [str(f.relative_to(dest)) for f in dest.rglob("*") if f.is_file()]


def _extraction_is_complete(dest: Path, archive: Path) -> bool:
    """Return True only if *dest* holds a finished extraction of *archive*."""
    marker = dest / _COMPLETION_MARKER
    if not marker.is_file():
        return False
    try:
        recorded = json.loads(marker.read_text())
    except (OSError, json.JSONDecodeError):
        return False
    return bool(recorded.get("archive") == str(archive))


def _mark_extraction_complete(dest: Path, archive: Path, file_count: int) -> None:
    """Record that *archive* was fully extracted into *dest*."""
    try:
        (dest / _COMPLETION_MARKER).write_text(
            json.dumps(
                {
                    "archive": str(archive),
                    "file_count": file_count,
                    "completed_utc": datetime.now(UTC).isoformat(),
                },
                indent=2,
            )
        )
    except OSError as exc:
        logger.warning("Could not write extraction marker in %s: %s", dest, exc)


def _extracted_files(dest: Path) -> list[str]:
    """List extracted files, excluding mulder's own completion marker."""
    return [
        str(f.relative_to(dest))
        for f in dest.rglob("*")
        if f.is_file() and f.name != _COMPLETION_MARKER
    ]


def _archive_slot(archive: Path) -> str:
    """Return a per-archive directory name that cannot collide.

    ``archive.stem`` alone is ambiguous: two unrelated archives called
    ``evidence.zip`` collect in the same slot, and the second call then takes
    the "already extracted" path and reports the *first* archive's files as
    its own.  Appending a digest of the resolved source path keeps the name
    readable while making it unique to one archive on disk.
    """
    digest = hashlib.blake2b(str(archive).encode(), digest_size=6).hexdigest()
    return f"{archive.stem}-{digest}"


@mcp.tool()
@tool_access(Role.CATALOG | Role.EXTRACT_EXECUTOR)
def extract_archive(
    archive_path: str,
    extract_to: str | None = None,
) -> dict[str, object]:
    """Extract a compressed evidence archive to make its contents accessible.

    Call when the evidence catalog includes compressed archives (zip, tar,
    gz, bz2, 7z, rar). Idempotent: returns existing files if already
    extracted. The original evidence is never modified.

    Outputs to a writable directory under the mulder cases directory.
    Follow up with extraction tools (run_volatility_batch, run_fls, etc.)
    on the extracted files.

    Args:
        archive_path: Path to the compressed archive.
        extract_to: Optional destination directory under the open case's
            extraction directory.  If omitted, creates a directory for the
            open case under the mulder cases dir.
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()
    params: dict[str, object] = {"archive_path": archive_path, "extract_to": extract_to}

    archive = Path(archive_path).expanduser().resolve()

    if not archive.exists():
        return error_response(
            tc_id,
            "extract_archive",
            params,
            f"Archive not found: {archive}",
            (time.monotonic() - t0) * 1000,
            error_type="file_not_found",
        )

    cfg = get_cfg()
    case_root = case_extract_dir(cfg.db_dir, get_ctx().case_id if has_ctx() else None)

    if extract_to:
        try:
            dest = resolve_allowed_path(Path(extract_to).expanduser(), [case_root])
        except PathPolicyError as exc:
            return error_response(
                tc_id,
                "extract_archive",
                params,
                f"{exc}: extract_to must stay under {case_root}",
                (time.monotonic() - t0) * 1000,
                error_type="invalid_input",
            )
    else:
        dest = case_root / _archive_slot(archive)

    # Idempotent, but only for an extraction that actually finished.  A
    # non-empty directory may be the debris of a run that died partway.
    if _extraction_is_complete(dest, archive):
        existing_files = _extracted_files(dest)
        result: dict[str, object] = {
            "tool_call_id": tc_id,
            "status": "already_extracted",
            "archive": str(archive),
            "extracted_to": str(dest),
            "files": existing_files,
            "message": (
                f"Archive already extracted to {dest}. "
                f"Use this path for analysis tools "
                f"(e.g., memory_path='{dest}/{existing_files[0]}' "
                "for run_volatility)."
                if existing_files
                else ""
            ),
        }
        elapsed = (time.monotonic() - t0) * 1000
        if has_ctx():
            ctx = get_ctx()
            ctx.audit.log_tool_call(
                tool_call_id=tc_id,
                tool_name="extract_archive",
                params=params,
                output_hash=hash_output(result),
                duration_ms=elapsed,
            )
        return result

    dest.mkdir(parents=True, exist_ok=True)

    name_lower = archive.name.lower()
    ext = archive.suffix.lower()

    with _extraction_slot(Path(cfg.db_dir), dest):
        before = _snapshot(dest)
        try:
            if ext == ".zip":
                files = _extract_zip(archive, dest)
            elif ext in (".tar", ".tgz") or name_lower.endswith((".tar.gz", ".tar.bz2")):
                files = _extract_tar(archive, dest)
            elif ext in (".gz", ".bz2"):
                # A bare .gz/.bz2 is usually one compressed file (evidence.dd.gz),
                # but it may also be a tar that was not named .tar.gz.  Ask the
                # archive which it is instead of guessing from the name.
                if _tar_member_count(archive):
                    files = _extract_tar(archive, dest)
                else:
                    files = _extract_single_stream(archive, dest)
            elif ext in (".7z", ".rar") or ".7z." in name_lower:
                if not shutil.which("7z"):
                    return error_response(
                        tc_id,
                        "extract_archive",
                        params,
                        "7z not found on PATH. Install p7zip-full.",
                        (time.monotonic() - t0) * 1000,
                        error_type="binary_missing",
                    )
                files = _extract_7z(archive, dest)
            else:
                return error_response(
                    tc_id,
                    "extract_archive",
                    params,
                    f"Unsupported archive format: {ext}",
                    (time.monotonic() - t0) * 1000,
                    error_type="unsupported_format",
                )
        except InsufficientSpaceError as exc:
            logger.warning("Refusing to extract %s: %s", archive, exc)
            # A refusal can come after something was written: zipfile may
            # extract members before a damaged one sends it to the 7z
            # fallback.  Remove only this attempt's output, then say so.
            if _discard_new_output(dest, before):
                outcome = "Nothing was extracted from this archive"
            else:
                outcome = f"Extraction stopped partway, so {dest} may hold partial output"
            return error_response(
                tc_id,
                "extract_archive",
                params,
                f"{exc}. {outcome}; {exc.advice}",
                (time.monotonic() - t0) * 1000,
                error_type="disk_space",
            )
        except Exception as exc:
            logger.error("Archive extraction failed for %r: %s", archive, exc)
            return error_response(
                tc_id,
                "extract_archive",
                params,
                f"Extraction failed: {exc}",
                (time.monotonic() - t0) * 1000,
            )

    from mulder.extractors.classifier import ClassifierConfig, EvidenceClassifier

    classifier = EvidenceClassifier(ClassifierConfig())
    classified = classifier.classify(dest)

    manifest: list[dict[str, object]] = []
    for item in classified:
        manifest.append(_manifest_entry(item))

    type_counts: dict[str, int] = {}
    for mi in manifest:
        t = str(mi["artifact_type"])
        type_counts[t] = type_counts.get(t, 0) + 1

    # Written last: the marker is mulder's own bookkeeping, so it must not be
    # on disk while the classifier is walking the tree for evidence.
    _mark_extraction_complete(dest, archive, len(files))

    result = {
        "tool_call_id": tc_id,
        "status": "success",
        "archive": str(archive),
        "extracted_to": str(dest),
        "total_files_extracted": len(files),
        "type_summary": type_counts,
        "total_evidence_items": len(manifest),
        "message": (
            f"Extracted {len(files)} file(s) to {dest}. "
            f"Found {len(manifest)} evidence item(s). "
            "Use scan_evidence on the extracted directory to create a case, "
            "or run extraction tools directly on the evidence files."
        ),
    }
    # An archive that held a triage collection: the catalog needs its path and
    # the host it states to name the system.
    collections = [mi for mi in manifest if mi["artifact_type"] == "triage_collection"]
    if collections:
        result["triage_collections"] = collections

    elapsed = (time.monotonic() - t0) * 1000
    if has_ctx():
        ctx = get_ctx()
        ctx.audit.log_tool_call(
            tool_call_id=tc_id,
            tool_name="extract_archive",
            params=params,
            output_hash=hash_output(result),
            duration_ms=elapsed,
        )
    return result
