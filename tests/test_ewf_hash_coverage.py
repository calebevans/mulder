"""Catalog dispatch and report export for physical EWF segment digests."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import zipfile
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import anyio
import pytest
from click.testing import CliRunner

from mulder.cli import cli
from mulder.db import CaseDB
from mulder.server import app

CASE = "ewf-case"
ZIP_ORDINAL = 100 + (ord("Z") - ord("E")) * 26**2 + 8 * 26 + 15


@pytest.fixture
def db_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Use normal tool dispatch with an isolated case directory."""
    dbs = tmp_path / "cases"
    dbs.mkdir()
    monkeypatch.delenv("MULDER_CASE_ID", raising=False)
    monkeypatch.setattr(app, "_ctx", None)
    monkeypatch.setattr(app, "_job_store", None)
    monkeypatch.setattr(app, "_tool_limiter", anyio.CapacityLimiter(4))
    monkeypatch.setattr(app, "_cfg", SimpleNamespace(db_dir=dbs))

    async def no_wait(tool_name: str = "") -> None:
        pass

    monkeypatch.setattr(app, "async_wait_for_resources", no_wait)
    yield dbs
    app._close_current_ctx()


def _scan(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = anyio.run(app._tool_dispatch["scan_evidence"], str(path), CASE)
    return result


def _segments(directory: Path, *names: str) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    files = [directory / name for name in names]
    for path in files:
        path.write_bytes(f"fixture {path.name}".encode())
    return files


def _reports(db_dir: Path) -> list[str]:
    result = CliRunner().invoke(
        cli, ["report", CASE, "--db-dir", str(db_dir)], catch_exceptions=False
    )
    assert result.exit_code == 0, result.output
    paths = {}
    for line in result.output.splitlines():
        if line.strip().startswith(("Markdown:", "HTML:")):
            label, path = line.split(":", 1)
            paths[label.strip()] = Path(path.strip())
    return [paths[label].read_text() for label in ("Markdown", "HTML")]


def _recorded(db_dir: Path) -> dict[str, object]:
    with CaseDB.open(CASE, db_dir) as db:
        return {str(row["file_path"]): row["sha256"] for row in db.get_evidence_registry()}


@pytest.mark.parametrize("input_name", ["image.E01", "image.e02", None])
def test_catalog_and_reports_record_each_scoped_segment(
    db_dir: Path, tmp_path: Path, input_name: str | None
) -> None:
    evidence = tmp_path / "evidence"
    segments = _segments(evidence, "image.E01", "image.e02", "image.E03", "image.E04")
    other_dir = _segments(evidence / "other-dir", "image.E01", "image.E02")
    _segments(evidence, "IMAGE.E05", "image-copy.E05", "image.TXT")
    (evidence / "image.E05").mkdir()
    (evidence / "image.E06").symlink_to(other_dir[1])

    result = _scan(evidence / input_name if input_name else evidence)
    assert result["status"] == "success"
    groups = result["ewf_hash_coverage"]
    assert result["type_summary"]["disk_image"] == len(groups) == (1 if input_name else 2)
    assert groups[0]["anchor"] == str(segments[0])
    assert groups[0]["observed"] == groups[0]["hashed"] == 4
    assert groups[0]["missing_ranges"] == []
    expected = {
        str(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (segments if input_name else [*segments, *other_dir])
    }
    # Other recognized artifact types may still be cataloged on directory input.
    recorded = _recorded(db_dir)
    assert {
        path: digest
        for path, digest in recorded.items()
        if path.lower().endswith((".e01", ".e02", ".e03", ".e04", ".e05", ".e06"))
    } == expected
    for report in _reports(db_dir):
        assert "4 of 4 observed segment files hashed" in report
        assert "Acquisition completeness is unverified" in report
        assert "Tool calls recorded in the available JSONL audit log: 1." in report
        assert "Indexed sources: 0." in report
        for path, digest in expected.items():
            assert path in report
            assert digest in report


def test_hash_gap_rollover_unreadable_and_duplicates_survive_retry(
    db_dir: Path, tmp_path: Path
) -> None:
    evidence = tmp_path / "evidence"
    anchor, duplicate, unreadable, last_number, ea, fa = _segments(
        evidence, "image.E01", "image.e01", "image.E03", "image.E99", "image.eAa", "image.FAA"
    )
    _segments(evidence, "image.ENV")
    (unconfirmed,) = _segments(evidence, "image.EAB")
    ea.write_bytes(b"EVF\x09\r\n\xff\x00\x01" + (100).to_bytes(2, "little"))
    fa.write_bytes(b"EVF\x09\r\n\xff\x00\x01" + (776).to_bytes(2, "little"))
    real_open = os.open

    def deny_read(path: Path, flags: int, mode: int = 0o777) -> int:
        if path in (unreadable, unconfirmed):
            raise PermissionError("simulated denied read")
        return real_open(path, flags, mode)

    with patch.object(os, "open", side_effect=deny_read):
        result = _scan(evidence)
    assert result["status"] == "success"
    assert result["type_summary"]["disk_image"] == 1
    assert result["failed_files"] == [str(unreadable)]
    (group,) = result["ewf_hash_coverage"]
    assert group["missing_ranges"] == [(2, 2), (4, 98), (101, 775)]
    assert group["duplicate_ordinals"] == [1]
    assert group["discovery_failures"] == [str(unconfirmed)]
    assert group["hashed"] == 5
    assert group["observed"] == 6
    recorded = _recorded(db_dir)
    assert set(recorded) == {str(p) for p in (anchor, duplicate, last_number, ea, fa)}

    _segments(evidence, "image.E02")
    anchor.write_bytes(b"changed after scan")
    retry = _scan(evidence)
    assert retry["status"] == "case_exists"
    assert retry["ewf_hash_coverage"] == [group]
    assert _recorded(db_dir) == recorded

    for report in _reports(db_dir):
        assert "5 of 6 observed segment files hashed" in report
        assert "Missing segment ordinals" in report
        assert "Duplicate segment ordinals 1" in report
        assert "Hash failed for" in report
        assert str(unreadable) in report
        assert "Segment discovery could not inspect" in report
        assert str(unconfirmed) in report


def test_existing_registry_does_not_get_new_ingestion_provenance(
    db_dir: Path, tmp_path: Path
) -> None:
    anchor, second = _segments(tmp_path / "legacy", "image.E01", "image.E02")
    legacy_hash = hashlib.sha256(anchor.read_bytes()).hexdigest()
    with CaseDB.create(CASE, str(anchor), db_dir) as db:
        db.register_evidence_file(str(anchor), legacy_hash, anchor.stat().st_size)
    with sqlite3.connect(db_dir / f"{CASE}.db") as conn:
        conn.execute("DROP TABLE kv_store")

    for report in _reports(db_dir):
        assert "EWF segment coverage is unknown" in report
        assert legacy_hash in report
        assert str(second) not in report
    result = _scan(anchor)
    assert result["status"] == "case_exists"
    assert result["ewf_hash_coverage"] is None
    assert _recorded(db_dir) == {str(anchor): legacy_hash}


@pytest.mark.parametrize("direct", [True, False])
def test_confirmed_rollover_with_an_archive_extension_is_one_target(
    db_dir: Path, tmp_path: Path, direct: bool
) -> None:
    evidence = tmp_path / "evidence"
    anchor, continuation = _segments(evidence, "image.E01", "image.ZIP")
    continuation.write_bytes(b"EVF\x09\r\n\xff\x00\x01" + ZIP_ORDINAL.to_bytes(2, "little"))

    result = _scan(continuation if direct else evidence)
    assert result["status"] == "success"
    assert result["total_items"] == 1
    (group,) = result["ewf_hash_coverage"]
    assert group["anchor"] == str(anchor)
    assert group["hashed"] == group["observed"] == 2
    assert set(_recorded(db_dir)) == {str(anchor), str(continuation)}


@pytest.mark.parametrize("input_name", ["orphan.ZIP", "unrelated.zip", None])
def test_orphan_rollover_is_not_an_archive(
    db_dir: Path, tmp_path: Path, input_name: str | None
) -> None:
    evidence = tmp_path / "evidence"
    orphan, ordinary = _segments(evidence, "orphan.ZIP", "unrelated.zip")
    orphan.write_bytes(b"EVF\x09\r\n\xff\x00\x01" + ZIP_ORDINAL.to_bytes(2, "little"))
    with zipfile.ZipFile(ordinary, "w") as archive:
        archive.writestr("note.txt", "ordinary archive")
    result = _scan(evidence / input_name if input_name else evidence)
    assert result["status"] == "success"
    expected = set() if input_name == orphan.name else {str(ordinary)}
    assert result["total_items"] == len(expected)
    assert set(_recorded(db_dir)) == expected


@pytest.mark.parametrize("input_name", ["alias.E01", "alias.zip", "image.ZIP", None])
def test_ewf_symlinks_stay_out_of_the_registry(
    db_dir: Path, tmp_path: Path, input_name: str | None
) -> None:
    evidence = tmp_path / "evidence"
    (anchor,) = _segments(evidence, "image.E01")
    target, unrelated = _segments(tmp_path / "outside", "external.E01", "ordinary.zip")
    (evidence / "alias.E01").symlink_to(target)
    (evidence / "alias.zip").symlink_to(target)
    (evidence / "image.ZIP").symlink_to(unrelated)

    result = _scan(evidence / input_name if input_name else evidence)
    assert result["status"] == "success"
    assert result["total_items"] == (0 if input_name else 1)
    assert set(_recorded(db_dir)) == (set() if input_name else {str(anchor)})


@pytest.mark.parametrize("direct", [True, False])
def test_inaccessible_segment_metadata_preserves_known_hashes(
    db_dir: Path, tmp_path: Path, direct: bool
) -> None:
    evidence = tmp_path / "evidence"
    anchor, inaccessible, last = _segments(evidence, "image.E01", "image.E02", "image.E03")
    original_stat = Path.stat

    def deny_metadata(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if path == inaccessible and not follow_symlinks:
            raise PermissionError("simulated denied metadata")
        return original_stat(path, follow_symlinks=follow_symlinks)

    with patch.object(Path, "stat", deny_metadata):
        result = _scan(anchor if direct else evidence)
    assert result["status"] == "success"
    (group,) = result["ewf_hash_coverage"]
    assert group["discovery_failures"] == [str(inaccessible)]
    assert group["observed"] == group["hashed"] == 2
    assert set(_recorded(db_dir)) == {str(anchor), str(last)}
