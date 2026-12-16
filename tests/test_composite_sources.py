"""Composite tools see the sources indexed before each call."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

import mulder.server.app as app
from mulder.audit import AuditLog
from mulder.db import CaseDB
from mulder.server.extract_helpers import extract_and_index
from mulder.server.tools.composite.core import _get_cached_sources, _invalidate_sources_cache


@pytest.fixture(autouse=True)
def case(
    tmp_path: Path,
    tmp_case_db: CaseDB,
    tmp_audit_log: AuditLog,
    monkeypatch: pytest.MonkeyPatch,
) -> CaseDB:
    ctx = app.ServerContext(
        case_id="test-case", db=tmp_case_db, correlator=MagicMock(), audit=tmp_audit_log
    )
    monkeypatch.setattr(app, "_ctx", ctx)
    monkeypatch.setattr(app, "_cfg", app.ServerConfig(db_dir=tmp_path / "cases"))
    return tmp_case_db


def find_file_staging() -> dict[str, Any]:
    result: dict[str, Any] = app._tool_dispatch_sync["find_file_staging"]()
    return result


def index_file_list() -> None:
    extract_and_index(
        "r/r 41-128-1:\tUsers/kim/AppData/Local/Temp/backup.zip",
        "tsk.filelist",
        "/evidence/host.E01",
        "sleuthkit",
    )


def test_a_source_indexed_between_two_calls_is_read() -> None:
    before = find_file_staging()
    index_file_list()
    after = find_file_staging()

    assert before["result_count"] == 0
    assert "tsk.filelist" in {m["source"] for m in before["missing_sources"]}
    assert after["result_count"] > 0
    assert "tsk.filelist" not in {m["source"] for m in after["missing_sources"]}


@pytest.mark.parametrize(
    "tool",
    [
        "analyze_execution_timeline",
        "assess_recovery",
        "correlate_pcap_with_host",
        "find_data_exfiltration_indicators",
        "find_defense_evasion",
        "find_execution_evidence",
        "find_file_staging",
        "find_lateral_movement_indicators",
        "find_persistence_mechanisms",
        "find_suspicious_processes",
        "reconstruct_execution_chains",
    ],
)
def test_each_call_reads_the_sources_once(
    tool: str, case: CaseDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    _get_cached_sources()
    reads = 0
    get_sources = case.get_sources

    def counted() -> list[Any]:
        nonlocal reads
        reads += 1
        return get_sources()

    monkeypatch.setattr(case, "get_sources", counted)
    app._tool_dispatch_sync[tool]()

    assert reads == 1


def test_a_call_does_not_use_the_sources_read_by_an_earlier_call(
    case: CaseDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    get_sources = case.get_sources
    a_read, b_read, a_done = threading.Event(), threading.Event(), threading.Event()

    def get_sources_a_last() -> list[Any]:
        sources = get_sources()
        if threading.current_thread().name == "a":
            a_read.set()
            b_read.wait(5)
        return sources

    monkeypatch.setattr(case, "get_sources", get_sources_a_last)
    seen: list[set[str]] = []

    def call_a() -> None:
        _invalidate_sources_cache()
        _get_cached_sources()
        a_done.set()

    def call_b() -> None:
        _invalidate_sources_cache()
        _get_cached_sources()
        b_read.set()
        a_done.wait(5)
        seen.append({s.source_name for s in _get_cached_sources()})

    a = threading.Thread(target=call_a, name="a")
    a.start()
    a_read.wait(5)
    index_file_list()
    b = threading.Thread(target=call_b, name="b")
    b.start()
    a.join(5)
    b.join(5)

    assert len(seen) == 1
    assert "tsk.filelist" in seen[0]
