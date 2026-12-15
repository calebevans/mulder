"""parse_autoruns reads this case's CSV files, not another case's."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

import mulder.server.app as app
from mulder.audit import AuditLog
from mulder.db import CaseDB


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


def autoruns_csv(path: Path, entry: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"Time,Entry Location,Entry,Enabled\n20150325,HKLM\\Run,{entry},enabled\n")
    return path


def parse_autoruns() -> dict[str, Any]:
    result: dict[str, Any] = app._tool_dispatch_sync["parse_autoruns"]()
    return result


def test_a_csv_extracted_for_another_case_is_not_read(tmp_path: Path, case: CaseDB) -> None:
    autoruns_csv(tmp_path / "cases/extracted/other-case/hostA.zip/autorunsc.csv", "updater")

    assert parse_autoruns()["status"] == "error"
    assert not case.get_sources()


def test_a_csv_extracted_for_this_case_is_read(tmp_path: Path, case: CaseDB) -> None:
    own = autoruns_csv(tmp_path / "cases/extracted/test-case/hostB.zip/autorunsc.csv", "backup")
    autoruns_csv(tmp_path / "cases/extracted/other-case/hostA.zip/autorunsc.csv", "updater")

    assert parse_autoruns()["status"] == "success"
    assert [s.source_path for s in case.get_sources()] == [str(own)]
