"""parse_prefetch and get_amcache return what the extraction tools indexed."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

import mulder.server.app as app
from mulder.audit import AuditLog
from mulder.db import CaseDB
from mulder.server.extract_helpers import extract_and_index


@pytest.mark.parametrize(
    ("tool", "source"), [("parse_prefetch", "ez.prefetch"), ("get_amcache", "ez.amcache")]
)
def test_the_extracted_artifact_is_returned(
    tool: str,
    source: str,
    tmp_case_db: CaseDB,
    tmp_audit_log: AuditLog,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = app.ServerContext(
        case_id="test-case", db=tmp_case_db, correlator=MagicMock(), audit=tmp_audit_log
    )
    monkeypatch.setattr(app, "_ctx", ctx)
    extract_and_index("ControlSet001\\Services", "registry.system", "/e/host.E01", "regripper")
    extract_and_index("2015-03-25,ERASER.EXE,3", source, "/e/host.E01", "eztools")

    result: dict[str, Any] = app._tool_dispatch_sync[tool]()

    assert result["source"] == source
    assert [w["raw_text"] for w in result["results"]] == ["2015-03-25,ERASER.EXE,3"]
