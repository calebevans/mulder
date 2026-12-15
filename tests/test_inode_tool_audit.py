"""The audit entry of an inode tool keeps the image path it was given."""

from __future__ import annotations

import subprocess
from unittest.mock import MagicMock

import pytest

import mulder.server.app as app
import mulder.server.tools.tsk as tsk
from mulder.audit import AuditLog
from mulder.db import CaseDB

IMAGE = "/evidence/hostB.E01"


@pytest.mark.parametrize("outcome", ["success", "exit_code", "timeout", "no_binary"])
@pytest.mark.parametrize("tool", ["extract_file_by_inode", "get_file_metadata"])
def test_the_image_is_in_the_audit_entry(
    tool: str,
    outcome: str,
    tmp_case_db: CaseDB,
    tmp_audit_log: AuditLog,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = app.ServerContext(
        case_id="test-case", db=tmp_case_db, correlator=MagicMock(), audit=tmp_audit_log
    )
    monkeypatch.setattr(app, "_ctx", ctx)

    def run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str | bytes]:
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(cmd, 1)
        text = "Created: 2015-03-25"
        return subprocess.CompletedProcess(
            cmd, int(outcome == "exit_code"), text if kwargs.get("text") else text.encode(), None
        )

    found = None if outcome == "no_binary" else "/usr/bin/tsk"
    monkeypatch.setattr("mulder.server.tools.tsk.shutil.which", lambda _: found)
    monkeypatch.setattr("mulder.server.tools.tsk.subprocess.run", run)
    monkeypatch.setattr(tsk, "_resolve_image_and_offset", lambda _: (IMAGE, 0, "ntfs"))

    app._tool_dispatch_sync[tool](inode=41, image_path=IMAGE)

    (entry,) = tmp_audit_log.tool_call_entries()
    assert entry["params"] == {"inode": 41, "filesystem_type": None, "image_path": IMAGE}
    assert entry.get("status") == (None if outcome == "success" else "error")
