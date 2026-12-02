"""Lifecycle evidence for reports rendered from a saved case."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mulder.audit import AuditLog
from mulder.db import CaseDB

RUN_ID_ENV = "MULDER_REPORT_RUN_ID"
RAW_HTML_WARNING = (
    "Self-contained HTML embeds raw evidence excerpts. Review before sharing "
    "and handle the file as evidence."
)
UNATTEMPTED = "No finalization call recorded for this investigation run."


def artifact_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifacts_match(attempt: Mapping[str, Any], directory: Path) -> bool:
    """Verify the recorded files, including HTML when it was produced."""
    artifacts = json.loads(attempt["artifacts"] or "{}")
    try:
        return bool(artifacts) and all(
            artifact_digest(directory / relative_path) == digest
            for relative_path, digest in artifacts.items()
        )
    except OSError:
        return False


def audit_prefix_matches(path: Path, size: int, digest: str) -> bool:
    """Validate the audited prefix while allowing later appends."""
    calculated = hashlib.sha256()
    if size == 0:
        return calculated.hexdigest() == digest
    try:
        with path.open("rb") as stream:
            remaining = size
            while remaining:
                chunk = stream.read(min(remaining, 1024 * 1024))
                if not chunk:
                    return False
                calculated.update(chunk)
                remaining -= len(chunk)
    except OSError:
        return False
    return calculated.hexdigest() == digest


def _attempt_audit_matches(attempt: Mapping[str, Any], db: CaseDB) -> bool:
    prefix = json.loads(attempt["audit_prefix"] or "null")
    return prefix is not None and audit_prefix_matches(
        db.db_path.with_suffix(".audit.jsonl"), *prefix
    )


def current_run_artifacts(case_id: str, directory: Path, run_id: str) -> list[Path]:
    """Return verified artifacts for this run's finalization of the saved case."""
    if not run_id or not (directory / f"{case_id}.db").is_file():
        return []
    with CaseDB(directory / f"{case_id}.db") as db:
        attempt = db.latest_report_attempt(run_id, successful=True)
        if (
            attempt
            and _attempt_audit_matches(attempt, db)
            and artifacts_match(attempt, directory)
            and attempt["snapshot"] == db.report_revisions()[0]
        ):
            return [directory / path for path in json.loads(attempt["artifacts"])]
    return []


def run_report_written(case_id: str, directory: Path, run_id: str) -> bool:
    return bool(current_run_artifacts(case_id, directory, run_id))


def report_provenance(
    db: CaseDB,
    audit: AuditLog,
    snapshot: int,
    run_id: str | None = None,
) -> list[str]:
    """Describe the recorded outcome without elevating an offline render."""
    latest = db.latest_report_attempt(run_id)
    success = db.latest_report_attempt(successful=True)
    notice = [
        f"Database snapshot export (offline rendering, without finalization). "
        f"Case revision {snapshot}."
    ]
    if latest and latest["status"] != "succeeded":
        status = latest["status"]
        if status == "running":
            notice.append(
                "Finalization attempt has no recorded completion (possibly interrupted)."
            )
        else:
            detail = "".join(c if c.isprintable() else " " for c in latest["detail"])
            detail = " ".join(detail.split())[:700]
            notice.append(
                detail if status == "unattempted" else f"Finalization {status}. {detail}"
            )
    if success:
        attempt = success["attempt_id"]
        if success["snapshot"] != snapshot or not _attempt_audit_matches(success, db):
            notice.append(f"Prior finalization is stale for this snapshot (attempt {attempt}).")
        elif artifacts_match(success, db.db_path.parent):
            notice.append(f"This case revision was successfully finalized (attempt {attempt}).")
            if not any(path.endswith(".html") for path in json.loads(success["artifacts"])):
                notice.append("The original export contains Markdown only.")
        else:
            notice.append(
                f"Finalization was recorded for this revision (attempt {attempt}), "
                "but one or more original artifacts are missing or changed."
            )
    elif any(
        row.get("tool_name") == "finalize_report" and row.get("status") in (None, "success")
        for row in audit.tool_call_entries()
    ):
        notice.append(
            "Historical audit records prior finalization. Its snapshot and artifacts "
            "are unverified."
        )
    elif latest is None:
        notice.append("Historical finalization outcome unknown.")
    return notice
