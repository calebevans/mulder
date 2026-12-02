"""Shared report writing for finalization, fallback, and offline export."""

from __future__ import annotations

import logging
import os
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple
from uuid import uuid4

from mulder.audit import AuditLog
from mulder.db import CaseDB
from mulder.models import CaseMetadataRow, Finding, Question, SourceRow
from mulder.report.provenance import report_provenance
from mulder.report.renderer import ReportRenderer

_MAX_WINDOWS = 50
logger = logging.getLogger(__name__)


class WrittenReport(NamedTuple):
    """Paths, counts and provenance for one export."""

    markdown: Path
    html: Path | None
    html_error: str
    findings: int
    sources: int
    provenance: Sequence[str]


def render_case_report(
    db: CaseDB,
    case_metadata: CaseMetadataRow,
    findings: list[Finding],
    sources: list[SourceRow],
    questions: list[Question],
    audit: AuditLog,
    revisions: tuple[int, int, int | None],
    provenance: Sequence[str],
    *,
    kind: str,
    export_id: str,
    incomplete: Sequence[str] = (),
) -> WrittenReport:
    """Render and publish a unique pair of reports without replacing earlier files."""
    snapshot, findings_revision, narrative_revision = revisions
    audit_path = db.db_path.with_suffix(".audit.jsonl")
    bulk_windows = db.get_capped_windows_by_sources([s.source_name for s in sources], _MAX_WINDOWS)
    source_windows = {
        name: [
            {
                "line_start": w.line_start,
                "line_end": w.line_end,
                "event_time": w.event_time,
                "raw_text": w.raw_text,
                "total": total,
                "truncated": total > _MAX_WINDOWS,
            }
            for w in windows
        ]
        for name, (windows, total) in bulk_windows.items()
    }
    renderer = ReportRenderer()
    context = renderer.build_context(
        case_metadata=case_metadata,
        findings=findings,
        audit_summary=audit.summary(),
        audit_log_path=audit_path,
        audit_entries=audit.snapshot_entries,
        sources_list=sources,
        evidence_integrity=db.get_evidence_registry(),
        source_windows=source_windows,
        enrichment_windows=[
            {"raw_text": w.raw_text} for w in db.get_windows_by_source("enrichment.iocs")
        ],
        incomplete=incomplete,
        questions=questions,
        cut_short=db.get_cut_short(),
        unanalysed=db.get_unanalysed(),
        provenance=provenance,
        narrative_revisions=(findings_revision, narrative_revision),
    )
    if db.report_revisions()[0] != snapshot:
        raise RuntimeError("Case changed during report generation. Retry the export.")

    md_text = renderer._render_markdown(context)
    html_error = ""
    try:
        html_text = renderer._render_html(context)
    except Exception as exc:
        logger.warning("HTML report rendering failed", exc_info=True)
        html_text = None
        html_error = str(exc) or type(exc).__name__

    root = db.db_path.with_suffix(".reports")
    root.mkdir(mode=0o700, exist_ok=True)
    directory = root / f"{kind}-{export_id}"
    # Stage both formats before exposing either. Each export has its own
    # directory so a retry or interrupted write cannot replace prior reports.
    stage = root / f".{directory.name}.tmp"
    md_name = f"{db.db_path.stem}.report.md"
    html_name = f"{db.db_path.stem}.report.html"
    stage.mkdir(mode=0o700)
    try:
        for name, content in ((md_name, md_text), (html_name, html_text)):
            if content is None:
                continue
            with (stage / name).open("w", encoding="utf-8") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        os.rename(stage, directory)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    return WrittenReport(
        directory / md_name,
        directory / html_name if html_text is not None else None,
        html_error,
        len(findings),
        len(sources),
        provenance,
    )


def write_case_report(
    case_id: str,
    db_dir: Path,
    incomplete: Sequence[str] = (),
    *,
    run_id: str | None = None,
) -> WrittenReport:
    """Render an offline snapshot or an investigation's incomplete fallback."""
    with CaseDB(db_dir / f"{case_id}.db") as db:
        revisions = db.report_revisions()
        audit = AuditLog(db.db_path.with_suffix(".audit.jsonl"), capture_snapshot=True)
        return render_case_report(
            db,
            db.get_case_metadata(),
            db.get_findings(),
            db.get_sources(),
            db.get_questions(),
            audit,
            revisions,
            report_provenance(db, audit, revisions[0], run_id),
            kind="partial" if incomplete else "offline",
            export_id=uuid4().hex,
            incomplete=incomplete,
        )
