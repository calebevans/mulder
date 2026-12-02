"""Tests for finalize_report hard gates, check_finalize_readiness, track_progress.

Tests the pure gate evaluation logic directly via _evaluate_finalize_gates,
and verifies tool-level behavior by calling the underlying sync functions
via ``_tool_dispatch_sync`` (bypassing the async MCP wrapper).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

import mulder.server.tools.findings  # noqa: F401 ensure tools are registered
import mulder.server.tools.review  # noqa: F401
from mulder.audit import AuditLog
from mulder.cli import cli
from mulder.db import CaseDB
from mulder.models import AuditSummary, CaseMetadataRow, Finding, SourceRow
from mulder.report.provenance import RUN_ID_ENV, current_run_artifacts, run_report_written
from mulder.server.app import _tool_dispatch_sync
from mulder.server.tools.findings import _evaluate_finalize_gates


def _make_finding(
    finding_id: str = "f_001",
    title: str = "Suspicious process",
    severity: str = "high",
    event_time_start: str | None = "2025-01-15T08:00:00Z",
    sources: list[str] | None = None,
) -> Finding:
    """Build a minimal Finding for gate tests."""
    return Finding(
        finding_id=finding_id,
        case_id="test-case",
        title=title,
        description="test description",
        severity=severity,  # type: ignore[arg-type]
        confidence="confirmed",
        evidence_refs=["tc_aabbccdd"],
        sources=sources or ["volatility.pslist"],
        event_time_start=event_time_start,
        submitted_at="2025-01-15T12:00:00Z",
    )


def _make_metadata(narrative: str | None = "Full investigation report.") -> CaseMetadataRow:
    """Build a CaseMetadataRow with optional narrative."""
    return CaseMetadataRow(
        case_id="test-case",
        ingested_at="2025-01-15T00:00:00Z",
        evidence_root="/evidence",
        extractor_versions={},
        narrative=narrative,
    )


def _make_source(name: str = "volatility.pslist", line_count: int = 42) -> SourceRow:
    """Build a SourceRow for gate tests."""
    return SourceRow(
        source_id=1,
        case_id="test-case",
        source_name=name,
        source_path="/evidence/mem.mem",
        source_hash="abc123",
        extractor="volatility",
        line_count=line_count,
    )


def _make_audit_summary(
    tool_call_counts: dict[str, int] | None = None,
) -> AuditSummary:
    """Build an AuditSummary with specified tool call counts."""
    counts = tool_call_counts or {
        "audit_evidence_coverage": 1,
        "audit_tool_coverage": 1,
    }
    return AuditSummary(
        total_tool_calls=sum(counts.values()),
        total_findings=0,
        tool_call_counts=counts,
        total_duration_ms=0.0,
        first_timestamp="",
        last_timestamp="",
    )


def _passing_gate_inputs() -> tuple[list[Finding], CaseMetadataRow, list[SourceRow], AuditSummary]:
    """Return inputs where all gates pass."""
    findings = [
        _make_finding("f_001", "Proc A", sources=["volatility.pslist"]),
        _make_finding("f_002", "Proc B", sources=["volatility.netscan"]),
        _make_finding("f_003", "Proc C", sources=["tsk.fls"]),
    ]
    metadata = _make_metadata("Full report narrative.")
    sources = [
        _make_source("volatility.pslist", 10),
        _make_source("volatility.netscan", 20),
        _make_source("tsk.fls", 30),
    ]
    audit = _make_audit_summary()
    return findings, metadata, sources, audit


class TestGateMinimumFindings:
    """Gate 2: At least 3 non-negative findings required."""

    def test_passes_with_three_findings(self) -> None:
        findings, metadata, sources, audit = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "minimum_findings")
        assert gate["passed"] is True

    def test_fails_with_fewer_than_three(self) -> None:
        findings = [_make_finding("f_001"), _make_finding("f_002")]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), [_make_source()], _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "minimum_findings")
        assert gate["passed"] is False
        assert "2 non-negative" in str(gate["detail"])

    def test_negative_findings_excluded(self) -> None:
        """Negative findings should not count toward the minimum."""
        findings = [
            _make_finding("f_001"),
            _make_finding("f_002"),
            _make_finding("f_003", title="[NEGATIVE] No malware found"),
        ]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), [_make_source()], _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "minimum_findings")
        assert gate["passed"] is False

    def test_passes_with_mix_of_negative_and_positive(self) -> None:
        findings = [
            _make_finding("f_001"),
            _make_finding("f_002"),
            _make_finding("f_003"),
            _make_finding("f_004", title="[NEGATIVE] Clean system"),
        ]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), [_make_source()], _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "minimum_findings")
        assert gate["passed"] is True


class TestGateTimestampCoverage:
    """Gate 3: All non-negative findings must have event_time_start."""

    def test_passes_when_all_have_timestamps(self) -> None:
        findings, metadata, sources, audit = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "timestamp_coverage")
        assert gate["passed"] is True

    def test_fails_when_missing_timestamps(self) -> None:
        findings = [
            _make_finding("f_001", event_time_start="2025-01-15T08:00:00Z"),
            _make_finding("f_002", event_time_start=None),
            _make_finding("f_003"),
        ]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), [_make_source()], _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "timestamp_coverage")
        assert gate["passed"] is False
        assert "1 non-negative finding(s)" in str(gate["detail"])

    def test_negative_findings_not_checked(self) -> None:
        """Negative findings without timestamps should not fail this gate."""
        findings = [
            _make_finding("f_001"),
            _make_finding("f_002"),
            _make_finding("f_003"),
            _make_finding("f_004", title="[NEGATIVE] Clean", event_time_start=None),
        ]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), [_make_source()], _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "timestamp_coverage")
        assert gate["passed"] is True


class TestGateNarrativeSubmitted:
    """Gate 4: case_metadata must have a narrative."""

    def test_passes_with_narrative(self) -> None:
        findings, metadata, sources, audit = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "narrative_submitted")
        assert gate["passed"] is True

    def test_fails_without_narrative(self) -> None:
        metadata = _make_metadata(narrative=None)
        findings, _, sources, audit = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "narrative_submitted")
        assert gate["passed"] is False

    def test_fails_with_whitespace_only_narrative(self) -> None:
        metadata = _make_metadata(narrative="   ")
        findings, _, sources, audit = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "narrative_submitted")
        assert gate["passed"] is False


class TestGateAuditToolsCalled:
    """Gate 5: Both audit tools must appear in the audit log."""

    def test_passes_when_both_called(self) -> None:
        findings, metadata, sources, audit = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "audit_tools_called")
        assert gate["passed"] is True

    def test_fails_when_evidence_audit_missing(self) -> None:
        audit = _make_audit_summary({"audit_tool_coverage": 1})
        findings, metadata, sources, _ = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "audit_tools_called")
        assert gate["passed"] is False
        assert "audit_evidence_coverage" in str(gate["detail"])

    def test_fails_when_tool_audit_missing(self) -> None:
        audit = _make_audit_summary({"audit_evidence_coverage": 1})
        findings, metadata, sources, _ = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "audit_tools_called")
        assert gate["passed"] is False
        assert "audit_tool_coverage" in str(gate["detail"])

    def test_fails_when_neither_called(self) -> None:
        audit = _make_audit_summary({"search": 5})
        findings, metadata, sources, _ = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "audit_tools_called")
        assert gate["passed"] is False


class TestGateEvidenceCitationCoverage:
    """Gate 5: distinct evidence-bearing sources cited; advisory below 25%,
    blocking only under the absolute floor of 3 cited sources."""

    def test_passes_when_all_cited(self) -> None:
        findings, metadata, sources, audit = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "evidence_citation_coverage")
        assert gate["passed"] is True
        assert "advisory" not in gate
        assert "100.0% of evidence sources cited (3/3" in str(gate["detail"])

    def test_low_coverage_is_advisory_not_blocking(self) -> None:
        """Three cited sources out of many: passes, flagged advisory, figure kept."""
        findings = [_make_finding("f_001", sources=["src_a", "src_b", "src_c"])] * 3
        sources = [_make_source(f"src_{i}", 10) for i in "abcdefghijklmnop"]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), sources, _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "evidence_citation_coverage")
        assert gate["passed"] is True
        assert gate["advisory"] is True
        assert "18.8% of evidence sources cited (3/16" in str(gate["detail"])
        assert "do NOT create findings" in str(gate["detail"])

    def test_blocks_below_absolute_floor(self) -> None:
        """Fewer than 3 distinct cited sources blocks whatever the breadth."""
        findings = [_make_finding("f_001", sources=["src_a", "src_b"])] * 3
        sources = [_make_source(f"src_{i}", 10) for i in "abcde"]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), sources, _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "evidence_citation_coverage")
        assert gate["passed"] is False
        assert "advisory" not in gate
        assert "Only 2 distinct evidence source(s) cited" in str(gate["detail"])

    def test_floor_scales_down_to_tiny_cases(self) -> None:
        """Two evidence sources, both cited: cannot be asked for a third."""
        findings = [_make_finding("f_001", sources=["src_a", "src_b"])] * 3
        sources = [_make_source("src_a", 10), _make_source("src_b", 10)]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), sources, _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "evidence_citation_coverage")
        assert gate["passed"] is True
        assert "advisory" not in gate

    def test_denominator_is_distinct_evidence_names(self) -> None:
        """Repeated rows and auxiliary sources do not inflate the denominator.

        Mirrors the K3 v2 shape: one hive name per device, one row per
        registry query, stats/manifests, and the run's own derived outputs.
        """
        findings = [
            _make_finding("f_001", sources=["registry.sam", "bulk.url", "tsk.filelist"])
        ] * 3
        sources = [
            _make_source("registry.sam", 186),
            _make_source("registry.sam", 7),
            _make_source("registry.sam", 7),
            _make_source("bulk.url", 500),
            _make_source("bulk.url", 20),
            _make_source("tsk.filelist", 900),
            _make_source("ez.mft", 300),
            # auxiliary: excluded from the denominator entirely
            _make_source("registry.query.software", 1),
            _make_source("registry.query.software", 1),
            _make_source("registry.query.system.informant", 1),
            _make_source("plaso.stats", 672820),
            _make_source("evtx.manifest", 54),
            _make_source("appfiles.users.appdata.manifest.json", 23),
            _make_source("bulk.bulk_extractor", 1),
            _make_source("bulk.duplicates", 12),
            _make_source("composite.correlation", 1),
            _make_source("enrichment.iocs", 60),
            _make_source("binwalk.scan", 0),
        ]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), sources, _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "evidence_citation_coverage")
        assert gate["passed"] is True
        assert "advisory" not in gate
        assert "75.0% of evidence sources cited (3/4 distinct names)" in str(gate["detail"])

    def test_empty_sources_skipped(self) -> None:
        """Sources with line_count=0 should not count toward coverage."""
        findings = [
            _make_finding("f_001", sources=["src_a"]),
            _make_finding("f_002", sources=["src_a"]),
            _make_finding("f_003", sources=["src_a"]),
        ]
        sources = [
            _make_source("src_a", 10),
            _make_source("src_empty", 0),
        ]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), sources, _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "evidence_citation_coverage")
        assert gate["passed"] is True

    def test_passes_with_no_non_empty_sources(self) -> None:
        """When all sources are empty, the gate should pass."""
        findings, metadata, _, audit = _passing_gate_inputs()
        sources = [_make_source("empty", 0)]
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        gate = next(g for g in gates if g["name"] == "evidence_citation_coverage")
        assert gate["passed"] is True

    def test_blank_citation_does_not_cite_every_source(self) -> None:
        """A finding whose only source is "" cites nothing, so the floor still blocks."""
        findings = [_make_finding(f"f_00{i}", sources=[""]) for i in (1, 2, 3)]
        sources = [_make_source(f"src_{i}", 10) for i in "abcde"]
        gates = _evaluate_finalize_gates(
            findings, _make_metadata(), sources, _make_audit_summary()
        )
        gate = next(g for g in gates if g["name"] == "evidence_citation_coverage")
        assert gate["passed"] is False
        assert "Only 0 distinct evidence source(s) cited" in str(gate["detail"])


class TestAllGatesPass:
    """Integration: verify that a well-formed investigation passes all gates."""

    def test_all_gates_pass(self) -> None:
        findings, metadata, sources, audit = _passing_gate_inputs()
        gates = _evaluate_finalize_gates(findings, metadata, sources, audit)
        assert len(gates) == 5
        for gate in gates:
            assert gate["passed"] is True, f"Gate '{gate['name']}' unexpectedly failed"


def _mock_ctx(
    tmp_path: Path,
    findings: list[Finding] | None = None,
    narrative: str | None = "Full report.",
    sources: list[SourceRow] | None = None,
    audit_tool_calls: list[tuple[str, str]] | None = None,
) -> Any:
    """Build a mock ServerContext backed by a real CaseDB and AuditLog."""
    db = CaseDB.create(case_id="test-case", evidence_root="/evidence", db_dir=tmp_path)

    if findings:
        for f in findings:
            db.insert_finding(f)

    if narrative:
        db.set_narrative(narrative)

    if sources:
        for src in sources:
            db.register_source(
                source_name=src.source_name,
                source_path=src.source_path,
                source_hash=src.source_hash,
                extractor=src.extractor,
                line_count=src.line_count,
            )

    audit = AuditLog(tmp_path / "test-case.audit.jsonl")
    if audit_tool_calls:
        for tc_id, tool_name in audit_tool_calls:
            audit.log_tool_call(tc_id, tool_name, {}, "sha256:x", duration_ms=10)

    ctx = MagicMock()
    ctx.db = db
    ctx.audit = audit
    return ctx, db


class TestCheckFinalizeReadiness:
    """Tool-level tests for check_finalize_readiness."""

    def test_reports_ready_when_all_pass(self, tmp_path: Path) -> None:
        findings = [
            _make_finding("f_001", sources=["src_a"]),
            _make_finding("f_002", sources=["src_a"]),
            _make_finding("f_003", sources=["src_a"]),
        ]
        sources = [_make_source("src_a", 10)]
        ctx, db = _mock_ctx(
            tmp_path,
            findings=findings,
            narrative="Report.",
            sources=sources,
            audit_tool_calls=[
                ("tc_ev", "audit_evidence_coverage"),
                ("tc_tc", "audit_tool_coverage"),
            ],
        )
        fn = _tool_dispatch_sync["check_finalize_readiness"]
        try:
            with patch("mulder.server.tools.review.get_ctx", return_value=ctx):
                result = fn()
            assert result["ready_to_finalize"] is True
            assert result["status"] == "success"
        finally:
            db.close()

    def test_reports_not_ready_when_gates_fail(self, tmp_path: Path) -> None:
        ctx, db = _mock_ctx(tmp_path, findings=[], narrative=None, sources=[], audit_tool_calls=[])
        fn = _tool_dispatch_sync["check_finalize_readiness"]
        try:
            with patch("mulder.server.tools.review.get_ctx", return_value=ctx):
                result = fn()
            assert result["ready_to_finalize"] is False
            gates = result["gates"]
            assert isinstance(gates, list)
            failing = [g for g in gates if not g["passed"]]
            assert len(failing) > 0
        finally:
            db.close()


class TestTrackProgress:
    """Tool-level tests for track_progress."""

    def test_stores_and_returns_summary(self, tmp_path: Path) -> None:
        ctx, db = _mock_ctx(tmp_path)
        fn = _tool_dispatch_sync["track_progress"]
        try:
            with patch("mulder.server.tools.review.get_ctx", return_value=ctx):
                result = fn(
                    system_name="memory",
                    tools_completed=["run_volatility"],
                    questions_addressed=["Q1"],
                    notes="done",
                )
            assert result["status"] == "accepted"
            assert result["system_name"] == "memory"
            summary = result["progress_summary"]
            assert isinstance(summary, dict)
            systems = summary["systems_analyzed"]
            assert isinstance(systems, list)
            assert "memory" in systems

            records = db.get_all_progress()
            assert len(records) == 1
            assert records[0]["system_name"] == "memory"
        finally:
            db.close()

    def test_multiple_progress_records(self, tmp_path: Path) -> None:
        ctx, db = _mock_ctx(tmp_path)
        fn = _tool_dispatch_sync["track_progress"]
        try:
            with patch("mulder.server.tools.review.get_ctx", return_value=ctx):
                fn("memory", ["run_volatility"], ["Q1"])
                result = fn("disk", ["run_fls"], ["Q2", "Q3"])

            summary = result["progress_summary"]
            assert summary["total_progress_records"] == 2
            assert summary["systems_analyzed"] == ["disk", "memory"]
        finally:
            db.close()


class TestGetInvestigationSummaryEnrichment:
    """Test the new remaining_work, ready_to_finalize, finalize_blockers fields."""

    def test_includes_blockers_when_incomplete(self, tmp_path: Path) -> None:
        ctx, db = _mock_ctx(tmp_path, findings=[], narrative=None, sources=[], audit_tool_calls=[])
        fn = _tool_dispatch_sync["get_investigation_summary"]
        try:
            with patch("mulder.server.tools.review.get_ctx", return_value=ctx):
                result = fn()
            assert result["ready_to_finalize"] is False
            assert isinstance(result["finalize_blockers"], list)
            assert len(result["finalize_blockers"]) > 0
        finally:
            db.close()

    def test_shows_ready_when_complete(self, tmp_path: Path) -> None:
        findings = [
            _make_finding("f_001", sources=["src_a"]),
            _make_finding("f_002", sources=["src_a"]),
            _make_finding("f_003", sources=["src_a"]),
        ]
        sources = [_make_source("src_a", 10)]
        ctx, db = _mock_ctx(
            tmp_path,
            findings=findings,
            narrative="Report.",
            sources=sources,
            audit_tool_calls=[
                ("tc_ev", "audit_evidence_coverage"),
                ("tc_tc", "audit_tool_coverage"),
            ],
        )
        fn = _tool_dispatch_sync["get_investigation_summary"]
        try:
            with patch("mulder.server.tools.review.get_ctx", return_value=ctx):
                result = fn()
            assert result["ready_to_finalize"] is True
            assert result["finalize_blockers"] == "none"
        finally:
            db.close()

    def test_remaining_work_lists_missing_narrative(self, tmp_path: Path) -> None:
        findings = [_make_finding("f_001"), _make_finding("f_002"), _make_finding("f_003")]
        ctx, db = _mock_ctx(
            tmp_path,
            findings=findings,
            narrative=None,
            audit_tool_calls=[
                ("tc_ev", "audit_evidence_coverage"),
                ("tc_tc", "audit_tool_coverage"),
            ],
        )
        fn = _tool_dispatch_sync["get_investigation_summary"]
        try:
            with patch("mulder.server.tools.review.get_ctx", return_value=ctx):
                result = fn()
            remaining = result["remaining_work"]
            assert isinstance(remaining, list)
            assert any("narrative" in str(item).lower() for item in remaining)
        finally:
            db.close()

    def test_remaining_work_lists_missing_audit_tools(self, tmp_path: Path) -> None:
        findings = [_make_finding("f_001"), _make_finding("f_002"), _make_finding("f_003")]
        ctx, db = _mock_ctx(tmp_path, findings=findings, narrative="Report.", audit_tool_calls=[])
        fn = _tool_dispatch_sync["get_investigation_summary"]
        try:
            with patch("mulder.server.tools.review.get_ctx", return_value=ctx):
                result = fn()
            remaining = result["remaining_work"]
            assert isinstance(remaining, list)
            assert any("audit_evidence_coverage" in str(item) for item in remaining)
            assert any("audit_tool_coverage" in str(item) for item in remaining)
        finally:
            db.close()


class TestFinalizeReportGateBlocking:
    """Verify finalize_report returns blocked status for each failing gate."""

    def test_blocks_on_minimum_findings(self, tmp_path: Path) -> None:
        findings = [_make_finding("f_001")]
        ctx, db = _mock_ctx(
            tmp_path,
            findings=findings,
            narrative="Report.",
            audit_tool_calls=[
                ("tc_ev", "audit_evidence_coverage"),
                ("tc_tc", "audit_tool_coverage"),
            ],
        )
        fn = _tool_dispatch_sync["finalize_report"]
        try:
            with (
                patch("mulder.server.tools.findings.get_ctx", return_value=ctx),
                patch("mulder.server.tools.findings.get_job_store", side_effect=RuntimeError),
            ):
                result = fn()
            assert result["status"] == "blocked"
            assert "minimum_findings" in str(result["error_message"])
        finally:
            db.close()

    def test_blocks_on_missing_narrative(self, tmp_path: Path) -> None:
        findings = [
            _make_finding("f_001", sources=["src_a"]),
            _make_finding("f_002", sources=["src_a"]),
            _make_finding("f_003", sources=["src_a"]),
        ]
        sources = [_make_source("src_a", 10)]
        ctx, db = _mock_ctx(
            tmp_path,
            findings=findings,
            narrative=None,
            sources=sources,
            audit_tool_calls=[
                ("tc_ev", "audit_evidence_coverage"),
                ("tc_tc", "audit_tool_coverage"),
            ],
        )
        fn = _tool_dispatch_sync["finalize_report"]
        try:
            with (
                patch("mulder.server.tools.findings.get_ctx", return_value=ctx),
                patch("mulder.server.tools.findings.get_job_store", side_effect=RuntimeError),
            ):
                result = fn()
            assert result["status"] == "blocked"
            assert "narrative_submitted" in str(result["error_message"])
        finally:
            db.close()

    def test_blocks_on_missing_audit_tools(self, tmp_path: Path) -> None:
        findings = [
            _make_finding("f_001", sources=["src_a"]),
            _make_finding("f_002", sources=["src_a"]),
            _make_finding("f_003", sources=["src_a"]),
        ]
        sources = [_make_source("src_a", 10)]
        ctx, db = _mock_ctx(
            tmp_path,
            findings=findings,
            narrative="Report.",
            sources=sources,
            audit_tool_calls=[],
        )
        fn = _tool_dispatch_sync["finalize_report"]
        try:
            with (
                patch("mulder.server.tools.findings.get_ctx", return_value=ctx),
                patch("mulder.server.tools.findings.get_job_store", side_effect=RuntimeError),
            ):
                result = fn()
            assert result["status"] == "blocked"
            assert "audit_tools_called" in str(result["error_message"])
        finally:
            db.close()

    def test_blocks_on_missing_timestamps(self, tmp_path: Path) -> None:
        findings = [
            _make_finding("f_001", event_time_start="2025-01-15T08:00:00Z", sources=["src_a"]),
            _make_finding("f_002", event_time_start=None, sources=["src_a"]),
            _make_finding("f_003", sources=["src_a"]),
        ]
        sources = [_make_source("src_a", 10)]
        ctx, db = _mock_ctx(
            tmp_path,
            findings=findings,
            narrative="Report.",
            sources=sources,
            audit_tool_calls=[
                ("tc_ev", "audit_evidence_coverage"),
                ("tc_tc", "audit_tool_coverage"),
            ],
        )
        fn = _tool_dispatch_sync["finalize_report"]
        try:
            with (
                patch("mulder.server.tools.findings.get_ctx", return_value=ctx),
                patch("mulder.server.tools.findings.get_job_store", side_effect=RuntimeError),
            ):
                result = fn()
            assert result["status"] == "blocked"
            assert "timestamp_coverage" in str(result["error_message"])
        finally:
            db.close()


@pytest.fixture
def report_case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    findings = [
        _make_finding(f"f_{i:03}", title=title, sources=["src_a"])
        for i, title in enumerate(("Data staging", "Second finding", "Third finding"), 1)
    ]
    ctx, db = _mock_ctx(
        tmp_path,
        findings=findings,
        sources=[_make_source("src_a", 10)],
        audit_tool_calls=[
            ("tc_ev", "audit_evidence_coverage"),
            ("tc_tc", "audit_tool_coverage"),
        ],
    )
    monkeypatch.setenv(RUN_ID_ENV, "report-run")
    with (
        db,
        patch("mulder.server.tools.findings.get_ctx", return_value=ctx),
        patch("mulder.server.tools.findings.get_job_store", side_effect=RuntimeError),
    ):
        yield ctx, db


def _offline(directory: Path) -> tuple[str, str, str]:
    result = CliRunner().invoke(
        cli, ["report", "test-case", "--db-dir", str(directory)], catch_exceptions=False
    )
    assert result.exit_code == 0
    paths = {}
    for line in result.output.splitlines():
        if line.strip().startswith(("Markdown:", "HTML:")):
            name, path = line.split(":", 1)
            paths[name.strip()] = Path(path.strip())
    return result.output, paths["Markdown"].read_text(), paths["HTML"].read_text()


def test_finalization_retry_reopen_staleness_and_preservation(
    tmp_path: Path, report_case: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, db = report_case
    finalize = _tool_dispatch_sync["finalize_report"]
    legacy_md = tmp_path / "test-case.report.md"
    legacy_html = tmp_path / "test-case.report.html"
    legacy_md.write_text("An old report with a fresh mtime.")
    legacy_html.write_text("Old HTML")
    assert not run_report_written("test-case", tmp_path, "report-run")

    db.set_narrative("")
    assert finalize()["status"] == "blocked"
    for text in _offline(tmp_path):
        assert "Finalization refused" in text and "narrative_submitted" in text

    submit = _tool_dispatch_sync["submit_narrative"]
    submit(narrative="Data staging has {{finding.f_001.confidence}} confidence.")
    first = finalize()
    assert first["status"] == "success", first
    assert "embeds raw evidence excerpts" in first["html_disclosure"]
    paths = [Path(first[key]) for key in ("report_path", "html_report_path")]
    originals = [path.read_bytes() for path in paths]
    assert all(b"has confirmed confidence" in content for content in originals)

    for text in _offline(tmp_path):
        assert "was successfully finalized" in text
        assert "offline rendering, without finalization" in text
    ctx.audit.log_tool_call("tc_new", "search", {}, "sha256:x")
    assert run_report_written("test-case", tmp_path, "report-run")  # valid append
    assert not run_report_written("test-case", tmp_path, "different-run")

    monkeypatch.setenv(RUN_ID_ENV, "different-run")
    with patch(
        "mulder.report.case_report.ReportRenderer._render_markdown",
        side_effect=OSError("disk full"),
    ):
        assert finalize()["status"] == "error"
    for text in _offline(tmp_path):
        assert "Finalization failed. disk full" in text
        assert "was successfully finalized" in text

    db.update_finding("f_001", confidence="inference", severity="medium")
    assert not run_report_written("test-case", tmp_path, "report-run")
    for text in _offline(tmp_path):
        assert "Prior finalization is stale" in text
    for text in _offline(tmp_path)[1:]:
        assert "Findings changed after narrative submission" in text
    assert "Findings changed" in str(finalize()["error_message"])

    submit(narrative="Data staging has {{finding.f_001.confidence}} confidence.")
    second = finalize()
    assert second["status"] == "success", second
    assert run_report_written("test-case", tmp_path, "different-run")
    assert Path(second["report_path"]) != paths[0]
    assert [path.read_bytes() for path in paths] == originals
    assert legacy_md.read_text() == "An old report with a fresh mtime."
    assert legacy_html.read_text() == "Old HTML"

    Path(second["html_report_path"]).unlink()
    assert not run_report_written("test-case", tmp_path, "different-run")
    assert "original artifacts are missing or changed" in _offline(tmp_path)[0]


def test_fresh_explicit_conflict_is_refused_and_impact_is_separate(
    tmp_path: Path, report_case: Any
) -> None:
    _, db = report_case
    db.update_finding("f_001", confidence="inference", severity="medium")
    submit = _tool_dispatch_sync["submit_narrative"]
    finalize = _tool_dispatch_sync["finalize_report"]

    for contradiction in (
        "Finding f_001: confirmed/high",
        "Finding f_001: confirmed/{{finding.f_001.severity}}",
        "Confirmed data staging.",
    ):
        result = submit(narrative=f"## Key Findings\n\n{contradiction}")
        assert "disagrees" in str(result["warnings"])
        assert "disagrees" in str(finalize()["error_message"])
        for text in _offline(tmp_path)[1:]:
            assert "disagrees" in text

    for missing in (
        "Finding f_missing: inference/medium",
        "Confidence is {{finding.f_missing.confidence}}.",
    ):
        assert "missing finding f_missing" in str(submit(narrative=missing)["warnings"])
        assert "missing finding f_missing" in str(finalize()["error_message"])

    result = submit(
        narrative=(
            "Data staging was not confirmed.\n\n"
            "> Confirmed data staging.\n\n"
            "Finding f_001: inference/medium\n\n"
            "Case-level impact is high because of the second finding."
        )
    )
    assert "warnings" not in result
    assert finalize()["status"] == "success"


def test_legacy_reference_annotations_preserve_negative_search(
    tmp_path: Path, report_case: Any
) -> None:
    ctx, db = report_case
    audit = ctx.audit
    audit.log_tool_call("tc_self", "submit_narrative", {}, "sha256:x")
    audit.log_tool_call("tc_negative", "search", {"result_count": 0}, "sha256:x")
    audit.log_tool_call("tc_failed", "search", {}, "sha256:x", status="error")
    audit.log_tool_call("tc_unknown_batch", "run_parallel", {}, "sha256:x")
    audit.log_tool_call("tc_summary", "get_investigation_summary", {}, "sha256:x")
    audit.log_tool_call("tc_inner", "run_parallel", {}, "sha256:x", sub_calls=["tc_summary"])
    audit.log_tool_call("tc_outer", "run_parallel", {}, "sha256:x", sub_calls=["tc_inner"])
    audit.log_tool_call(
        "tc_mixed", "run_parallel", {}, "sha256:x", sub_calls=["tc_outer", "tc_negative"]
    )
    refs = [
        "tc_self",
        "tc_negative",
        "tc_missing",
        "tc_failed",
        "tc_unknown_batch",
        "tc_summary",
        "tc_outer",
        "tc_mixed",
    ]
    db.update_finding("f_001", evidence_refs=refs)
    _, md, html = _offline(tmp_path)
    for text in (md, html):
        assert "tc_self (Invalid: investigation bookkeeping call)" in text
        assert "tc_missing (Unverifiable: call absent" in text
        assert "tc_failed (Invalid: failed call)" in text
        assert "tc_unknown_batch (Unverifiable: batch children unavailable)" in text
        assert "tc_summary (Invalid: investigation bookkeeping call)" in text
        assert "tc_outer (Invalid: batch contains no citable call)" in text
        assert "tc_negative" in text and "tc_negative (" not in text
        assert "tc_mixed" in text and "tc_mixed (" not in text
    assert {f.finding_id: f for f in db.get_findings()}["f_001"].evidence_refs == refs


def test_audit_rewrite_and_interrupted_attempt_are_visible(
    tmp_path: Path, report_case: Any
) -> None:
    _, db = report_case
    result = _tool_dispatch_sync["finalize_report"]()
    assert result["status"] == "success", result
    audit_path = tmp_path / "test-case.audit.jsonl"
    audit_path.write_bytes(audit_path.read_bytes().replace(b"tc_ev", b"tc_xy", 1))
    db.record_report_attempt("interrupted", "new-run", "running")
    assert not run_report_written("test-case", tmp_path, "report-run")
    for text in _offline(tmp_path):
        assert "no recorded completion (possibly interrupted)" in text
        assert "Prior finalization is stale" in text


def test_unfinished_extraction_is_a_recorded_refusal(tmp_path: Path, report_case: Any) -> None:
    _, db = report_case
    store = MagicMock()
    store.batch_ids.return_value = ["unfinished"]
    store.get_batch_status.return_value = {"running": 1, "pending": 1}
    with patch("mulder.server.tools.findings.get_job_store", return_value=store):
        result = _tool_dispatch_sync["finalize_report"]()
    assert result["status"] == "blocked"
    assert db.latest_report_attempt("report-run")["status"] == "refused"
    for text in _offline(tmp_path):
        assert "Finalization refused" in text and "unfinished still has 1 running" in text


def test_markdown_only_finalization_survives_a_failed_audit_append(
    tmp_path: Path, report_case: Any
) -> None:
    ctx, _ = report_case
    with (
        patch("mulder.report.case_report.ReportRenderer._render_html", side_effect=OSError),
        patch.object(ctx.audit, "log_tool_call", side_effect=OSError),
    ):
        result = _tool_dispatch_sync["finalize_report"]()
    assert result["status"] == "success"
    assert Path(result["report_path"]).is_file()
    assert result["html_report_path"] is None
    assert "audit append failed" in result["audit_warning"]
    assert run_report_written("test-case", tmp_path, "report-run")
    for text in _offline(tmp_path):
        assert "The original export contains Markdown only" in text


def test_death_after_rename_leaves_files_that_require_verification(
    tmp_path: Path, report_case: Any
) -> None:
    _, db = report_case
    code = """
import os
import sys
from pathlib import Path

from mulder.db import CaseDB
from mulder.server import app
from mulder.server import tools

finish = CaseDB.finish_report_attempt

def interrupt(self, attempt_id, status, *args, **kwargs):
    if status == "succeeded":
        os._exit(79)
    return finish(self, attempt_id, status, *args, **kwargs)

CaseDB.finish_report_attempt = interrupt
app.init_server(Path(sys.argv[1]), "test-case")
app._tool_dispatch_sync["finalize_report"]()
"""
    child = subprocess.run(
        [sys.executable, "-c", code, str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert child.returncode == 79, child.stderr
    assert db.latest_report_attempt("report-run")["status"] == "running"
    assert not run_report_written("test-case", tmp_path, "report-run")
    (directory,) = (tmp_path / "test-case.reports").glob("finalized-*")
    paths = sorted(directory.glob("*.report.*"))
    assert [path.suffix for path in paths] == [".html", ".md"]
    for path in paths:
        text = path.read_text()
        assert "Verify the successful attempt record" in text
        assert "before treating this file as finalized" in text
    assert "no recorded completion (possibly interrupted)" in _offline(tmp_path)[0]


def test_older_verified_success_qualifies_when_latest_artifacts_are_damaged(
    tmp_path: Path, report_case: Any
) -> None:
    finalize = _tool_dispatch_sync["finalize_report"]
    first, second = finalize(), finalize()
    assert first["status"] == second["status"] == "success"
    Path(second["html_report_path"]).unlink()

    assert current_run_artifacts("test-case", tmp_path, "report-run") == [
        Path(first[key]) for key in ("report_path", "html_report_path")
    ]
    for text in _offline(tmp_path):
        assert f"successfully finalized (attempt {first['finalization_attempt']})" in text
        assert f"attempt {second['finalization_attempt']}" in text
        assert "one or more original artifacts are missing or changed" in text
