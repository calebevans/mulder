"""Append-only JSONL audit log for a case investigation."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from collections import defaultdict
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal, cast

from mulder.models import (
    AuditSummary,
    ProvenanceChain,
    SourceProvenance,
    ToolCallEntry,
)

if TYPE_CHECKING:
    from mulder.db import CaseDB

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows; mulder is Linux-first
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_COST_PER_MTOK_INPUT = 3.0
_COST_PER_MTOK_OUTPUT = 15.0
_MIN_OUTPUT_TOKEN_ESTIMATE = 100


class AuditLog:
    """Append-only JSONL audit log for a case investigation.

    Each ``log_tool_call`` invocation appends a single JSON line and records
    the ``tool_call_id`` in an in-memory index for fast validation by
    ``submit_finding`` and provenance chain resolution.
    """

    def __init__(self, log_path: Path, *, capture_snapshot: bool = False) -> None:
        """Open or create an audit log at ``log_path`` and load existing entries."""
        self._log_path = Path(log_path)
        self._lock = threading.Lock()
        self._tool_call_ids: set[str] = set()
        self._tool_calls: dict[str, dict[str, object]] = {}
        self._peer_tool_calls: dict[str, dict[str, object]] = {}
        self._live_lookup = not capture_snapshot
        self._lookup_offset = 0
        self._lookup_inode: tuple[int, int] | None = None
        self._finding_entries: dict[str, dict[str, object]] = {}
        self._total_tool_calls: int = 0
        self._total_findings: int = 0
        self._total_duration_ms: float = 0.0
        self._tool_call_counts: dict[str, int] = defaultdict(int)
        self._tool_durations: dict[str, float] = defaultdict(float)
        self._estimated_input_tokens: int = 0
        self._estimated_output_tokens: int = 0
        self._timestamps: list[str] = []
        self.snapshot_entries: list[dict[str, object]] = []
        self.snapshot_size = 0
        self.snapshot_digest = hashlib.sha256(b"").hexdigest()
        self._load_existing(capture_snapshot)

    def _load_existing(self, capture_snapshot: bool) -> None:
        """Populate indexes and optionally capture the consumed audit prefix."""
        try:
            stream = self._log_path.open("rb")
        except FileNotFoundError:
            return
        parse_errors = 0
        digest = hashlib.sha256()
        with stream as fh:
            stat = os.fstat(fh.fileno())
            self._lookup_inode = stat.st_dev, stat.st_ino
            for raw_line in fh:
                if raw_line.endswith(b"\n"):
                    self._lookup_offset += len(raw_line)
                line = raw_line.strip()
                entry = None
                try:
                    if line:
                        entry = json.loads(line)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parse_errors += 1
                    if capture_snapshot and not raw_line.endswith(b"\n"):
                        break  # Incomplete append at the end of the snapshot.
                if capture_snapshot:
                    digest.update(raw_line)
                    self.snapshot_size += len(raw_line)
                if isinstance(entry, dict):
                    self._index_entry(cast(dict[str, object], entry))
                    if capture_snapshot:
                        self.snapshot_entries.append(entry)
        self.snapshot_digest = digest.hexdigest()
        if parse_errors > 0:
            logger.warning(
                "Audit log %s: %d lines failed to parse (possible corruption)",
                self._log_path,
                parse_errors,
            )

    def _index_entry(self, entry: dict[str, object]) -> None:
        """Index a parsed audit entry by type and update summary accumulators."""
        ts = entry.get("timestamp")
        if isinstance(ts, str) and ts:
            self._timestamps.append(ts)

        entry_type = entry.get("type")
        if entry_type == "tool_call" and "tool_call_id" in entry:
            tcid = entry["tool_call_id"]
            if not isinstance(tcid, str):
                return
            self._tool_call_ids.add(tcid)
            self._tool_calls[tcid] = entry
            tool_name = entry.get("tool_name", "unknown")
            if isinstance(tool_name, str) and tool_name != "run_parallel":
                self._total_tool_calls += 1
                dur = entry.get("duration_ms", 0)
                dur_f = float(dur) if isinstance(dur, int | float) else 0.0
                self._tool_call_counts[tool_name] += 1
                self._tool_durations[tool_name] += dur_f
                self._total_duration_ms += dur_f
                params_str = json.dumps(entry.get("params", {}))
                self._estimated_input_tokens += len(params_str) // 4
                self._estimated_output_tokens += max(
                    len(params_str) // 2, _MIN_OUTPUT_TOKEN_ESTIMATE
                )
        elif entry_type == "finding" and "finding_id" in entry:
            fid = entry["finding_id"]
            if not isinstance(fid, str):
                return
            self._finding_entries[fid] = entry
            self._total_findings += 1

    def _append(self, entry: dict[str, object]) -> None:
        """Append ``entry`` to the JSONL log file and update in-memory indexes."""
        with self._lock:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self._log_path, "ab+") as fh:
                # Several ``mulder serve`` processes append to one file. Take
                # an exclusive lock so the last-byte check below cannot see
                # another process's append half-written and wrongly insert a
                # blank line into a healthy log.
                if fcntl is not None:
                    fcntl.flock(fh, fcntl.LOCK_EX)
                # A writer that died mid-line leaves no trailing newline; end
                # that fragment first so this entry is not glued onto it.
                if fh.seek(0, os.SEEK_END) > 0:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":
                        fh.write(b"\n")
                fh.write((json.dumps(entry, separators=(",", ":")) + "\n").encode())
                fh.flush()
                os.fsync(fh.fileno())
            self._index_entry(entry)

    def log_tool_call(
        self,
        tool_call_id: str,
        tool_name: str,
        params: Mapping[str, object],
        output_hash: str,
        duration_ms: float = 0,
        sub_calls: list[str] | None = None,
        batch_id: str | None = None,
        status: Literal["error"] | None = None,
    ) -> None:
        """Record a tool invocation as one JSONL line and index ``tool_call_id``.

        ``status="error"`` marks a call that failed, so it cannot be cited as
        evidence. Entries without a status (including older logs) are successes.
        """
        entry: dict[str, object] = {
            "type": "tool_call",
            "tool_call_id": tool_call_id,
            "tool_name": tool_name,
            "params": dict(params),
            "output_hash": output_hash,
            "duration_ms": duration_ms,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        if sub_calls is not None:
            entry["sub_calls"] = sub_calls
        if batch_id is not None:
            entry["batch_id"] = batch_id
        if status is not None:
            entry["status"] = status
        self._append(entry)

    def has_tool_call(self, tool_call_id: str) -> bool:
        """Check this instance's indexed calls without reading the audit file."""
        with self._lock:
            return tool_call_id in self._tool_call_ids or tool_call_id in self._peer_tool_calls

    def get_tool_call(self, tool_call_id: str) -> dict[str, object] | None:
        """Return the logged entry for ``tool_call_id``, or None if absent."""
        with self._lock:
            entry = self._tool_calls.get(tool_call_id) or self._peer_tool_calls.get(tool_call_id)
            if entry is None and self._live_lookup:
                self._load_peer_calls()
                entry = self._peer_tool_calls.get(tool_call_id)
            return dict(entry) if entry is not None else None

    def _load_peer_calls(self) -> None:
        """Read completed appends from other servers without changing report snapshots."""
        try:
            stream = self._log_path.open("rb")
        except FileNotFoundError:
            return
        with stream as fh:
            stat = os.fstat(fh.fileno())
            inode = stat.st_dev, stat.st_ino
            if self._lookup_inode not in (None, inode) or stat.st_size < self._lookup_offset:
                return
            self._lookup_inode = inode
            fh.seek(self._lookup_offset)
            for raw_line in fh:
                if not raw_line.endswith(b"\n"):
                    # The writer may still be appending this line.
                    break
                self._lookup_offset += len(raw_line)
                try:
                    entry = json.loads(raw_line)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if isinstance(entry, dict) and entry.get("type") == "tool_call":
                    ref = entry.get("tool_call_id")
                    if isinstance(ref, str) and ref not in self._tool_calls:
                        self._peer_tool_calls[ref] = entry

    @property
    def tool_call_ids(self) -> set[str]:
        """All tool call IDs indexed from the log (copy of the internal set)."""
        with self._lock:
            return self._tool_call_ids | self._peer_tool_calls.keys()

    def tool_call_entries(self) -> list[dict[str, object]]:
        """Snapshot of the indexed ``tool_call`` entries, ``params`` included."""
        with self._lock:
            return list(self._tool_calls.values())

    def log_ingestion_step(
        self,
        source_name: str,
        source_path: str,
        source_hash: str,
        extractor: str,
        window_count: int,
        duration_ms: float,
    ) -> None:
        """Record a source ingestion step (extractor run and window count)."""
        entry: dict[str, object] = {
            "type": "ingestion",
            "source_name": source_name,
            "source_path": source_path,
            "source_hash": source_hash,
            "extractor": extractor,
            "window_count": window_count,
            "duration_ms": duration_ms,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        self._append(entry)

    def log_finding_submission(
        self,
        finding_id: str,
        evidence_refs: list[str],
    ) -> None:
        """Record a finding submission and its evidence tool-call references."""
        entry: dict[str, object] = {
            "type": "finding",
            "finding_id": finding_id,
            "evidence_refs": evidence_refs,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        self._append(entry)

    def get_provenance_chain(self, finding_id: str, db: CaseDB) -> ProvenanceChain:
        """Trace a finding back through tool calls to original evidence files."""
        finding_entry = self._finding_entries.get(finding_id)
        if finding_entry is None:
            raise KeyError(f"No finding with id '{finding_id}' in the audit log")

        raw_refs = finding_entry.get("evidence_refs", [])
        if isinstance(raw_refs, list):
            evidence_refs = [x for x in raw_refs if isinstance(x, str)]
        else:
            evidence_refs = []
        tool_calls, queried_source_names = self._resolve_tool_calls(evidence_refs)
        sources = self._resolve_sources(queried_source_names, db)

        return ProvenanceChain(
            finding_id=finding_id,
            tool_calls=tool_calls,
            sources=sources,
        )

    def _resolve_tool_calls(
        self, evidence_refs: list[str]
    ) -> tuple[list[ToolCallEntry], set[str]]:
        """Map ``evidence_refs`` to ``ToolCallEntry`` rows and collect source names."""
        tool_calls: list[ToolCallEntry] = []
        source_names: set[str] = set()

        for ref in evidence_refs:
            tc = self.get_tool_call(ref)
            if tc is None:
                continue
            tcid_o = tc.get("tool_call_id", "")
            tname_o = tc.get("tool_name", "")
            params_o = tc.get("params", {})
            outh_o = tc.get("output_hash", "")
            ts_o = tc.get("timestamp", "")
            dur_o = tc.get("duration_ms", 0)
            params: dict[str, object] = (
                cast(dict[str, object], params_o) if isinstance(params_o, dict) else {}
            )
            dur_f = float(dur_o) if isinstance(dur_o, int | float) else 0.0
            bid_o = tc.get("batch_id")
            tool_calls.append(
                ToolCallEntry(
                    tool_call_id=tcid_o if isinstance(tcid_o, str) else "",
                    tool_name=tname_o if isinstance(tname_o, str) else "",
                    params=params,
                    output_hash=outh_o if isinstance(outh_o, str) else "",
                    timestamp=ts_o if isinstance(ts_o, str) else "",
                    duration_ms=dur_f,
                    batch_id=bid_o if isinstance(bid_o, str) else None,
                )
            )
            source_names.update(self._extract_source_names(params))

        return tool_calls, source_names

    @staticmethod
    def _extract_source_names(params: dict[str, object]) -> set[str]:
        """Collect source identifiers from tool ``params`` (keys, channel, lists)."""
        names: set[str] = set()
        for key in ("source", "source_name"):
            val = params.get(key)
            if isinstance(val, str):
                names.add(val)
        channel = params.get("channel")
        if channel is not None:
            names.add(f"evtx.{channel}")
        sources_list = params.get("sources")
        if isinstance(sources_list, list):
            names.update(x for x in sources_list if isinstance(x, str))
        return names

    @staticmethod
    def _resolve_sources(queried_names: set[str], db: CaseDB) -> list[SourceProvenance]:
        """Look up ``SourceProvenance`` rows in the case DB for ``queried_names``."""
        db_sources = {s.source_name: s for s in db.get_sources()}
        return [
            SourceProvenance(
                source_name=src.source_name,
                source_path=src.source_path,
                source_hash=src.source_hash,
                extractor=src.extractor,
            )
            for name in sorted(queried_names)
            if (src := db_sources.get(name)) is not None
        ]

    def summary(self) -> AuditSummary:
        """Compute aggregate statistics from in-memory accumulators."""
        if not self._timestamps and self._total_tool_calls == 0:
            return AuditSummary(
                total_tool_calls=0,
                total_findings=0,
                tool_call_counts={},
                total_duration_ms=0.0,
                first_timestamp="",
                last_timestamp="",
            )

        cost_per_mtok_in = _COST_PER_MTOK_INPUT
        cost_per_mtok_out = _COST_PER_MTOK_OUTPUT
        estimated_cost = (
            self._estimated_input_tokens / 1_000_000 * cost_per_mtok_in
            + self._estimated_output_tokens / 1_000_000 * cost_per_mtok_out
        )

        wall_clock_ms = self._total_duration_ms
        if len(self._timestamps) >= 2:
            try:
                t0 = datetime.fromisoformat(self._timestamps[0])
                t1 = datetime.fromisoformat(self._timestamps[-1])
                wall_clock_ms = (t1 - t0).total_seconds() * 1000
            except (ValueError, TypeError):
                pass

        return AuditSummary(
            total_tool_calls=self._total_tool_calls,
            total_findings=self._total_findings,
            tool_call_counts=dict(self._tool_call_counts),
            tool_durations=dict(self._tool_durations),
            total_duration_ms=self._total_duration_ms,
            wall_clock_ms=wall_clock_ms,
            first_timestamp=self._timestamps[0] if self._timestamps else "",
            last_timestamp=self._timestamps[-1] if self._timestamps else "",
            estimated_input_tokens=self._estimated_input_tokens,
            estimated_output_tokens=self._estimated_output_tokens,
            estimated_cost_usd=round(estimated_cost, 4),
        )
