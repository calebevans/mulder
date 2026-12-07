"""Case-local extraction status and producer ownership."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import sqlite3
import time
from collections.abc import Iterator
from contextvars import ContextVar
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    Table,
    Text,
    UniqueConstraint,
    create_engine,
    insert,
    select,
    update,
)
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.pool import NullPool
from sqlalchemy.schema import CreateIndex, CreateTable

from mulder.db import case_metadata_t, metadata

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

SCOPE_ENV = "MULDER_EXTRACTION_SCOPE"
submission_scope: ContextVar[str] = ContextVar("submission_scope", default="")
ACTIVE = ("pending", "running", "deferred")

batches = Table(
    "extraction_batches",
    metadata,
    Column("batch_id", Text, primary_key=True),
    Column("case_id", Text, ForeignKey("case_metadata.case_id"), nullable=False),
    Column("owner", Text, nullable=False),
    Column("run_id", Text, nullable=False),
    Column("scope", Text, nullable=False),
    Column("tool_call_id", Text, nullable=False),
    Column("accepted_at", Float, nullable=False),
    Index("ix_extraction_run_scope", "run_id", "scope"),
    Index("ix_extraction_owner", "owner"),
)
jobs = Table(
    "extraction_jobs",
    metadata,
    Column("job_id", Text, primary_key=True),
    Column("batch_id", Text, ForeignKey("extraction_batches.batch_id"), nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("tool", Text, nullable=False),
    Column("state", Text, nullable=False),
    Column("attempt", Integer, nullable=False),
    Column("started_at", Float),
    Column("finished_at", Float),
    Column("error", Text),
    Column("result", Text),
    UniqueConstraint("batch_id", "ordinal"),
    Index("ix_extraction_batch_state", "batch_id", "state"),
)
scopes = Table(
    "extraction_scopes",
    metadata,
    Column("run_id", Text, primary_key=True),
    Column("scope", Text, primary_key=True),
)


class ObservationError(RuntimeError):
    """Status or ownership could not be verified."""


def migrate(conn: Connection) -> None:
    for table in (batches, jobs, scopes):
        conn.execute(CreateTable(table, if_not_exists=True))
        for index in table.indexes:
            conn.execute(CreateIndex(index, if_not_exists=True))


def _flock(fd: int) -> None:
    if fcntl is None:
        raise ObservationError("Durable extraction requires a filesystem with POSIX flock support")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


@contextlib.contextmanager
def case_lifecycle(path: Path, deadline: float | None = None) -> Iterator[None]:
    """Serialize admission and sealing against a destructive case replacement."""
    if fcntl is None:
        yield
        return
    deadline = time.monotonic() + 30 if deadline is None else deadline
    fd = os.open(path.resolve().with_suffix(".db.lifecycle"), os.O_CREAT | os.O_RDWR, 0o660)
    try:
        while True:
            try:
                _flock(fd)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ObservationError("Timed out acquiring the case lifecycle lock") from None
                time.sleep(min(0.025, remaining))
        yield
    finally:
        os.close(fd)


class Producer:
    def __init__(self, path: Path) -> None:
        self.token = uuid4().hex
        self.fd = os.open(owner_path(path, self.token), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o660)
        try:
            _flock(self.fd)
        except BaseException:
            os.close(self.fd)
            raise

    def close(self) -> None:
        os.close(self.fd)


def owner_path(path: Path, token: str) -> Path:
    if len(token) != 32 or any(char not in "0123456789abcdef" for char in token):
        raise ObservationError("Invalid extraction producer token")
    return path.with_suffix(f".db.owner-{token}")


def bounded_text(value: str, budget: int = 2048) -> str:
    data = value.encode("utf-8", errors="replace")
    if len(data) <= budget:
        return data.decode()
    return data[: budget - 3].decode(errors="ignore") + "..."


def project_result(result: Any) -> str:
    """Keep citation IDs and summary fields within a UTF-8 JSON budget."""
    budget = 16 * 1024
    summary: dict[str, Any] = {"result_projected": True}
    if isinstance(result, dict):
        required = ("tool_call_id", "source", "source_name", "citation_id", "citation_ids")
        optional = (
            "status",
            "windows_indexed",
            "line_count",
            "error_message",
            "error_type",
            "count",
        )
        for key in required + optional:
            if key not in result:
                continue
            value = result[key]
            try:
                encoded = json.dumps({**summary, key: value}, ensure_ascii=True, allow_nan=False)
                valid = isinstance(value, (str, int, float, bool, type(None))) or (
                    key in required
                    and isinstance(value, list)
                    and all(isinstance(item, str) for item in value)
                )
            except (TypeError, ValueError, RecursionError):
                valid = False
            if valid and len(encoded) <= budget - 128:
                summary[key] = value
            elif key in required:
                summary["omitted_identifiers"] = [*summary.get("omitted_identifiers", []), key]
            else:
                summary["result_truncated"] = True
        preview = result.get("preview")
        if isinstance(preview, str):
            value = preview[:200]
            with_preview = {**summary, "result_preview": value}
            if len(json.dumps(with_preview, ensure_ascii=True)) <= budget - 128:
                summary["result_preview"] = value
            if len(preview) > len(value) or "result_preview" not in summary:
                summary["result_truncated"] = True
    elif isinstance(result, str):
        summary["result_preview" if len(result) > 200 else "result"] = result[:200]
        if len(result) > 200:
            summary["result_truncated"] = True
    elif result is None or isinstance(result, (int, float, bool)):
        try:
            json.dumps(result, allow_nan=False)
            summary["result"] = result
        except ValueError:
            summary["result_truncated"] = True
    else:
        summary["result_truncated"] = True
    return json.dumps(summary, ensure_ascii=True)


class JobRepository:
    """Short SQLite transactions bound to one case generation and read scope."""

    def __init__(
        self,
        path: Path,
        case_id: str,
        run_id: str = "",
        identity: tuple[int, int] | None = None,
        generation: str | None = None,
    ) -> None:
        self.path = path.resolve()
        self.case_id = case_id
        self.run_id = run_id
        self.identity = identity if identity is not None else self.file_identity()
        self.generation = generation

    def file_identity(self) -> tuple[int, int]:
        stat = self.path.stat()
        return stat.st_dev, stat.st_ino

    @contextlib.contextmanager
    def transaction(
        self, *, write: bool = False, deadline: float | None = None
    ) -> Iterator[Connection]:
        timeout = 5.0 if deadline is None else min(5.0, max(0, deadline - time.monotonic()))
        engine = create_engine(
            "sqlite://",
            poolclass=NullPool,
            creator=lambda: sqlite3.connect(
                f"{self.path.as_uri()}?mode=rw", uri=True, timeout=timeout
            ),
        )
        try:
            if self.file_identity() != self.identity:
                raise ObservationError("The case database was replaced. Reopen the case.")
            with engine.begin() as conn:
                conn.exec_driver_sql("PRAGMA foreign_keys=ON")
                conn.exec_driver_sql("BEGIN IMMEDIATE" if write else "BEGIN")
                found = conn.execute(
                    select(case_metadata_t.c.case_id, case_metadata_t.c.ingested_at)
                ).all()
                if len(found) != 1 or found[0].case_id != self.case_id:
                    raise ObservationError("Extraction status case metadata does not match")
                if self.generation is not None and found[0].ingested_at != self.generation:
                    raise ObservationError("The case database was replaced. Reopen the case.")
                yield conn
        except (OSError, SQLAlchemyError) as exc:
            raise ObservationError(f"Extraction status database error: {exc}") from exc
        finally:
            engine.dispose()

    def register(
        self,
        batch_id: str,
        owner: str,
        scope: str,
        tool_call_id: str,
        members: list[tuple[str, str]],
    ) -> None:
        with case_lifecycle(self.path):
            try:
                with self.transaction(write=True) as conn:
                    if (
                        scope
                        and conn.execute(
                            select(scopes).where(
                                scopes.c.run_id == self.run_id, scopes.c.scope == scope
                            )
                        ).first()
                    ):
                        raise ObservationError("Extraction submission scope is sealed")
                    conn.execute(
                        insert(batches).values(
                            batch_id=batch_id,
                            case_id=self.case_id,
                            owner=owner,
                            run_id=self.run_id,
                            scope=scope,
                            tool_call_id=tool_call_id,
                            accepted_at=time.time(),
                        )
                    )
                    conn.execute(
                        insert(jobs),
                        [
                            dict(
                                job_id=job_id,
                                batch_id=batch_id,
                                ordinal=ordinal,
                                tool=tool,
                                state="pending",
                                attempt=0,
                            )
                            for ordinal, (job_id, tool) in enumerate(members)
                        ],
                    )
            except ObservationError:
                if batch_id not in self.snapshot([batch_id], reconcile=False):
                    raise

    def transition(
        self,
        batch_id: str,
        job_id: str,
        owner: str,
        expected: str,
        expected_attempt: int,
        **values: Any,
    ) -> bool:
        for retry in (False, True):
            try:
                with self.transaction(write=True) as conn:
                    result = conn.execute(
                        update(jobs)
                        .where(
                            jobs.c.job_id == job_id,
                            jobs.c.batch_id == batch_id,
                            jobs.c.state == expected,
                            jobs.c.attempt == expected_attempt,
                            jobs.c.batch_id.in_(
                                select(batches.c.batch_id).where(batches.c.owner == owner)
                            ),
                        )
                        .values(**values)
                    )
                    return result.rowcount == 1
            except ObservationError:
                row = next(
                    (
                        row
                        for row in self.snapshot([batch_id], reconcile=False).get(batch_id, [])
                        if row["job_id"] == job_id
                    ),
                    None,
                )
                if (
                    row is not None
                    and row["owner"] == owner
                    and all(row[key] == value for key, value in values.items())
                ):
                    return True
                if retry:
                    raise
        return False

    def seal(self, scope: str, deadline: float) -> set[str]:
        with (
            case_lifecycle(self.path, deadline),
            self.transaction(write=True, deadline=deadline) as conn,
        ):
            if time.monotonic() >= deadline:
                raise ObservationError("Timed out sealing extraction submission scope")
            migrate(conn)
            conn.execute(
                sqlite_insert(scopes)
                .values(
                    run_id=self.run_id,
                    scope=scope,
                )
                .on_conflict_do_nothing()
            )
            return set(
                conn.execute(
                    select(batches.c.batch_id).where(
                        batches.c.case_id == self.case_id,
                        batches.c.run_id == self.run_id,
                        batches.c.scope == scope,
                    )
                ).scalars()
            )

    def has_history(self) -> bool:
        with self.transaction() as conn:
            return bool(
                conn.execute(select(batches.c.batch_id).limit(1)).first()
                or conn.execute(select(scopes.c.scope).limit(1)).first()
            )

    def snapshot(
        self,
        batch_ids: list[str] | set[str] | tuple[str, ...] = (),
        *,
        job_id: str | None = None,
        deadline: float | None = None,
        reconcile: bool = True,
        allowed_scopes: frozenset[str] | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        if not batch_ids and job_id is None:
            return {}
        query = (
            select(jobs, batches.c.owner).join(batches).where(batches.c.case_id == self.case_id)
        )
        if self.run_id:
            query = query.where(batches.c.run_id == self.run_id)
        if allowed_scopes is not None:
            query = query.where(batches.c.scope.in_(allowed_scopes))
        query = query.where(
            jobs.c.job_id == job_id if job_id else batches.c.batch_id.in_(batch_ids)
        )
        query = query.order_by(jobs.c.ordinal)
        with self.transaction(deadline=deadline) as conn:
            rows = [dict(row) for row in conn.execute(query).mappings()]
        if reconcile:
            owners: dict[str, list[str]] = {}
            for row in rows:
                if row["state"] in ACTIVE:
                    owners.setdefault(row["owner"], []).append(row["job_id"])
            changed = False
            for owner, ids in owners.items():
                if deadline is not None and time.monotonic() >= deadline:
                    break
                changed |= self._reconcile(owner, ids, deadline)
            if changed:
                with self.transaction(deadline=deadline) as conn:
                    rows = [dict(row) for row in conn.execute(query).mappings()]
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            grouped.setdefault(row["batch_id"], []).append(row)
        return grouped

    def _reconcile(self, owner: str, ids: list[str], deadline: float | None) -> bool:
        try:
            fd = os.open(owner_path(self.path, owner), os.O_RDWR)
            try:
                try:
                    _flock(fd)
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        return False
                    raise
                with self.transaction(write=True, deadline=deadline) as conn:
                    conn.execute(
                        update(jobs)
                        .where(
                            jobs.c.job_id.in_(ids),
                            jobs.c.state.in_(ACTIVE),
                            jobs.c.batch_id.in_(
                                select(batches.c.batch_id).where(batches.c.owner == owner)
                            ),
                        )
                        .values(
                            state="interrupted",
                            finished_at=time.time(),
                            error="Extraction producer exited before committing completion",
                        )
                    )
                return True
            finally:
                os.close(fd)
        except OSError as exc:
            raise ObservationError(f"Cannot verify extraction producer {owner}: {exc}") from exc


def batch_status(batch_id: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    counts = dict.fromkeys((*ACTIVE, "completed", "failed", "interrupted"), 0)
    details: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        state = row["state"]
        if state not in counts:
            raise ObservationError(f"Invalid state in job {row['job_id']}: {state}")
        counts[state] += 1
        detail = {"tool": row["tool"], "job_id": row["job_id"]}
        if state == "running":
            started_at = row["started_at"]
            if not isinstance(started_at, (float, int)):
                raise ObservationError(f"Missing running timestamp for job {row['job_id']}")
            detail["elapsed_ms"] = round((time.time() - started_at) * 1000)
        elif state in {"failed", "deferred", "interrupted"}:
            detail["error"] = row["error"]
        else:
            continue
        details.setdefault(f"{state}_jobs", []).append(detail)
        if state == "interrupted":
            details.setdefault("failed_jobs", []).append(detail)
    counts["failed"] += counts["interrupted"]
    return {
        "batch_id": batch_id,
        "total": len(rows),
        **counts,
        **details,
        "all_done": not any(counts[state] for state in ACTIVE),
        "all_succeeded": counts["completed"] == len(rows),
    }
