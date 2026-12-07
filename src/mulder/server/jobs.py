"""In-process background job store for long-running extraction tools.

Decouples *launching* slow forensic tools from *waiting* for their results.
The agent calls ``start_extraction_batch`` to submit work, then polls with
``check_extraction_status`` while continuing fast analysis.  Results are
written to the case DB by the background threads and retrieved via
``get_completed_results``.

Thread safety:
- ``_lock`` guards the ``_jobs`` and ``_batches`` dicts.
- Each background worker writes to the CaseDB captured at submission time
  (safe via the single-writer ``_WriteQueue`` in ``CaseDB``).
- ``AuditLog._append`` is already thread-safe.
"""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import json
import logging
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Literal
from uuid import uuid4

from mcp.server.mcpserver.utilities.func_metadata import func_metadata
from pydantic import ValidationError

from mulder.job_status import (
    JobRepository,
    ObservationError,
    Producer,
    bounded_text,
    project_result,
)
from mulder.server.timeouts import should_defer

logger = logging.getLogger(__name__)

_JOB_COMPLETE_MARKER = "[JOB_COMPLETE]"


@dataclass
class Job:
    """Single background extraction task."""

    job_id: str
    batch_id: str
    tool_name: str
    args: dict[str, Any]
    status: Literal["pending", "running", "completed", "failed", "deferred"] = "pending"
    result: Any = None
    error: str | None = None
    submitted_at: float = field(default_factory=time.monotonic)
    started_at: float | None = None
    completed_at: float | None = None


@dataclass
class Batch:
    """Group of jobs submitted together."""

    batch_id: str
    job_ids: list[str]
    created_at: float = field(default_factory=time.monotonic)
    done_event: threading.Event = field(default_factory=threading.Event)
    retry_started: bool = False
    repository: JobRepository | None = None
    producer: Producer | None = None
    context: contextvars.Context = field(default_factory=contextvars.copy_context)
    wrappers: int = 0
    invocation: str | None = None


def _extract_error_detail(result: object, fallback: str = "unknown error") -> str:
    """Extract a human-readable error message from a tool result dict.

    Checks ``error_message`` first (used by ``error_response``), then
    ``error`` (used by some tools directly).  Returns *fallback* if
    neither key is present or *result* is not a dict.
    """
    if isinstance(result, dict):
        for key in ("error_message", "error"):
            val = result.get(key)
            if isinstance(val, str):
                return val
    return fallback


def validate_tool_args(fn: Callable[..., Any], args: dict[str, Any]) -> dict[str, Any] | str:
    """Return MCP-validated arguments, or an actionable validation error.

    Planner-generated task args reach tool functions by name, so a wrong
    keyword would otherwise surface as a bare ``TypeError`` in the worker.
    The message names the accepted parameters so the caller can correct
    the call instead of retrying it verbatim.
    """
    params = inspect.signature(fn).parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(args)
    keyword_kinds = (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    accepted = [n for n, p in params.items() if p.kind in keyword_kinds]
    unexpected = sorted(set(args) - set(accepted))
    missing = [
        n for n in accepted if params[n].default is inspect.Parameter.empty and n not in args
    ]
    problems = []
    if unexpected:
        problems.append("unexpected parameter(s) " + ", ".join(repr(n) for n in unexpected))
    if missing:
        problems.append("missing required parameter(s) " + ", ".join(repr(n) for n in missing))
    if problems:
        return "; ".join(problems) + "; accepted: " + ", ".join(accepted)
    try:
        validated = func_metadata(fn, structured_output=False).validate_arguments(args)
    except ValidationError as exc:
        return str(exc)
    # Preserve omitted defaults for wrappers that distinguish explicitly supplied args.
    return {name: validated[name] for name in args}


def fill_case_id(
    fn: Callable[..., Any], args: dict[str, Any], case_id: str | None
) -> dict[str, Any]:
    """Return *args* with ``case_id`` set to the open case when *fn* wants one.

    Planners are never asked to repeat ``case_id`` on every task, yet tools
    such as ``index_app_files`` require it, so a batch submitted for an open
    case would otherwise be rejected for a value the server already knows.
    Only ``case_id`` is filled; nothing else is guessed.  With no open case
    (*case_id* is None) the args are returned untouched and validation
    rejects the task as before.
    """
    if case_id is None or "case_id" in args or "case_id" not in inspect.signature(fn).parameters:
        return args
    logger.debug("Filling implicit case_id=%r for %s", case_id, getattr(fn, "__name__", fn))
    return {**args, "case_id": case_id}


class JobStore:
    """Manages background extraction jobs via a bounded thread pool.

    Parameters
    ----------
    max_workers:
        Upper bound on concurrent extraction threads.  Should match or be
        less than the server's ``max_workers`` setting.
    tool_dispatch:
        Map of tool name -> async callable (from ``app._tool_dispatch``).
    """

    def __init__(
        self,
        max_workers: int,
        tool_dispatch: dict[str, Callable[..., Any]],
    ) -> None:
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="mulder-job"
        )
        self._tool_dispatch = tool_dispatch
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._closing = False
        self._active: set[str] = set()
        self._producer: Producer | None = None
        self._delivery_lock = threading.Lock()
        self._delivered_shared: dict[tuple[tuple[Any, ...], str], set[str]] = {}
        self._jobs: dict[str, Job] = {}
        self._batches: dict[str, Batch] = {}
        self._delivered: dict[str, set[str]] = {}

    def submit_batch(
        self,
        tasks: list[dict[str, Any]],
        *,
        repository: JobRepository | None = None,
        scope: str = "",
        tool_call_id: str = "",
        invocation: str | None = None,
    ) -> Batch:
        """Commit batch membership before making jobs runnable."""
        batch_id = f"bg_{uuid4().hex}"
        members = [
            Job(f"job_{uuid4().hex}", batch_id, task["tool"], task.get("args", {}))
            for task in tasks
        ]
        with self._lock:
            if self._closing:
                raise ObservationError("Extraction scheduler is shutting down")
            if repository is not None and self._producer is None:
                self._producer = Producer(repository.path)
            batch = Batch(
                batch_id,
                [job.job_id for job in members],
                repository=repository,
                producer=self._producer if repository else None,
                invocation=invocation,
            )
            self._batches[batch_id] = batch
            self._jobs.update((job.job_id, job) for job in members)
            self._delivered[batch_id] = set()
            batch.wrappers += 1
            self._active.add(batch_id)

        try:
            if repository is not None and batch.producer is not None:
                repository.register(
                    batch_id,
                    batch.producer.token,
                    scope,
                    tool_call_id,
                    [(job.job_id, job.tool_name) for job in members],
                )
        except BaseException:
            with self._condition:
                for job in members:
                    del self._jobs[job.job_id]
                del self._batches[batch_id]
                del self._delivered[batch_id]
                self._wrapper_done(batch)
            raise

        try:
            for ordinal, job in enumerate(members):
                try:
                    self._schedule(batch, batch.context.copy().run, self._run_job, job.job_id)
                except Exception as exc:
                    logger.exception("Could not schedule extraction batch %s", batch_id)
                    for unqueued in members[ordinal:]:
                        self._scheduling_failure(batch, unqueued, "pending", exc)
                    break
            self._check_batch_done(batch_id)
        finally:
            self._wrapper_done(batch)
        return batch

    def _schedule(self, batch: Batch, fn: Callable[..., Any], *args: Any) -> None:
        def wrapped() -> None:
            try:
                fn(*args)
            finally:
                self._wrapper_done(batch)

        with self._lock:
            batch.wrappers += 1
            try:
                self._executor.submit(wrapped)
            except BaseException:
                self._wrapper_done(batch)
                raise

    def _wrapper_done(self, batch: Batch) -> None:
        with self._condition:
            batch.wrappers -= 1
            if not batch.wrappers:
                self._active.remove(batch.batch_id)
                self._condition.notify_all()

    def _transition(
        self, batch: Batch, job: Job, expected: str, expected_attempt: int, **values: Any
    ) -> bool:
        if batch.repository is None or batch.producer is None:
            return True
        try:
            changed = batch.repository.transition(
                batch.batch_id,
                job.job_id,
                batch.producer.token,
                expected,
                expected_attempt,
                **values,
            )
        except ObservationError:
            logger.exception("Could not persist extraction state for %s", job.job_id)
            return False
        if not changed:
            logger.error("Extraction state changed unexpectedly for %s", job.job_id)
        return changed

    def _scheduling_failure(self, batch: Batch, job: Job, expected: str, exc: Exception) -> None:
        error = bounded_text(f"Extraction scheduling failed: {exc}")
        self._transition(
            batch,
            job,
            expected,
            int(expected == "deferred"),
            state="failed",
            error=error,
            finished_at=time.time(),
        )
        with self._lock:
            job.status = "failed"
            job.error = error
            job.completed_at = time.monotonic()

    def _run_job(self, job_id: str, retry: bool = False) -> None:
        """Claim once, execute on the producer, then publish the wrapper result."""
        from mulder.server.app import wait_for_resources
        from mulder.server.helpers import current_batch_id

        with self._lock:
            job = self._jobs[job_id]
            batch = self._batches[job.batch_id]
        expected = "deferred" if retry else "pending"
        attempt = 2 if retry else 1
        try:
            if not self._transition(
                batch,
                job,
                expected,
                attempt - 1,
                state="running",
                attempt=attempt,
                started_at=time.time(),
                error=None,
                finished_at=None,
                result=None,
            ):
                with self._lock:
                    job.status = "failed"
                return
            with self._lock:
                job.status = "running"
                job.started_at = time.monotonic()

            state: Literal["deferred", "failed", "completed"] = "completed"
            result = None
            error = None
            token = current_batch_id.set(job.batch_id)
            tool = job.tool_name
            try:
                fn = self._tool_dispatch.get(tool)
                if fn is None:
                    state, error = "failed", f"Unknown tool: {tool}"
                else:
                    wait_for_resources(tool)
                    result = fn(**job.args)
                    if inspect.iscoroutine(result):
                        result = asyncio.run(result)
                    if isinstance(result, dict):
                        if result.get("error_type") == "timeout":
                            error = _extract_error_detail(result, "timeout")
                            if not retry and should_defer(
                                self._count_running_in_batch(job.batch_id, job_id)
                            ):
                                state, error = "deferred", f"Deferred: {error}"
                            else:
                                state = "failed"
                        elif result.get("status") == "error" or any(
                            result.get(key) for key in ("error", "error_message")
                        ):
                            state, error = "failed", _extract_error_detail(result)
            except Exception as exc:
                logger.exception("Job %s (%s) failed", job_id, tool)
                state, error = "failed", f"{tool} failed: {exc}"
            finally:
                current_batch_id.reset(token)

            with self._lock:
                job.result = result
            if batch.repository is not None:
                error = bounded_text(error) if error is not None else None
                try:
                    projected = project_result(result)
                except Exception:
                    logger.exception("Could not project extraction result for %s", job_id)
                    projected = '{"result_projected":true,"result_truncated":true}'
                if not self._transition(
                    batch,
                    job,
                    "running",
                    attempt,
                    state=state,
                    result=projected,
                    error=error,
                    finished_at=time.time(),
                ):
                    state = "failed"

            with self._lock:
                job.status = state
                job.result = result
                job.error = error
                job.completed_at = time.monotonic()
            logger.info("%s %s|%s|%s", _JOB_COMPLETE_MARKER, tool, state, error or "")
        finally:
            if not retry:
                self._check_batch_done(job.batch_id)

    def _count_running_in_batch(self, batch_id: str, exclude_job_id: str) -> int:
        """Count jobs in *batch_id* that are running, excluding *exclude_job_id*."""
        with self._lock:
            batch = self._batches.get(batch_id)
            if batch is None:
                return 0
            count = 0
            for jid in batch.job_ids:
                j = self._jobs.get(jid)
                if j is not None and j.status == "running" and j.job_id != exclude_job_id:
                    count += 1
            return count

    def _check_batch_done(self, batch_id: str) -> None:
        """Signal batch completion or spawn deferred retry if needed.

        When all active jobs finish but deferred jobs remain, spawns a
        managed task that retries them sequentially with full resources.
        The ``done_event`` is only set when no deferred jobs remain.
        """
        with self._lock:
            batch = self._batches.get(batch_id)
            if batch is None:
                return
            jobs = [self._jobs[jid] for jid in batch.job_ids]

            active = [j for j in jobs if j.status in ("pending", "running")]
            deferred = [j for j in jobs if j.status == "deferred"]

            if active:
                return

            if not deferred:
                batch.done_event.set()
                return
            if batch.retry_started:
                return
            batch.retry_started = True

        try:
            self._schedule(batch, self._retry_deferred, batch_id, [job.job_id for job in deferred])
        except Exception as exc:
            for job in deferred:
                self._scheduling_failure(batch, job, "deferred", exc)
            batch.done_event.set()

    def _retry_deferred(self, batch_id: str, job_ids: list[str]) -> None:
        """Retry timed-out jobs sequentially in fresh submission contexts."""
        with self._lock:
            batch = self._batches[batch_id]
        for job_id in job_ids:
            batch.context.copy().run(self._run_job, job_id, True)
        batch.done_event.set()

    def active_batch_id(self) -> str | None:
        with self._lock:
            return next(iter(self._active), None)

    def release_producer(self) -> None:
        with self._lock:
            if self._producer is not None:
                self._producer.close()
                self._producer = None

    def batch_ids(self) -> list[str]:
        """Return a snapshot of all known batch IDs."""
        with self._lock:
            return list(self._batches.keys())

    def wait_for_batch(self, batch_id: str, timeout: float | None = None) -> bool:
        """Block until all jobs in the batch finish. Returns True if done."""
        with self._lock:
            batch = self._batches.get(batch_id)
        if batch is None:
            return False
        return batch.done_event.wait(timeout=timeout)

    def get_batch_status(self, batch_id: str) -> dict[str, Any] | None:
        """Return a lean status summary for *batch_id*.

        Only includes details for running and failed jobs to minimize
        response size.  Completed and pending jobs are represented by
        counts only.
        """
        with self._lock:
            batch = self._batches.get(batch_id)
            if batch is None or batch.repository is not None:
                return None

            counts: dict[str, int] = {
                "completed": 0,
                "failed": 0,
                "running": 0,
                "pending": 0,
                "deferred": 0,
            }
            running_jobs: list[dict[str, Any]] = []
            failed_jobs: list[dict[str, Any]] = []
            deferred_jobs: list[dict[str, Any]] = []

            for jid in batch.job_ids:
                job = self._jobs[jid]
                counts[job.status] = counts.get(job.status, 0) + 1
                if job.status == "running":
                    elapsed = None
                    if job.started_at is not None:
                        elapsed = round((time.monotonic() - job.started_at) * 1000)
                    running_jobs.append({"tool": job.tool_name, "elapsed_ms": elapsed})
                elif job.status == "failed":
                    failed_jobs.append({"tool": job.tool_name, "error": job.error})
                elif job.status == "deferred":
                    deferred_jobs.append({"tool": job.tool_name, "error": job.error})

        still_active = counts["pending"] + counts["running"] + counts["deferred"]
        result: dict[str, Any] = {
            "batch_id": batch_id,
            "total": len(batch.job_ids),
            **counts,
            "all_done": still_active == 0,
            "all_succeeded": counts["completed"] == len(batch.job_ids),
            "interrupted": 0,
        }
        if running_jobs:
            result["running_jobs"] = running_jobs
        if failed_jobs:
            result["failed_jobs"] = failed_jobs
        if deferred_jobs:
            result["deferred_jobs"] = deferred_jobs
        return result

    def get_completed_results(
        self,
        batch_id: str,
        tool_names: list[str] | None = None,
        only_new: bool = True,
    ) -> list[dict[str, Any]] | None:
        """Return full results for completed jobs in *batch_id*.

        Parameters
        ----------
        tool_names:
            If provided, only return results for these tool names.
        only_new:
            If True (default), skip results already returned by a prior call.
        """
        with self._lock:
            batch = self._batches.get(batch_id)
            if batch is None or batch.repository is not None:
                return None

            delivered = self._delivered.setdefault(batch_id, set())
            results: list[dict[str, Any]] = []

            for jid in batch.job_ids:
                job = self._jobs[jid]
                if job.status != "completed":
                    continue
                if only_new and jid in delivered:
                    continue
                if tool_names and job.tool_name not in tool_names:
                    continue

                elapsed = None
                if job.started_at and job.completed_at:
                    elapsed = round((job.completed_at - job.started_at) * 1000)

                results.append(
                    {
                        "job_id": jid,
                        "tool": job.tool_name,
                        "args": job.args,
                        "result": job.result,
                        "elapsed_ms": elapsed,
                    }
                )
                delivered.add(jid)

            return results

    def get_local_job_result(self, job_id: str, invocation: str | None = None) -> tuple[bool, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is not None and self._batches[job.batch_id].invocation == invocation:
                return True, job.result
            return False, None

    def get_shared_results(
        self,
        repository: JobRepository,
        batch_id: str,
        tool_names: list[str] | None = None,
        only_new: bool = True,
    ) -> list[dict[str, Any]] | None:
        with self.shared_result_delivery(repository, batch_id, tool_names, only_new) as results:
            return results

    @contextmanager
    def shared_result_delivery(
        self,
        repository: JobRepository,
        batch_id: str,
        tool_names: list[str] | None = None,
        only_new: bool = True,
        *,
        invocation: str | None = None,
        allowed_scopes: frozenset[str] | None = None,
    ) -> Iterator[list[dict[str, Any]] | None]:
        """Mark rows delivered only after successful response preparation."""
        rows = repository.snapshot([batch_id], allowed_scopes=allowed_scopes).get(batch_id)
        if rows is None:
            yield None
            return
        with self._delivery_lock:
            key = (
                (invocation, repository.path, repository.case_id, repository.identity),
                batch_id,
            )
            delivered = self._delivered_shared.setdefault(key, set())
            results = []
            for row in rows:
                job_id = row["job_id"]
                if row["state"] != "completed" or (only_new and job_id in delivered):
                    continue
                if tool_names and row["tool"] not in tool_names:
                    continue
                results.append(
                    {
                        "job_id": job_id,
                        "tool": row["tool"],
                        "result": json.loads(row["result"]),
                        "elapsed_ms": round((row["finished_at"] - row["started_at"]) * 1000),
                    }
                )
            yield results
            delivered.update(row["job_id"] for row in results)

    def retire_reader(self, invocation: str) -> None:
        with self._delivery_lock:
            for key in list(self._delivered_shared):
                if key[0][0] == invocation:
                    del self._delivered_shared[key]

    def shutdown(self, wait: bool = False) -> None:
        """Shut down the thread pool."""
        with self._condition:
            self._closing = True
            if wait:
                self._condition.wait_for(lambda: self.active_batch_id() is None)
        self._executor.shutdown(wait=wait)
        if wait:
            self.release_producer()
