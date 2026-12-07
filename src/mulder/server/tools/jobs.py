"""MCP tools for the async extraction job queue.

These tools replace ``run_parallel`` for slow Tier-2 extraction work.
The agent calls ``start_extraction_batch`` to launch background jobs,
then polls with ``check_extraction_status`` while doing fast analysis,
and retrieves results with ``get_completed_results``.

These tools guard audit logging with ``has_ctx()`` because job queue
operations can execute before or after a case context exists. The batch
submission and polling tools must remain functional even when no case
is active (e.g. during startup or after context teardown), so audit
calls are conditional rather than mandatory.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from mulder.job_status import ACTIVE, JobRepository, ObservationError, batch_status
from mulder.server.app import get_cfg, get_ctx, has_ctx, mcp
from mulder.server.jobs import fill_case_id, validate_tool_args
from mulder.server.managed_access import principal, validate_call
from mulder.server.managed_access import tool_name as normalize_tool_name
from mulder.server.tool_access import Role, may_dispatch, tool_access

if TYPE_CHECKING:
    from mulder.server.jobs import JobStore
from mulder.server.helpers import hash_output, make_tool_call_id, tool_already_indexed

logger = logging.getLogger(__name__)
_BATCH_CONTROL_TOOLS = frozenset(
    {
        "open_case",
        "scan_evidence",
        "start_extraction_batch",
        "wait",
        "wait_all",
        "run_parallel",
    }
)


def _rejection_message(rejected: list[dict[str, Any]], not_available: list[dict[str, Any]]) -> str:
    """Explain a batch with nothing to submit, keeping the retryable cause apart."""
    parts = []
    if rejected:
        parts.append(
            f"{len(rejected)} task(s) rejected for invalid arguments. "
            "Fix the arguments listed in tasks_rejected and resubmit."
        )
    if not_available:
        parts.append(
            f"{len(not_available)} task(s) are not available to this session through a "
            "batch (tasks_not_available). Resubmitting will not help: call those tools "
            "directly if you can, otherwise leave them out."
        )
    return " ".join(parts) + " Nothing was submitted."


def _get_job_store() -> JobStore:
    """Import lazily to avoid circular import at module level."""
    from mulder.server.app import get_job_store

    return get_job_store()


def _repository() -> JobRepository | None:
    if not has_ctx():
        return None
    ctx = get_ctx()
    return JobRepository(
        ctx.db.db_path,
        ctx.case_id,
        get_cfg().run_id,
        identity=ctx.db.file_identity,
        generation=ctx.db.generation,
    )


def _observation_scopes() -> frozenset[str] | None:
    caller = principal.get()
    return caller.observations if caller is not None else None


def _statuses(
    store: JobStore, repository: JobRepository | None, ids: list[str], deadline: float
) -> dict[str, dict[str, Any]]:
    if repository is not None:
        members = repository.snapshot(ids, deadline=deadline, allowed_scopes=_observation_scopes())
        return {bid: batch_status(bid, members[bid]) for bid in ids if bid in members}
    if principal.get() is not None:
        return {}
    return {bid: status for bid in ids if (status := store.get_batch_status(bid)) is not None}


def _observation_error(exc: Exception, **envelope: Any) -> dict[str, Any]:
    logger.error("Extraction status: %s", exc)
    return {
        **envelope,
        "status": "error",
        "error_type": "extraction_status",
        "error_message": str(exc),
    }


@mcp.tool()
@tool_access(Role.CATALOG | Role.EXTRACT_EXECUTOR, unthrottled=True)
def start_extraction_batch(tasks: list[dict[str, Any]]) -> dict[str, Any]:
    """Submit long-running extraction tools for background execution and return immediately.

    Call after open_case when you have a plan with slow Tier-2 tools
    (Volatility, Plaso, bulk_extractor, fls, EVTX, registry). Tools
    already indexed are auto-skipped. Use run_parallel for fast tools
    (extract_archive, run_mmls, composite tools).

    Only tools your own session may call directly can be queued. Any other
    task (for example ``update_finding``, ``submit_narrative`` or any tool
    outside your session's allowed list) is refused and listed in ``tasks_not_available``; the rest
    are still submitted. Do not resubmit a refused task: call the tool
    directly if you can, otherwise leave it out. Tasks with bad arguments are
    listed in ``tasks_rejected`` and may be fixed and resubmitted.

    Returns a batch_id for tracking. Poll with
    check_extraction_status(batch_id) and retrieve results with
    get_completed_results(batch_id).

    Args:
        tasks: List of objects, each with ``tool`` (tool name string) and
            ``args`` (dict of keyword arguments for that tool).  Example::

                [
                    {"tool": "run_volatility_batch",
                     "args": {"plugins": [...], "memory_path": "..."}},
                    {"tool": "run_fls",
                     "args": {"image_path": "..."}},
                    {"tool": "run_bulk_extractor",
                     "args": {"image_path": "...", "scanners": [...]}},
                ]
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()

    store = _get_job_store()

    from mulder.server.app import _tool_dispatch_sync

    caller = principal.get()
    if caller is not None:
        if not caller.scope or not has_ctx():
            return _observation_error(
                ObservationError("Extraction requires a producer scope and an open case"),
                tool_call_id=tc_id,
            )
        tasks = [
            {**task, "tool": normalize_tool_name(task["tool"])}
            if isinstance(task.get("tool"), str)
            else task
            for task in tasks
        ]
    invalid = [t["tool"] for t in tasks if t["tool"] not in _tool_dispatch_sync]
    if invalid:
        elapsed = (time.monotonic() - t0) * 1000
        try:
            ctx = get_ctx()
            ctx.audit.log_tool_call(
                tool_call_id=tc_id,
                tool_name="start_extraction_batch",
                params={"tasks": [t["tool"] for t in tasks]},
                output_hash=hash_output({"error": "unknown_tools", "tools": invalid}),
                duration_ms=elapsed,
                status="error",
            )
        except RuntimeError:
            logger.warning("Audit skipped: no active case context for start_extraction_batch")
        return {
            "tool_call_id": tc_id,
            "status": "error",
            "error_message": f"Unknown tools: {invalid}",
        }

    tasks_to_submit: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    not_available: list[dict[str, Any]] = []

    open_case_id = get_ctx().case_id if has_ctx() else None

    for task in tasks:
        tool_name = task["tool"]
        # Only tools the calling session itself may call can be queued; a
        # nested dispatcher is held to the same rule.
        if tool_name in _BATCH_CONTROL_TOOLS or not may_dispatch(tool_name):
            logger.warning("Refusing %s in batch: unavailable for queued execution", tool_name)
            not_available.append(
                {
                    "tool": tool_name,
                    "error": f"{tool_name} is not available through start_extraction_batch",
                }
            )
            continue
        fn = _tool_dispatch_sync[tool_name]
        try:
            args = validate_call(tool_name, fn, **task.get("args", {}))
        except (TypeError, ValueError) as exc:
            rejected.append({"tool": tool_name, "error": str(exc)})
            continue
        args = fill_case_id(fn, args, open_case_id)
        if open_case_id is not None and args.get("case_id", open_case_id) != open_case_id:
            rejected.append(
                {"tool": tool_name, "args": args, "error": "case_id must match the open case"}
            )
            continue
        validated = validate_tool_args(_tool_dispatch_sync[tool_name], args)
        if isinstance(validated, str):
            logger.warning("Rejecting %s in batch: %s", tool_name, validated)
            rejected.append({"tool": tool_name, "args": args, "error": validated})
            continue
        args = validated
        task = {**task, "args": args}
        force = args.get("force", False)
        if not force:
            evidence_path = (
                args.get("image_path")
                or args.get("memory_path")
                or args.get("evtx_path")
                or args.get("evidence_path")
                or args.get("events_path")
                or args.get("evtx_dir")
            )
            existing = tool_already_indexed(tool_name, evidence_path=evidence_path)
            if existing:
                logger.info(
                    "Skipping %s in batch: sources already indexed %s",
                    tool_name,
                    existing,
                )
                skipped.append(
                    {
                        "tool": tool_name,
                        "reason": "Sources already indexed from prior extraction",
                        "existing_sources": existing,
                    }
                )
                continue
        tasks_to_submit.append(task)

    if not tasks_to_submit:
        elapsed = (time.monotonic() - t0) * 1000
        try:
            ctx = get_ctx()
            ctx.audit.log_tool_call(
                tool_call_id=tc_id,
                tool_name="start_extraction_batch",
                params={"tasks": [t["tool"] for t in tasks]},
                output_hash=hash_output(
                    {
                        "status": "all_skipped",
                        "rejected": rejected,
                        "not_available": not_available,
                    }
                ),
                duration_ms=elapsed,
                status="error" if rejected or not_available else None,
            )
        except RuntimeError:
            logger.warning("Audit skipped: no active case context for start_extraction_batch")
        if rejected or not_available:
            response: dict[str, Any] = {
                "tool_call_id": tc_id,
                "status": "error",
                "error_message": _rejection_message(rejected, not_available),
                "tasks_skipped": skipped,
            }
            if rejected:
                response["tasks_rejected"] = rejected
            if not_available:
                response["tasks_not_available"] = not_available
            return response
        return {
            "tool_call_id": tc_id,
            "status": "all_skipped",
            "message": "All tools already have indexed sources; nothing to run.",
            "tasks_skipped": skipped,
        }

    try:
        repository = _repository()
        from mulder.server.app import ServerConfig

        try:
            cfg = get_cfg()
        except RuntimeError:
            cfg = ServerConfig(db_dir=Path("."))
        scope = caller.scope if caller is not None else cfg.scope
        if cfg.run_id and (not scope or repository is None or open_case_id != cfg.intended_case):
            raise ObservationError(
                "Run-tagged extraction requires its submission scope and intended open case"
            )
        batch = store.submit_batch(
            tasks_to_submit,
            repository=repository,
            scope=scope,
            invocation=caller.invocation if caller is not None else None,
            tool_call_id=tc_id,
        )
    except (ObservationError, OSError) as exc:
        return _observation_error(exc, tool_call_id=tc_id)

    elapsed = (time.monotonic() - t0) * 1000
    try:
        ctx = get_ctx()
        ctx.audit.log_tool_call(
            tool_call_id=tc_id,
            tool_name="start_extraction_batch",
            params={"tasks": [t["tool"] for t in tasks]},
            output_hash=hash_output({"batch_id": batch.batch_id}),
            duration_ms=elapsed,
        )
    except RuntimeError:
        logger.warning("Audit skipped: no active case context for start_extraction_batch")

    result: dict[str, Any] = {
        "tool_call_id": tc_id,
        "status": "submitted",
        "batch_id": batch.batch_id,
        "total_tasks": len(tasks),
        "tasks_submitted": [
            {"tool": t["tool"], "args_summary": list(t.get("args", {}).keys())}
            for t in tasks_to_submit
        ],
        "hint": (
            "Extractions are running in the background. Follow your "
            "instructions for waiting on this batch (wait or "
            "check_extraction_status with this batch_id)."
        ),
    }
    if skipped:
        result["tasks_skipped"] = skipped
    if rejected:
        result["tasks_rejected"] = rejected
        result["hint"] = (
            f"{len(rejected)} task(s) were NOT submitted because their arguments do not "
            "match the tool signature (see tasks_rejected). Resubmit those with the "
            "accepted parameter names. " + result["hint"]
        )
    if not_available:
        result["tasks_not_available"] = not_available
        result["hint"] = (
            f"{len(not_available)} task(s) were NOT submitted because this session may not "
            "run those tools through a batch (see tasks_not_available). Do not resubmit them: "
            "call them directly if you can, otherwise leave them out. " + result["hint"]
        )
    return result


@mcp.tool()
@tool_access(Role.CATALOG | Role.EXTRACT_EXECUTOR, unthrottled=True)
def check_extraction_status(batch_id: str) -> dict[str, Any]:
    """Poll the progress of a background extraction batch.

    Call periodically after start_extraction_batch while continuing
    fast analysis work. Do NOT proceed to cross-system analysis until
    all batches report all_done.

    Returns counts of completed, running, pending, and failed tasks.
    Completed tasks include tool_call_ids usable as evidence_refs in
    submit_finding.

    Args:
        batch_id: The batch ID returned by ``start_extraction_batch``.
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()

    store = _get_job_store()
    try:
        status = _statuses(store, _repository(), [batch_id], t0 + 5).get(batch_id)
    except (ObservationError, OSError) as exc:
        return _observation_error(exc, tool_call_id=tc_id)

    elapsed = (time.monotonic() - t0) * 1000
    try:
        ctx = get_ctx()
        ctx.audit.log_tool_call(
            tool_call_id=tc_id,
            tool_name="check_extraction_status",
            params={"batch_id": batch_id},
            output_hash=hash_output(status or {}),
            duration_ms=elapsed,
            status="error" if status is None else None,
        )
    except RuntimeError:
        logger.warning("Audit skipped: no active case context for check_extraction_status")

    if status is None:
        return {
            "tool_call_id": tc_id,
            "status": "error",
            "error_message": f"Unknown batch: {batch_id}",
        }

    hint_parts: list[str] = []
    if status["all_done"]:
        hint_parts.append(
            "All tasks finished. Call get_completed_results(batch_id) "
            "to retrieve the extraction summaries."
        )
    else:
        if status["completed"] > 0:
            hint_parts.append(
                f"{status['completed']} task(s) done -- call "
                "get_completed_results(batch_id) to get their results now."
            )
        if status["running"] > 0:
            running_tools = [j["tool"] for j in status.get("running_jobs", [])]
            hint_parts.append(
                f"Still running: {running_tools}. Continue other analysis and check again later."
            )

    status["tool_call_id"] = tc_id
    status["hint"] = " ".join(hint_parts)

    running_count = status.get("running", 0)
    if running_count > 0:
        status["warning"] = (
            f"{running_count} extraction jobs still running. "
            f"Do NOT proceed to cross-system composite analysis (Phase 3) "
            f"until all batches report all_done: true."
        )

    return status


@mcp.tool()
@tool_access(Role.CATALOG | Role.EXTRACT_EXECUTOR, unthrottled=True)
def get_completed_results(
    batch_id: str,
    tool_names: list[str] | None = None,
) -> dict[str, Any]:
    """Retrieve extraction summaries from completed background jobs.

    Call after check_extraction_status shows completed tasks. Only returns
    results not previously retrieved (safe to call repeatedly as more
    jobs finish).

    Returns per-tool metadata: source_name, windows_indexed, line_count,
    and tool_call_id for use as evidence_refs in submit_finding.

    Args:
        batch_id: The batch ID returned by ``start_extraction_batch``.
        tool_names: Optional filter -- only return results from these tools.
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()

    store = _get_job_store()
    try:
        repository = _repository()
    except (ObservationError, OSError) as exc:
        return _observation_error(exc, tool_call_id=tc_id)

    if repository is not None:
        try:
            caller = principal.get()
            with store.shared_result_delivery(
                repository,
                batch_id,
                tool_names,
                invocation=caller.invocation if caller is not None else None,
                allowed_scopes=_observation_scopes(),
            ) as results:
                return _completed_results_response(tc_id, t0, batch_id, tool_names, results)
        except ObservationError as exc:
            return _observation_error(exc, tool_call_id=tc_id)
    results = (
        None
        if principal.get() is not None
        else store.get_completed_results(batch_id, tool_names=tool_names, only_new=True)
    )
    return _completed_results_response(tc_id, t0, batch_id, tool_names, results)


def _completed_results_response(
    tc_id: str,
    t0: float,
    batch_id: str,
    tool_names: list[str] | None,
    results: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    elapsed = (time.monotonic() - t0) * 1000

    if results is None:
        try:
            ctx = get_ctx()
            ctx.audit.log_tool_call(
                tool_call_id=tc_id,
                tool_name="get_completed_results",
                params={"batch_id": batch_id, "tool_names": tool_names},
                output_hash=hash_output({"error": "unknown_batch"}),
                duration_ms=elapsed,
                status="error",
            )
        except RuntimeError:
            logger.warning("Audit skipped: no active case context for get_completed_results")
        return {
            "tool_call_id": tc_id,
            "status": "error",
            "error_message": f"Unknown batch: {batch_id}",
        }

    sub_call_ids = []
    summaries: list[dict[str, object]] = []
    for r in results:
        res = r.get("result")
        summary: dict[str, object] = {
            "tool": r.get("tool", "unknown"),
            "status": r.get("status", "unknown"),
        }
        if isinstance(res, dict):
            if "tool_call_id" in res:
                sub_call_ids.append(res["tool_call_id"])
                summary["tool_call_id"] = res["tool_call_id"]
            if "source" in res:
                summary["source"] = res["source"]
            if res.get("result_projected") is True:
                for key in (
                    "result_projected",
                    "result_truncated",
                    "omitted_identifiers",
                    "result",
                    "result_preview",
                    "citation_id",
                    "citation_ids",
                ):
                    if key in res:
                        summary[key] = res[key]
            if "source_name" in res:
                summary["source_name"] = res["source_name"]
            if "windows_indexed" in res:
                summary["windows_indexed"] = res["windows_indexed"]
            if "line_count" in res:
                summary["line_count"] = res["line_count"]
            if "error_message" in res:
                summary["error_message"] = res["error_message"]
            if "status" in res:
                summary["result_status"] = res["status"]
        elif isinstance(res, str) and len(res) > 200:
            summary["result_preview"] = res[:200]
        else:
            summary["result"] = res
        summaries.append(summary)

    if has_ctx():
        ctx = get_ctx()
        ctx.audit.log_tool_call(
            tool_call_id=tc_id,
            tool_name="get_completed_results",
            params={"batch_id": batch_id, "tool_names": tool_names},
            output_hash=hash_output({"count": len(results)}),
            duration_ms=elapsed,
            sub_calls=sub_call_ids,
        )
    else:
        logger.warning("Audit skipped: no active case context for get_completed_results")

    return {
        "tool_call_id": tc_id,
        "status": "success",
        "batch_id": batch_id,
        "results_returned": len(summaries),
        "results": summaries,
        "hint": (
            "Results show metadata only. Use search(query, source=source_name) "
            "or get_raw_output(source_name) to access the actual evidence data. "
            "Use tool_call_id values in submit_finding evidence_refs."
        ),
    }


@mcp.tool()
@tool_access(Role.CATALOG | Role.EXTRACT_EXECUTOR, unthrottled=True)
def wait_all(
    batch_ids: list[str],
    poll_interval: int = 5,
) -> dict[str, object]:
    """Wait for multiple extraction batches to complete simultaneously.

    Polls all batches and returns when every batch has finished. This
    enables parallel execution of independent tool groups (e.g., memory
    analysis, disk analysis, and carving can all run at the same time).

    Args:
        batch_ids: List of batch IDs returned by start_extraction_batch.
        poll_interval: Seconds between status checks (default 5).

    Returns:
        Combined status of all batches with per-batch results.
    """
    tc_id = make_tool_call_id()
    t0 = time.monotonic()

    store = _get_job_store()
    interval = max(poll_interval, 1)
    deadline = t0 + 1800
    ids = list(dict.fromkeys(batch_ids))
    try:
        repository = _repository() if ids else None
        while True:
            statuses = _statuses(store, repository, ids, deadline)
            errors = {bid: f"Unknown batch: {bid}" for bid in ids if bid not in statuses}
            remaining = [bid for bid, status in statuses.items() if not status["all_done"]]
            left = deadline - time.monotonic()
            if errors or not remaining or left <= 0:
                break
            time.sleep(min(interval, left))
    except (ObservationError, OSError) as exc:
        return _observation_error(exc, tool_call_id=tc_id, all_done=False, all_succeeded=False)

    elapsed = (time.monotonic() - t0) * 1000
    all_done = not errors and not remaining

    try:
        ctx = get_ctx()
        ctx.audit.log_tool_call(
            tool_call_id=tc_id,
            tool_name="wait_all",
            params={"batch_ids": batch_ids},
            output_hash=hash_output({"all_done": all_done, "count": len(batch_ids)}),
            duration_ms=elapsed,
            status="error" if errors else None,
        )
    except RuntimeError:
        logger.warning("Audit skipped: no active case context for wait_all")

    result: dict[str, object] = {
        "tool_call_id": tc_id,
        "status": "error" if errors else ("done" if all_done else "timeout"),
        "all_done": all_done,
        "waited_seconds": int(time.monotonic() - t0),
        "batch_results": statuses,
        "all_succeeded": all_done and all(status["all_succeeded"] for status in statuses.values()),
    }
    if errors:
        result["invalid_batches"] = errors
        result["error_message"] = (
            "Some batch IDs are invalid" if statuses else "All batch IDs are invalid"
        )
        if remaining:
            result["still_running"] = remaining
    elif not all_done:
        still_running = list(remaining)
        result["still_running"] = still_running
        result["message"] = (
            f"{len(still_running)} batch(es) still running after timeout. "
            f"Call wait_all again with the remaining IDs."
        )
    else:
        result["message"] = (
            f"All {len(statuses)} batch(es) complete. "
            f"Call get_completed_results for each batch to retrieve results."
        )
    return result


@mcp.tool()
@tool_access(Role.CATALOG | Role.EXTRACT_EXECUTOR, unthrottled=True)
def wait(
    seconds: int = 300,
    batch_id: str | None = None,
    job_id: str | None = None,
) -> dict[str, object]:
    """Wait for extraction batches or individual jobs to complete.

    If *batch_id* is provided, polls until that batch reports all_done.
    If *job_id* is provided, polls until that specific job completes.
    If neither, sleeps for *seconds* and returns.

    Args:
        seconds: Max seconds to wait (default 300, max 1800 = 30 min).
            Used as timeout when waiting for batch_id or job_id.
        batch_id: Optional batch to wait for. Returns as soon as it
            completes instead of waiting the full duration.
        job_id: Optional individual job to wait for. Returns as soon
            as that job reaches a terminal state.
    """
    max_wait = min(max(seconds, 10), 1800)

    if job_id is not None or batch_id is not None:
        store = _get_job_store()
        t0 = time.monotonic()
        deadline = t0 + max_wait
        try:
            repository = _repository()
            while True:
                elapsed = int(time.monotonic() - t0)
                if job_id is not None:
                    envelope: dict[str, Any] = {"job_id": job_id, "waited_seconds": elapsed}
                    if repository is not None:
                        snapshot = repository.snapshot(
                            job_id=job_id, deadline=deadline, allowed_scopes=_observation_scopes()
                        )
                        row = next((row for rows in snapshot.values() for row in rows), None)
                        if row is not None:
                            caller = principal.get()
                            raw, result = store.get_local_job_result(
                                job_id, caller.invocation if caller is not None else None
                            )
                            if not raw or row["state"] == "interrupted":
                                result = json.loads(row["result"] or "null")
                        else:
                            result = None
                    elif principal.get() is not None:
                        row, result = None, None
                    else:
                        with store._lock:
                            job = store._jobs.get(job_id)
                            row = (
                                {"state": job.status, "error": job.error}
                                if job is not None
                                and store._batches[job.batch_id].repository is None
                                else None
                            )
                            result = job.result if row is not None and job is not None else None
                    if row is None:
                        return {"status": "error", "error_message": f"Unknown job: {job_id}"}
                    envelope["job_status"] = row["state"]
                    if row["state"] not in ACTIVE:
                        return {
                            **envelope,
                            "status": "done",
                            "result": result,
                            "error": row["error"],
                        }
                elif batch_id is not None:
                    status = _statuses(store, repository, [batch_id], deadline).get(batch_id)
                    if status is None:
                        return {"status": "error", "error_message": f"Unknown batch: {batch_id}"}
                    envelope = {
                        "batch_id": batch_id,
                        "waited_seconds": elapsed,
                        "batch_status": status,
                    }
                    if status["all_done"]:
                        return {
                            **envelope,
                            "status": "done",
                            "message": f"Batch {batch_id} complete. Call get_completed_results.",
                        }
                left = deadline - time.monotonic()
                if left <= 0:
                    message = (
                        f"Job {job_id} still running after {elapsed}s"
                        if job_id is not None
                        else f"Batch {batch_id} still running after {elapsed}s. "
                        f"Call wait(batch_id='{batch_id}') again to keep waiting."
                    )
                    return {**envelope, "status": "timeout", "message": message}
                if job_id is None and batch_id is not None:
                    with store._lock:
                        batch = store._batches.get(batch_id)
                    if batch is not None and not batch.done_event.is_set():
                        batch.done_event.wait(min(0.25, left))
                        continue
                time.sleep(min(0.25, left))
        except (ObservationError, OSError) as exc:
            return _observation_error(exc)

    time.sleep(max_wait)
    return {
        "status": "done",
        "waited_seconds": max_wait,
        "message": f"Waited {max_wait} seconds. Check extraction status now.",
    }
