"""MCP server definition and initialization for Mulder."""

from __future__ import annotations

import contextlib
import contextvars
import functools
import inspect
import logging
import os
import re
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

import anyio
from mcp.server.mcpserver import MCPServer

from mulder import __version__
from mulder.audit import AuditLog
from mulder.db import CaseDB
from mulder.index.correlator import Correlator
from mulder.job_status import SCOPE_ENV, JobRepository, case_lifecycle
from mulder.report.provenance import RUN_ID_ENV
from mulder.server.jobs import JobStore, fill_case_id, validate_tool_args
from mulder.server.managed_access import validate_call
from mulder.server.tool_access import EXECUTORS, UNTHROTTLED, may_dispatch, tool_access

logger = logging.getLogger(__name__)

mcp = MCPServer("Mulder", version=__version__)

# ---------------------------------------------------------------------------
# Concurrent tool execution: wrap every sync @mcp.tool() to run in a thread
# pool so that the MCP SDK's task-group dispatch can execute them in parallel.
# ---------------------------------------------------------------------------

_P = ParamSpec("_P")
_R = TypeVar("_R")

_tool_limiter: anyio.CapacityLimiter | None = None

# Tool calls still running on the open case. They read the open case when they
# record their results, so, as for a job-store batch, a case switch waits for
# them. Resource-throttle exemptions do not exempt a call from case protection.
_case_tool_calls: set[object] = set()
_case_switch_owner: int | None = None  # thread running a case switch
# The running call, so a switch made by that call does not count itself.
_current_call: contextvars.ContextVar[object | None] = contextvars.ContextVar(
    "_current_call", default=None
)
# Tools that switch cases, refused inside run_parallel.
_CASE_SWITCH_TOOLS: frozenset[str] = frozenset({"scan_evidence", "open_case"})


@contextlib.asynccontextmanager
async def _case_in_use() -> AsyncIterator[None]:
    """Count the running tool call as using the open case until it returns."""
    call = object()
    while True:
        with _ctx_lock:
            if _case_switch_owner is None:
                _case_tool_calls.add(call)
                break
        await anyio.sleep(0.01)
    token = _current_call.set(call)
    try:
        yield
    finally:
        _current_call.reset(token)
        with _ctx_lock:
            _case_tool_calls.discard(call)


def _get_tool_limiter() -> anyio.CapacityLimiter:
    """Return the shared CapacityLimiter initialized by init_server."""
    assert _tool_limiter is not None, "init_server() must be called first"
    return _tool_limiter


def _wrap_sync_tool(fn: Callable[_P, _R]) -> Callable[_P, Awaitable[_R]]:
    """Return an async wrapper that runs *fn* in a worker thread.

    Resource throttling happens on the event loop via
    ``async_wait_for_resources`` (using ``anyio.sleep``) so the MCP
    transport stays responsive to heartbeats and new requests while
    the tool waits for CPU/memory pressure to subside.  The actual
    tool execution then runs in a worker thread.

    Tools in ``UNTHROTTLED`` (declared via ``@tool_access(...,
    unthrottled=True)``) skip both the gate and the tool limiter: they
    are cheap job-control/query calls that must not queue behind the
    heavy work they report on, and ``wait``/``wait_all`` must not hold
    a ``--workers`` slot for their whole poll loop.  They run on anyio's
    default thread limiter instead.
    """
    tool_name = getattr(fn, "__name__", "unknown")

    @functools.wraps(fn)
    async def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        """Async bridge that throttles then dispatches *fn* in a thread."""
        arguments = validate_call(tool_name, fn, *args, **kwargs)
        call = functools.partial(fn, *args, **arguments)
        async with _case_in_use():
            if tool_name in UNTHROTTLED:
                return await anyio.to_thread.run_sync(call)
            await async_wait_for_resources(tool_name)
            return await anyio.to_thread.run_sync(call, limiter=_get_tool_limiter())

    return wrapper


def _track_async_tool(fn: Callable[_P, Awaitable[_R]]) -> Callable[_P, Awaitable[_R]]:
    """Return *fn* counted as using the open case while it runs."""

    @functools.wraps(fn)
    async def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        """Run the async tool while the open case is marked as in use."""
        arguments = validate_call(fn.__name__, fn, *args, **kwargs)
        async with _case_in_use():
            return await fn(*args, **arguments)

    return wrapper


_original_mcp_tool = mcp.tool
_tool_dispatch: dict[str, Callable[..., Any]] = {}
_tool_dispatch_sync: dict[str, Callable[..., Any]] = {}


def _concurrent_tool(**kwargs: Any) -> Callable[..., Any]:
    """Drop-in replacement for ``mcp.tool()`` that auto-threads sync handlers."""
    original_decorator = _original_mcp_tool(**kwargs)

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        """Register *fn* with the MCP server, wrapping sync handlers for threading."""
        tool_name = kwargs.get("name") or fn.__name__
        _tool_dispatch_sync[tool_name] = fn
        fn = _track_async_tool(fn) if inspect.iscoroutinefunction(fn) else _wrap_sync_tool(fn)
        _tool_dispatch[tool_name] = fn
        return original_decorator(fn)

    return decorator


mcp.tool = _concurrent_tool  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Resource-aware throttle: every tool call checks memory/CPU before running.
# ---------------------------------------------------------------------------

_RESOURCE_CHECK_INTERVAL = 5  # seconds between rechecks when throttled
_RESOURCE_MAX_WAIT = 300  # max total wait before proceeding anyway


def _get_resource_usage() -> tuple[float, float]:
    """Return (memory_percent, cpu_percent) as system-wide 0-100 values.

    ``psutil.cpu_percent(interval=None)`` returns average CPU usage
    across **all** cores since the last call.  The first call after
    import always returns 0.0, so we seed it once at startup (see
    ``_seed_psutil``).  After that, each call reflects real usage.

    Returns ``(-1, -1)`` if neither psutil nor ``/proc`` is available.
    """
    try:
        import psutil

        mem = psutil.virtual_memory().percent
        cpu = psutil.cpu_percent(interval=None)
        return mem, cpu
    except (ImportError, AttributeError):
        pass
    try:
        mem_pct = -1.0
        with open("/proc/meminfo") as f:
            total = avail = 0
            for line in f:
                if line.startswith("MemTotal:"):
                    total = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    avail = int(line.split()[1])
            if total > 0:
                mem_pct = 100.0 * (1 - avail / total)
        cpu_pct = -1.0
        with open("/proc/loadavg") as f:
            import os

            load1 = float(f.read().split()[0])
            ncpu = os.cpu_count() or 1
            cpu_pct = min(100.0, 100.0 * load1 / ncpu)
        return mem_pct, cpu_pct
    except OSError:
        return -1.0, -1.0


def _check_resource_pressure() -> tuple[bool, str]:
    """Return ``(ok, reason_string)`` for current resource levels."""
    cfg = _cfg
    if cfg is None:
        return True, ""
    mem_limit = cfg.mem_percent_limit
    cpu_limit = cfg.cpu_percent_limit
    if mem_limit <= 0 and cpu_limit <= 0:
        return True, ""

    mem, cpu = _get_resource_usage()
    mem_ok = mem < 0 or mem_limit <= 0 or mem < mem_limit
    cpu_ok = cpu < 0 or cpu_limit <= 0 or cpu < cpu_limit
    if mem_ok and cpu_ok:
        return True, ""
    parts: list[str] = []
    if not mem_ok:
        parts.append(f"mem={mem:.0f}%>={mem_limit}%")
    if not cpu_ok:
        parts.append(f"cpu={cpu:.0f}%>={cpu_limit}%")
    return False, ", ".join(parts)


async def async_wait_for_resources(tool_name: str = "") -> None:
    """Async throttle for MCP tool calls; yields to the event loop while waiting.

    Uses ``anyio.sleep`` so the MCP event loop can still process
    heartbeats and new requests while this tool waits for resources
    to free up.  This prevents the MCP client from timing out.
    """
    waited = 0.0
    while waited < _RESOURCE_MAX_WAIT:
        ok, reason = _check_resource_pressure()
        if ok:
            return
        logger.info(
            "Resource throttle: %s waiting (%s, waited %.0fs)",
            tool_name or "tool",
            reason,
            waited,
        )
        await anyio.sleep(_RESOURCE_CHECK_INTERVAL)
        waited += _RESOURCE_CHECK_INTERVAL


def wait_for_resources(tool_name: str = "") -> None:
    """Blocking throttle for background job threads.

    Uses ``time.sleep``, only safe for threads that are NOT on the
    MCP event loop (i.e. background ``JobStore`` workers).  MCP tool
    calls use ``async_wait_for_resources`` instead so the event loop
    stays responsive.
    """
    waited = 0.0
    while waited < _RESOURCE_MAX_WAIT:
        ok, reason = _check_resource_pressure()
        if ok:
            return
        logger.info(
            "Resource throttle: %s waiting (%s, waited %.0fs)",
            tool_name or "tool",
            reason,
            waited,
        )
        time.sleep(_RESOURCE_CHECK_INTERVAL)
        waited += _RESOURCE_CHECK_INTERVAL


@dataclass
class ServerConfig:
    """Immutable server-level settings shared across case loads."""

    db_dir: Path
    max_workers: int = 8
    mem_percent_limit: float = 90.0
    cpu_percent_limit: float = 90.0
    run_id: str = ""
    scope: str = ""
    intended_case: str | None = None
    managed: bool = False


@dataclass
class ServerContext:
    """Shared state available to every MCP tool at runtime."""

    case_id: str
    db: CaseDB
    correlator: Correlator
    audit: AuditLog


_cfg: ServerConfig | None = None
_ctx: ServerContext | None = None
_ctx_lock = threading.Lock()
_job_store: JobStore | None = None


def get_cfg() -> ServerConfig:
    """Return the server config or raise if not initialised."""
    if _cfg is None:
        raise RuntimeError("Server not initialised. Call init_server() first.")
    return _cfg


def managed_case() -> str | None:
    return _cfg.intended_case if _cfg is not None and _cfg.managed else None


def get_ctx() -> ServerContext:
    """Return the active case context or raise if no case is loaded."""
    if _ctx is None:
        raise RuntimeError("No case loaded. Call scan_evidence or open_case first.")
    return _ctx


def has_ctx() -> bool:
    """Return True if a case is currently loaded."""
    return _ctx is not None


def get_job_store() -> JobStore:
    """Return the background job store or raise if not initialised."""
    if _job_store is None:
        raise RuntimeError("Server not initialised. Call init_server() first.")
    return _job_store


def slugify(name: str) -> str:
    """Convert a directory name into a valid case ID."""
    slug = name.lower()
    slug = re.sub(r"[^a-z0-9]+", "-", slug)
    return slug.strip("-") or "case"


_PATH_SEPARATORS: frozenset[str] = frozenset(
    sep for sep in (os.sep, os.altsep, "/") if sep is not None
)
"""Every character this platform treats as a path separator.

``/`` is included unconditionally: it separates on POSIX, and Windows accepts
it as well, so a case ID containing one is never a single path segment.
"""


def validate_case_id(case_id: str) -> str:
    """Return *case_id* if it names one path segment, else raise.

    Every case ID becomes a path -- ``db_dir / f"{case_id}.db"`` and the
    sidecars beside it, ``.audit.jsonl``, ``.report.md``, ``.iocs.csv`` and the
    rest. ``slugify`` guarantees that shape, but it was only applied to IDs
    mulder derived itself; an ID supplied by an agent went to the filesystem
    verbatim, so ``"../../../../home/analyst/cases/CASE-2024-007"`` wrote its
    case database outside the cases directory.

    The rule is containment and nothing else: an ID that contains no path
    separator is exactly one component once a suffix is appended, and one
    component cannot be ``.`` or ``..``, so it cannot leave ``db_dir``. Case
    IDs that were accepted before and do not escape -- ``Incident 2026``,
    ``café``, ``-case``, ``case..2026``, ``.hidden`` -- keep working.

    The one restriction beyond containment is control characters. A NUL
    truncates the name in the C library underneath ``open()``, so the file
    that is created is not the file that was named; the others corrupt the
    ``.audit.jsonl`` records and log lines the ID is written into. Neither is
    ever intentional in a case ID.

    Args:
        case_id: The identifier supplied by a caller.

    Returns:
        The identifier, unchanged.

    Raises:
        ValueError: If the identifier is empty, contains a path separator, or
            contains a control character.
    """
    if not case_id:
        raise ValueError("Invalid case_id: a case ID cannot be empty.")

    found = _PATH_SEPARATORS.intersection(case_id)
    if found:
        raise ValueError(
            f"Invalid case_id {case_id!r}: a case ID is one path segment, so it "
            f"cannot contain {''.join(sorted(found))!r}."
        )

    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in case_id):
        raise ValueError(
            f"Invalid case_id {case_id!r}: control characters are not allowed in a case ID."
        )

    return case_id


def init_server(
    db_dir: Path,
    case_id: str | None = None,
    max_workers: int = 8,
    mem_percent_limit: float = 90.0,
    cpu_percent_limit: float = 90.0,
    *,
    managed: bool = False,
    **_kwargs: object,
) -> None:
    """Initialise server-level config and optionally pre-load a case.

    Called by ``cli.py`` before ``mcp.run()``.
    """
    global _cfg, _job_store, _tool_limiter  # noqa: PLW0603

    _cfg = ServerConfig(
        db_dir=db_dir,
        max_workers=max_workers,
        mem_percent_limit=mem_percent_limit,
        cpu_percent_limit=cpu_percent_limit,
        run_id=os.environ.get(RUN_ID_ENV, ""),
        scope=os.environ.get(SCOPE_ENV, ""),
        intended_case=case_id or os.environ.get("MULDER_CASE_ID"),
        managed=managed,
    )

    _tool_limiter = anyio.CapacityLimiter(max_workers)

    _job_store = JobStore(
        max_workers=max_workers,
        tool_dispatch=_tool_dispatch_sync,  # Shared mutable ref; late registrations visible
    )

    _seed_psutil()

    if case_id is not None and not managed:
        validate_case_id(case_id)
        if (db_dir / f"{case_id}.db").exists():
            load_case(case_id)
        else:
            # The orchestrator passes --case-id to every agent session, including
            # the catalog one that runs before scan_evidence creates the case.
            logger.warning(
                "Case '%s' has no database yet; starting without it "
                "(scan_evidence will create it).",
                case_id,
            )

    logger.info("Mulder MCP server ready (db_dir=%s)", db_dir)


def _seed_psutil() -> None:
    """Prime psutil's CPU counter so the first real check returns valid data."""
    try:
        import psutil

        psutil.cpu_percent(interval=None)
    except (ImportError, AttributeError):
        pass


def _refuse_case_switch() -> None:
    """Reject a switch with active calls or jobs. Requires ``_ctx_lock``."""
    if _job_store is not None and (batch_id := _job_store.active_batch_id()):
        raise RuntimeError(
            f"Cannot switch cases: batch {batch_id} still has active jobs. "
            "Wait for completion or call wait(batch_id)."
        )
    others = len(_case_tool_calls - {_current_call.get()})
    if others:
        where = " on the open case" if _ctx is not None else ""
        raise RuntimeError(
            f"Cannot switch cases: {others} other tool call(s){where} "
            f"are still running. Wait for them to finish."
        )


@contextlib.contextmanager
def _case_switch() -> Iterator[None]:
    """Protect a whole transition; creation may nest a close or load on this thread."""
    global _case_switch_owner  # noqa: PLW0603
    me = threading.get_ident()
    with _ctx_lock:
        if _case_switch_owner == me:
            nested = True
        elif _case_switch_owner is not None:
            raise RuntimeError("Cannot switch cases: another case switch is in progress.")
        else:
            nested = False
            _refuse_case_switch()
            _case_switch_owner = me
    try:
        yield
    finally:
        if not nested:
            with _ctx_lock:
                _case_switch_owner = None


@_case_switch()
def _close_current_ctx() -> None:
    """Close the current case context if one is active."""
    global _ctx  # noqa: PLW0603
    with _ctx_lock:
        old_ctx, _ctx = _ctx, None
    if _job_store is not None:
        _job_store.release_producer()
    if old_ctx is not None:
        try:
            old_ctx.db.close()
        except Exception:
            logger.warning("Error closing case DB", exc_info=True)


def _build_context(case_id: str, db: CaseDB) -> ServerContext:
    """Build a ServerContext from a CaseDB."""
    global _ctx  # noqa: PLW0603

    from mulder.report.provenance import UNATTEMPTED

    run_id = os.environ.get(RUN_ID_ENV, "")
    if run_id:
        db.record_report_attempt(run_id, run_id, "unattempted", UNATTEMPTED)
    cfg = get_cfg()
    correlator = Correlator(db=db)
    audit = AuditLog(cfg.db_dir / f"{case_id}.audit.jsonl")

    with _ctx_lock:
        _ctx = ServerContext(
            case_id=case_id,
            db=db,
            correlator=correlator,
            audit=audit,
        )
    logger.info("Server context ready for case '%s'", case_id)
    return _ctx


@_case_switch()
def load_case(case_id: str) -> ServerContext:
    """Open (or re-open) a case and set it as the active context.

    Delegates context construction to ``_build_context``, which sets
    the global ``_ctx`` atomically under ``_ctx_lock``.  The old
    database is closed *after* the new context is installed.

    This is the choke point for the case-ID check, because it is the only
    place every path into a case database passes through: ``open_case``
    calls it, and so do ``init_server`` and the orchestrator's
    ``ServerBridge``, neither of which goes near the tool layer.
    ``open_case`` validates as well, but only so it can return a structured
    ``invalid_input`` response instead of raising -- the guard here is what
    makes the containment property hold for *every* caller.

    Raises:
        ValueError: If *case_id* is not a single path segment.
    """
    validate_case_id(case_id)

    cfg = get_cfg()
    pin = managed_case()
    if pin is not None and case_id != pin:
        raise ValueError("case_id must match the investigation case")
    logger.info("Opening case database for '%s' ...", case_id)

    with _ctx_lock:
        old_ctx = _ctx

    db_path = cfg.db_dir / f"{case_id}.db"
    if pin is not None and db_path.is_symlink():
        raise ValueError("Managed cases require a local database file")
    with case_lifecycle(db_path):
        new_db = CaseDB.open(case_id, cfg.db_dir)
    try:
        new_ctx = _build_context(case_id, new_db)
    except BaseException:
        new_db.close()
        raise
    if _job_store is not None:
        _job_store.release_producer()

    if old_ctx is not None and old_ctx.db is not None:
        try:
            old_ctx.db.close()
        except Exception:
            logger.warning("Error closing previous case DB", exc_info=True)

    return new_ctx


def _try_open_existing(
    case_id: str,
    evidence_root: str,
    replace: bool,
    db_dir: Path,
) -> tuple[CaseDB | None, dict[str, object] | None]:
    """Inspect an existing DB before either reusing or replacing it.

    The caller holds the case lifecycle lock. A returned handle belongs
    to the caller. With no handle or response, replacement may proceed.
    """
    existing = None
    try:
        if replace and (db_dir / f"{case_id}.db").stat().st_size == 0:
            return None, None
        existing = CaseDB.open(case_id, db_dir)
        meta = existing.get_case_metadata()
        source_count = existing.get_source_count()
        has_jobs = (
            replace
            and source_count == 0
            and JobRepository(
                existing.db_path, case_id, identity=existing.file_identity
            ).has_history()
        )
    except Exception as exc:
        if existing is not None:
            existing.close()
        import sqlite3

        original = getattr(exc, "orig", exc)
        repairable = getattr(original, "sqlite_errorcode", None) in (
            sqlite3.SQLITE_NOTADB,
            sqlite3.SQLITE_CORRUPT,
        )
        if not replace or not repairable:
            logger.exception("Failed to open existing case '%s'", case_id)
            from mulder.server.helpers import error_response, make_tool_call_id

            return None, error_response(
                make_tool_call_id(),
                "create_case",
                {"case_id": case_id, "evidence_root": evidence_root, "replace": replace},
                f"Failed to open existing case DB: {exc}",
                error_type="database_error",
                suggestion="Use replace=true to recreate the case." if repairable else None,
            )
        logger.warning(
            "Existing DB for '%s' is corrupt and replace=True; recreating.",
            case_id,
        )
        return None, None

    if source_count > 0:
        if replace:
            logger.warning(
                "Refusing to replace case '%s': database has %d indexed "
                "source(s). Opening existing database instead.",
                case_id,
                source_count,
            )
        return existing, {
            "status": "case_exists",
            "case_id": case_id,
            "created_at": meta.ingested_at,
            "evidence_root": meta.evidence_root,
            "source_count": source_count,
            "message": (
                f"Case '{case_id}' loaded ({source_count} sources already indexed). "
                "Archives were extracted by the catalog phase. "
                "Proceed directly with analysis tools (run_volatility, run_fls, "
                "run_evtx_parser, etc.). Do NOT re-extract archives."
            ),
        }

    if not replace or has_jobs:
        return existing, {
            "status": "case_exists",
            "case_id": case_id,
            "created_at": meta.ingested_at,
            "evidence_root": meta.evidence_root,
            "source_count": source_count,
            "message": (
                f"Case '{case_id}' loaded (0 sources indexed). Proceed with extraction tools."
            ),
        }

    existing.close()
    return None, None


@_case_switch()
def create_case(
    case_id: str, evidence_root: str, replace: bool = False
) -> ServerContext | dict[str, object]:
    """Create a new empty case and set it as the active context.

    No extractors are run; the agent populates the case incrementally
    by calling Tier 2 extraction tools.

    If a database for this case already exists and contains indexed
    sources, it is always opened rather than replaced. This prevents
    a second server instance (e.g. spawned between pipeline phases)
    from silently wiping extraction data. The ``replace`` flag only
    takes effect when the existing database is empty.

    When ``MULDER_CASE_ID`` is set in the environment, only that case
    ID is allowed. Attempts to create a different case are rejected
    and the enforced case is loaded instead.
    """
    validate_case_id(case_id)

    pin = managed_case()
    if pin is not None and case_id != pin:
        raise ValueError("case_id must match the investigation case")
    enforced_id = os.environ.get("MULDER_CASE_ID", "")
    if enforced_id and case_id != enforced_id:
        logger.warning(
            "Refusing to create case '%s': MULDER_CASE_ID enforces '%s'. "
            "Loading the enforced case instead.",
            case_id,
            enforced_id,
        )
        ctx = load_case(enforced_id)
        return {
            "status": "case_exists",
            "case_id": enforced_id,
            "source_count": ctx.db.get_source_count(),
            "message": (
                f"MULDER_CASE_ID enforces case '{enforced_id}'. "
                f"Refused to create '{case_id}'. Using enforced case."
            ),
        }

    _close_current_ctx()

    cfg = get_cfg()

    db_file = cfg.db_dir / f"{case_id}.db"
    if pin is not None and db_file.is_symlink():
        raise ValueError("Managed cases require a local database file")
    cfg.db_dir.mkdir(parents=True, exist_ok=True)
    with case_lifecycle(db_file):
        db = None
        response = None
        if db_file.exists():
            db, response = _try_open_existing(case_id, evidence_root, replace, cfg.db_dir)
        if db is None:
            if response is not None:
                return response
            if db_file.exists():
                db_file.unlink()
                for suffix in (".audit.jsonl", ".plaso"):
                    sidecar = cfg.db_dir / f"{case_id}{suffix}"
                    if sidecar.exists():
                        sidecar.unlink()
            logger.info("Creating empty case database for '%s' ...", case_id)
            db = CaseDB.create(case_id, evidence_root, cfg.db_dir)

    try:
        ctx = _build_context(case_id, db)
    except BaseException:
        db.close()
        raise
    return response if response is not None else ctx


_PARALLEL_TEXT_CAP = 500
_PARALLEL_RESULTS_CAP = 5


def _slim_result(result: Any) -> Any:
    """Trim a sub-tool result for inclusion in a run_parallel response.

    Caps inline ``raw_text`` and large ``results`` arrays so the
    combined parallel response stays within a reasonable token budget.
    Full data remains in the case DB for retrieval via ``search()`` or
    ``get_raw_output()``.
    """
    if not isinstance(result, dict):
        return result
    slimmed = dict(result)

    if isinstance(slimmed.get("raw_text"), str):
        text = slimmed["raw_text"]
        if len(text) > _PARALLEL_TEXT_CAP:
            slimmed["raw_text"] = text[:_PARALLEL_TEXT_CAP]
            slimmed["raw_text_truncated"] = True

    if isinstance(slimmed.get("results"), list):
        full = slimmed["results"]
        if len(full) > _PARALLEL_RESULTS_CAP:
            slimmed["results"] = full[:_PARALLEL_RESULTS_CAP]
            slimmed["results_truncated"] = True
            slimmed["results_total"] = len(full)

    if isinstance(slimmed.get("results"), dict):
        inner = dict(slimmed["results"])
        slimmed["results"] = inner
        for k, v in inner.items():
            if isinstance(v, str) and len(v) > _PARALLEL_TEXT_CAP:
                inner[k] = v[:_PARALLEL_TEXT_CAP]
                slimmed.setdefault("truncated_fields", []).append(k)

    return slimmed


_SEQUENTIAL_ONLY: set[str] = {
    "run_bulk_extractor",
}


def _is_error_result(result: Any) -> bool:
    """True for a run_parallel task result that records a failure."""
    return isinstance(result, dict) and ("error" in result or result.get("status") == "error")


@mcp.tool()
@tool_access(EXECUTORS)
async def run_parallel(tasks: list[dict[str, Any]]) -> dict[str, Any]:
    """Run multiple tool calls in parallel and return all results.

    Use this when you need to run the same tool on multiple evidence items
    (e.g., extracting 4 archives, running fls on 4 disk images) or any mix
    of independent tools that can safely execute concurrently. Only tools
    your own session may call directly can be run this way; any other task
    is refused with an error and the rest still run.

    Each task specifies a tool name and its arguments.  All tasks execute
    in parallel worker threads bounded by ``max_workers``.  Tools that
    spawn heavy child processes (e.g. ``run_bulk_extractor``) are
    automatically run sequentially to avoid resource exhaustion.
    ``open_case`` and ``scan_evidence`` switch cases and cannot run here.

    Args:
        tasks: List of objects, each with ``tool`` (a bare or ``mcp__mulder__``-prefixed
            tool name) and optional ``args`` (dict of keyword arguments for that tool).
    """
    from uuid import uuid4

    from mulder.server.helpers import current_batch_id, hash_output

    batch_id = f"bp_{uuid4().hex[:8]}"
    results: list[Any] = [None] * len(tasks)
    open_case_id = get_ctx().case_id if has_ctx() else None

    def _prepare_call(
        tool_name: str, arguments: dict[str, Any]
    ) -> tuple[Callable[..., Any], dict[str, Any]] | str:
        fn = _tool_dispatch.get(tool_name)
        if fn is None:
            return f"Unknown tool: {tool_name}"
        # The other tasks run on the case open when the batch started.
        if tool_name in _CASE_SWITCH_TOOLS:
            return (
                f"{tool_name} switches cases and cannot run inside run_parallel; call it directly."
            )
        # Nested dispatchers use the same calling session allowlist.
        if not may_dispatch(tool_name):
            logger.warning(
                "run_parallel: refusing %s, not in the calling session's allowed tools",
                tool_name,
            )
            return f"{tool_name} is not available through run_parallel"
        try:
            arguments = validate_call(tool_name, fn, **arguments)
        except (TypeError, ValueError) as exc:
            return str(exc)
        arguments = fill_case_id(fn, arguments, open_case_id)
        validated = validate_tool_args(fn, arguments)
        if isinstance(validated, str):
            return f"{tool_name}: {validated}"
        return fn, validated

    async def _run_one(
        idx: int, tool_name: str, fn: Callable[..., Any], arguments: dict[str, Any]
    ) -> None:
        token = current_batch_id.set(batch_id)
        try:
            results[idx] = await fn(**arguments)
        except Exception as exc:
            logger.exception("run_parallel: %s failed", tool_name)
            results[idx] = {"error": f"{tool_name} failed: {exc}"}
        finally:
            current_batch_id.reset(token)

    labels: list[str | None] = []
    parallel_tasks: list[tuple[int, str, Callable[..., Any], dict[str, Any]]] = []
    sequential_tasks: list[tuple[int, str, Callable[..., Any], dict[str, Any]]] = []
    t0 = time.monotonic()

    for i, task in enumerate(tasks):
        label = task.get("tool") if isinstance(task, dict) else None
        labels.append(label if isinstance(label, str) else None)
        if not isinstance(task, dict) or "tool" not in task:
            results[i] = {"error": f"Task {i} missing required 'tool' key"}
            continue
        if not isinstance(label, str):
            results[i] = {"error": f"Task {i} 'tool' must be a string"}
            continue
        arguments = task.get("args", {})
        if not isinstance(arguments, dict) or any(not isinstance(key, str) for key in arguments):
            results[i] = {"error": f"Task {i} 'args' must be an object with string keys"}
            continue
        tool_name = label.removeprefix("mcp__mulder__")
        prepared = _prepare_call(tool_name, arguments)
        if isinstance(prepared, str):
            results[i] = {"error": prepared}
            continue
        fn, validated = prepared
        queue = sequential_tasks if tool_name in _SEQUENTIAL_ONLY else parallel_tasks
        queue.append((i, tool_name, fn, validated))

    async with anyio.create_task_group() as tg:
        for call in parallel_tasks:
            tg.start_soon(_run_one, *call)

    for call in sequential_tasks:
        await _run_one(*call)

    elapsed_ms = (time.monotonic() - t0) * 1000

    # A nested run_parallel answers with its batch_id rather than a tool_call_id.
    sub_call_ids = [
        str(r.get("tool_call_id") or r.get("batch_id"))
        for r in results
        if isinstance(r, dict) and (r.get("tool_call_id") or r.get("batch_id"))
    ]

    if has_ctx():
        ctx = get_ctx()
        ctx.audit.log_tool_call(
            tool_call_id=batch_id,
            tool_name="run_parallel",
            params={"tasks": labels},
            output_hash=hash_output(results),
            duration_ms=elapsed_ms,
            sub_calls=sub_call_ids,
            batch_id=None,
            # Nothing ran (every task refused, rejected or failed): not evidence.
            status="error" if tasks and all(_is_error_result(r) for r in results) else None,
        )

    return {
        "batch_id": batch_id,
        "parallel_results": [
            {"tool": label, "result": _slim_result(result)}
            for label, result in zip(labels, results, strict=True)
        ],
        "total_tasks": len(tasks),
    }


import mulder.server.tools as _tools  # noqa: E402, F401
