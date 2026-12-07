"""Cross-process extraction observation using disposable synthetic cases."""

from __future__ import annotations

import asyncio
import json
import os
import select
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from claude_agent_sdk import ClaudeAgentOptions
from claude_agent_sdk.types import (
    AssistantMessage,
    ResultMessage,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
)

from mulder.db import CaseDB
from mulder.job_status import (
    SCOPE_ENV,
    JobRepository,
    ObservationError,
    Producer,
    owner_path,
    project_result,
    submission_scope,
)
from mulder.orchestrator import runner as runner_module
from mulder.orchestrator.budget import TokenBudgetReached
from mulder.orchestrator.errors import ExtractionBarrierError
from mulder.orchestrator.phases import CATALOG, EXTRACTION
from mulder.orchestrator.runner import Orchestrator
from mulder.orchestrator.session import SessionExecutor
from mulder.orchestrator.types import (
    AnalystResult,
    ExecutionResults,
    InvestigationResult,
    PhaseResult,
    Plan,
)
from mulder.server import app
from mulder.server.helpers import current_batch_id
from mulder.server.jobs import JobStore

_FAKE_TOOL = """
import os
import time
from pathlib import Path
from mulder.cli import cli
from mulder.server.app import _tool_dispatch_sync
from mulder.server.helpers import tool_response, make_tool_call_id

def controlled(marker: str, release: str = "") -> dict:
    with Path(marker).open("a") as stream:
        stream.write("called\\n")
    deadline = time.monotonic() + 45
    while release and not Path(release).exists():
        if time.monotonic() >= deadline:
            raise TimeoutError("test did not release worker")
        time.sleep(0.01)
    response = tool_response(
        make_tool_call_id(), "controlled", {"source": "synthetic.test"},
        {"line_count": 1, "windows_indexed": 0}, source="synthetic.test",
    )
    return {**response, "source_name": "synthetic.test", "private_payload": "audit fixture"}


_tool_dispatch_sync["controlled"] = controlled
if os.environ.get("MULDER_TEST_EXIT_BEFORE_ENQUEUE") == "1":
    from mulder.server.jobs import JobStore
    JobStore._schedule = lambda *args, **kwargs: os._exit(23)
cli()
"""


class StdioServer:
    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self.proc = proc
        self.sequence = 0

    def send(self, method: str, params: dict[str, Any] | None = None) -> int:
        self.sequence += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message.update(id=self.sequence, params=params)
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()
        return self.sequence

    def receive(self, request: int) -> dict[str, Any]:
        assert self.proc.stdout is not None
        deadline = time.monotonic() + 30
        while True:
            assert select.select([self.proc.stdout], [], [], max(0, deadline - time.monotonic()))[
                0
            ], "stdio MCP request timed out"
            line = self.proc.stdout.readline()
            assert line, f"server {self.proc.pid} closed stdout"
            response = json.loads(line)
            if response.get("id") == request:
                assert "error" not in response, response
                result: dict[str, Any] = response["result"]
                return result

    def tool(self, name: str, **arguments: Any) -> dict[str, Any]:
        return self.receive_tool(self.send("tools/call", {"name": name, "arguments": arguments}))

    def receive_tool(self, request: int) -> dict[str, Any]:
        response = self.receive(request)
        assert not response.get("isError"), response
        data: dict[str, Any] = response.get("structuredContent") or json.loads(
            response["content"][0]["text"]
        )
        return data


@contextmanager
def _server(
    root: Path,
    case: str,
    run: str = "",
    scope: str = "",
    *,
    producer: bool = False,
    crash_before_enqueue: bool = False,
) -> Iterator[StdioServer]:
    command = (
        [sys.executable, "-c", _FAKE_TOOL]
        if producer
        else [
            sys.executable,
            "-m",
            "mulder.cli",
        ]
    )
    command += [
        "serve",
        "--case-id",
        case,
        "--db-dir",
        str(root),
        "--workers",
        "1",
        "--mem-limit",
        "0",
        "--cpu-limit",
        "0",
    ]
    env = {
        **os.environ,
        "MULDER_REPORT_RUN_ID": run,
        "MULDER_EXTRACTION_SCOPE": scope,
        "MULDER_CASE_ID": "",
        "MULDER_TEST_EXIT_BEFORE_ENQUEUE": "1" if crash_before_enqueue else "",
    }
    env.pop("MULDER_ALLOWED_TOOLS", None)
    with (
        (root / "stdio.log").open("a") as log,
        subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=log,
            text=True,
            env=env,
        ) as proc,
    ):
        server = StdioServer(proc)
        try:
            init = server.send(
                "initialize",
                {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "case-job-test", "version": "1"},
                },
            )
            assert server.receive(init)["serverInfo"]["name"] == "Mulder"
            server.send("notifications/initialized")
            yield server
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)


def _task(marker: Path, release: Path | None = None) -> dict[str, Any]:
    return {
        "tool": "controlled",
        "args": {"marker": str(marker), "release": str(release) if release else ""},
    }


def _until_written(path: Path) -> None:
    end = time.monotonic() + 15
    while not path.is_file() and time.monotonic() < end:
        time.sleep(0.01)
    assert path.is_file(), path


def test_two_stdio_producers_and_observers(tmp_path: Path) -> None:
    for case in ("case", "other"):
        CaseDB.create(case, "synthetic fixture", tmp_path).close()
    repo = JobRepository(tmp_path / "case.db", "case", "run")
    release = tmp_path / "allow-completion"
    marker = tmp_path / "started"
    with (
        _server(tmp_path, "case", "run", "scope", producer=True) as producer,
        _server(tmp_path, "case", "run") as consumer,
        _server(tmp_path, "case", "foreign") as foreign,
    ):
        assert producer.proc.pid != consumer.proc.pid
        accepted = producer.tool("start_extraction_batch", tasks=[_task(marker, release)])
        assert accepted["status"] == "submitted", accepted
        batch = accepted["batch_id"]
        _until_written(marker)
        [row] = repo.snapshot([batch])[batch]
        job = row["job_id"]
        assert producer.tool("check_extraction_status", batch_id=batch)["running"] == 1
        assert consumer.tool("check_extraction_status", batch_id=batch)["running"] == 1
        assert producer.tool("open_case", case_id="other")["status"] == "error"
        for reader in (foreign, consumer):
            if reader is consumer:
                assert reader.tool("open_case", case_id="other")["case_id"] == "other"
            assert reader.tool("check_extraction_status", batch_id=batch)["status"] == "error"
            assert reader.tool("wait", job_id=job)["error_message"].startswith("Unknown job")
            assert reader.tool("get_completed_results", batch_id=batch)["status"] == "error"
        assert consumer.tool("open_case", case_id="case")["case_id"] == "case"
        partial = consumer.tool("wait_all", batch_ids=[batch, batch, "missing"])
        assert not partial["all_done"] and partial["status"] == "error"
        assert list(partial["batch_results"]) == [batch]
        invalid = consumer.tool("wait_all", batch_ids=["missing"])
        assert invalid["status"] == "error" and not invalid["all_done"]
        timeout = consumer.tool("wait", job_id=job, seconds=1)
        assert timeout["status"] == "timeout", timeout
        assert consumer.tool("check_extraction_status", batch_id=batch)["interrupted"] == 0

        request = consumer.send(
            "tools/call",
            {"name": "wait_all", "arguments": {"batch_ids": [batch], "poll_interval": 1}},
        )
        release.touch()
        done = consumer.receive_tool(request)
        assert done["all_done"] and done["all_succeeded"], done
        assert consumer.tool("wait", batch_id=batch)["status"] == "done"
        observed = consumer.tool("wait", job_id=job)["result"]
        local = producer.tool("wait", job_id=job)["result"]
        assert observed["result_projected"] and "private_payload" not in observed
        assert local["private_payload"] == "audit fixture"
        audit_path = tmp_path / "case.audit.jsonl"
        saved_audit = tmp_path / "saved-audit.jsonl"
        audit_path.rename(saved_audit)
        audit_path.mkdir()
        try:
            request = consumer.send(
                "tools/call",
                {
                    "name": "get_completed_results",
                    "arguments": {"batch_id": batch},
                },
            )
            assert consumer.receive(request).get("isError")
        finally:
            audit_path.rmdir()
            saved_audit.rename(audit_path)
        for reader in (consumer, producer):
            filtered = reader.tool("get_completed_results", batch_id=batch, tool_names=["other"])
            assert filtered["results_returned"] == 0
            response = reader.tool("get_completed_results", batch_id=batch)
            [result] = response["results"]
            assert result["source"] == result["source_name"] == "synthetic.test"
            assert result["line_count"] == 1 and result["result_status"] == "success"
            assert result["tool_call_id"] == observed["tool_call_id"]
            if reader is consumer:
                for ref in (response["tool_call_id"], result["tool_call_id"]):
                    finding = consumer.tool(
                        "submit_finding",
                        title="Synthetic finding",
                        description="Test fixture",
                        severity="info",
                        confidence="inference",
                        evidence_refs=[ref],
                        sources=["synthetic.test"],
                    )
                    assert finding["status"] == "accepted", finding
            assert reader.tool("get_completed_results", batch_id=batch)["results_returned"] == 0
        audit = [json.loads(line) for line in audit_path.read_text().splitlines()]
        assert any(
            entry.get("batch_id") == batch
            and entry.get("tool_call_id") == observed["tool_call_id"]
            for entry in audit
        )
        assert any(entry.get("sub_calls") == [observed["tool_call_id"]] for entry in audit)
        by_id = {entry["tool_call_id"]: entry for entry in audit if entry["type"] == "tool_call"}
        assert by_id[partial["tool_call_id"]]["status"] == "error"
        assert by_id[invalid["tool_call_id"]]["status"] == "error"
        assert producer.tool("open_case", case_id="other")["case_id"] == "other"
        assert producer.tool("wait", job_id=job)["error_message"].startswith("Unknown job")
        assert producer.tool("get_completed_results", batch_id=batch)["status"] == "error"
        assert producer.tool("open_case", case_id="case")["case_id"] == "case"
        started = tmp_path / "eof-started"
        eof_release = tmp_path / "eof-release"
        eof_batch = producer.tool("start_extraction_batch", tasks=[_task(started, eof_release)])
        _until_written(started)
        assert producer.proc.stdin is not None
        producer.proc.stdin.close()
        assert producer.proc.poll() is None
        eof_release.touch()
        assert producer.proc.wait(timeout=20) == 0
        assert consumer.tool("wait", batch_id=eof_batch["batch_id"])["batch_status"][
            "all_succeeded"
        ]

    with _server(tmp_path, "case") as reopened:
        assert reopened.tool("wait", batch_id=batch)["status"] == "done"
        assert reopened.tool("get_completed_results", batch_id=batch)["results_returned"] == 1


def test_killed_producer_interrupts_only_unfinished_jobs(tmp_path: Path) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    repo = JobRepository(tmp_path / "case.db", "case", "run")
    success, active, queued = (tmp_path / name for name in ("success", "active", "queued"))
    with _server(tmp_path, "case", "run", "scope", producer=True) as producer:
        submitted = producer.tool(
            "start_extraction_batch",
            tasks=[
                _task(success),
                _task(active, tmp_path / "never"),
                _task(queued),
            ],
        )
        batch = submitted["batch_id"]
        _until_written(active)
        rows = repo.snapshot([batch])[batch]
        assert [row["state"] for row in rows] == ["completed", "running", "pending"]
        lock = owner_path(repo.path, rows[1]["owner"])
        moved = lock.with_suffix(".hidden")
        lock.rename(moved)
        try:
            with pytest.raises(ObservationError, match="Cannot verify extraction producer"):
                repo.snapshot([batch])
        finally:
            moved.rename(lock)
        assert repo.snapshot([batch])[batch][1]["state"] == "running"
        producer.proc.kill()
        producer.proc.wait(timeout=10)
    with (
        _server(tmp_path, "case", "run") as consumer,
        _server(tmp_path, "case", "run") as second,
        ThreadPoolExecutor(2) as pool,
    ):
        start = threading.Barrier(2)

        def reconcile(server: StdioServer) -> dict[str, Any]:
            start.wait(timeout=5)
            return server.tool("wait_all", batch_ids=[batch], poll_interval=1)

        views = [pool.submit(reconcile, server) for server in (consumer, second)]
        for view in views:
            response = view.result(timeout=10)
            assert response["all_done"] and not response["all_succeeded"]
            status = response["batch_results"][batch]
            assert (status["completed"], status["failed"], status["interrupted"]) == (1, 2, 2)
        assert consumer.tool("get_completed_results", batch_id=batch)["results_returned"] == 1
    assert success.read_text() == active.read_text() == "called\n"
    assert not queued.exists()


def test_stdio_crash_after_batch_commit_before_enqueue(tmp_path: Path) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    marker = tmp_path / "must-not-run"
    with (
        _server(tmp_path, "case", "run") as consumer,
        _server(
            tmp_path, "case", "run", "scope", producer=True, crash_before_enqueue=True
        ) as producer,
    ):
        producer.send(
            "tools/call",
            {"name": "start_extraction_batch", "arguments": {"tasks": [_task(marker)]}},
        )
        assert producer.proc.wait(timeout=10) == 23
        repo = JobRepository(tmp_path / "case.db", "case", "run")
        [batch] = repo.seal("scope", time.monotonic() + 5)
        assert repo.snapshot([batch], reconcile=False)[batch][0]["state"] == "pending"
        result = consumer.tool("wait_all", batch_ids=[batch])
        assert result["all_done"] and not result["all_succeeded"]
        assert result["batch_results"][batch]["interrupted"] == 1
    assert not marker.exists()


@pytest.mark.asyncio()
@pytest.mark.parametrize("interrupted", [False, True])
async def test_runner_orders_analyst_after_committed_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interrupted: bool
) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    runner = Orchestrator("synthetic fixture", case_id="case", db_dir=tmp_path)
    repo = JobRepository(tmp_path / "case.db", "case", runner.report_run_id)
    producer = Producer(repo.path)
    batch, job = "bg_registered", "job_registered"
    observed = asyncio.Event()
    finish = threading.Event()
    history: list[str] = []
    snapshot = JobRepository.snapshot

    def note_probe(self: JobRepository, *args: Any, **kwargs: Any) -> Any:
        rows = snapshot(self, *args, **kwargs)
        if kwargs.get("deadline") is not None:
            finish.set()
        return rows

    async def executor(*args: Any, **kwargs: Any) -> ExecutionResults:
        assert (scope := submission_scope.get())
        repo.register(
            batch,
            producer.token,
            scope,
            "tc_submission",
            [("job_success", "controlled"), (job, "controlled")],
        )
        assert repo.transition(
            batch,
            "job_success",
            producer.token,
            "pending",
            0,
            state="running",
            attempt=1,
            started_at=time.time(),
        )
        assert repo.transition(
            batch,
            "job_success",
            producer.token,
            "running",
            1,
            state="completed",
            finished_at=time.time(),
            result='{"tool_call_id":"tc_success"}',
        )
        assert repo.transition(
            batch,
            job,
            producer.token,
            "pending",
            0,
            state="running",
            attempt=1,
            started_at=time.time(),
        )
        observed.set()
        # SDK transport lost the response and counted no extraction calls.
        return ExecutionResults("plan", [], 0, False)

    async def analyst(*args: Any, **kwargs: Any) -> AnalystResult:
        assert history == ["committed"]
        assert [row["state"] for row in repo.snapshot([batch])[batch]] == ["completed", "failed"]
        assert args[2].coverage_gaps[0]["job_id"] == job
        history.append("analyst")
        return AnalystResult(1, None, [], 1)

    monkeypatch.setattr(JobRepository, "snapshot", note_probe)
    monkeypatch.setattr(
        runner._roles,
        "run_planner",
        AsyncMock(
            return_value=Plan(
                "plan",
                [{"tool": "controlled"}],
                [],
                [],
                "",
                0,
            )
        ),
    )
    monkeypatch.setattr(runner._roles, "run_executor", executor)
    monkeypatch.setattr(runner._roles, "run_analyst", analyst)
    monkeypatch.setattr(runner, "_validate_phase", AsyncMock(return_value=None))
    utility = AsyncMock(side_effect=AssertionError("no utility model query"))
    monkeypatch.setattr(runner._session, "execute_utility", utility)
    pending = asyncio.create_task(runner._run_split_phase(EXTRACTION))
    try:
        await asyncio.wait_for(observed.wait(), 5)
        assert await asyncio.to_thread(finish.wait, 5)
        assert not pending.done()
        if interrupted:
            producer.close()
            with pytest.raises(ExtractionBarrierError, match="interrupted"):
                await pending
            assert history == []
        else:
            assert repo.transition(
                batch,
                job,
                producer.token,
                "running",
                1,
                state="failed",
                error="synthetic failure",
                finished_at=time.time(),
            )
            history.append("committed")
            assert (await pending).success
            assert history == ["committed", "analyst"]
        utility.assert_not_awaited()
    finally:
        if not interrupted:
            producer.close()
        if not pending.done():
            pending.cancel()


def test_seal_and_registration_and_old_case_migration(tmp_path: Path) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    repo = JobRepository(tmp_path / "case.db", "case", "run")
    with repo.transaction(write=True) as conn:
        for table in ("extraction_jobs", "extraction_batches", "extraction_scopes"):
            conn.exec_driver_sql(f"DROP TABLE {table}")

    start = threading.Barrier(2)

    def open_case() -> None:
        start.wait(timeout=5)
        CaseDB.open("case", tmp_path).close()

    with ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(open_case) for _ in range(2)]
        for future in futures:
            future.result(timeout=10)

    producer = Producer(repo.path)
    try:
        assert repo.seal("empty", time.monotonic() + 5) == set()
        with pytest.raises(ObservationError, match="sealed"):
            repo.register("bg_late", producer.token, "empty", "tc_late", [("job_late", "fake")])
        assert repo.snapshot(["bg_late"]) == {}
        repo.register("bg_ok", producer.token, "open", "tc_ok", [("job_ok", "fake")])
        assert repo.seal("open", time.monotonic() + 5) == {"bg_ok"}
        assert not repo.transition(
            "bg_ok", "job_ok", producer.token, "running", 2, state="completed"
        )
    finally:
        producer.close()


def test_replacement_protects_zero_source_history_and_rejects_stale_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app, "_cfg", app.ServerConfig(db_dir=tmp_path))
    monkeypatch.setattr(app, "_ctx", None)
    monkeypatch.setattr(app, "_job_store", None)
    with CaseDB.create("case", "synthetic fixture", tmp_path) as db:
        stale = JobRepository(db.db_path, "case", "run", db.file_identity, db.generation)
    try:
        assert isinstance(app.create_case("case", "replacement", replace=True), app.ServerContext)
        with pytest.raises(ObservationError, match="Reopen the case"):
            stale.seal("old", time.monotonic() + 2)
        repo = JobRepository(stale.path, "case", "run")
        assert not repo.seal("empty", time.monotonic() + 2)
        response = app.create_case("case", "discarded", replace=True)
        assert isinstance(response, dict) and response["status"] == "case_exists"
        assert response["evidence_root"] == "replacement" and response["source_count"] == 0
    finally:
        app._close_current_ctx()


def test_replace_serializes_with_atomic_admission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app, "_cfg", app.ServerConfig(db_dir=tmp_path))
    monkeypatch.setattr(app, "_ctx", None)
    monkeypatch.setattr(app, "_job_store", None)
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    repo = JobRepository(tmp_path / "case.db", "case")
    producer = Producer(repo.path)
    uncommitted, replacing, release = (threading.Event() for _ in range(3))
    transaction = repo.transaction

    @contextmanager
    def hold_commit(*, write: bool = False, deadline: float | None = None) -> Iterator[Any]:
        with transaction(write=write, deadline=deadline) as conn:
            yield conn
            if write:
                uncommitted.set()
                assert release.wait(5)

    def replace() -> app.ServerContext | dict[str, object]:
        replacing.set()
        return app.create_case("case", "replacement", replace=True)

    monkeypatch.setattr(repo, "transaction", hold_commit)
    try:
        with ThreadPoolExecutor(2) as pool:
            registration = pool.submit(
                repo.register,
                "bg_batch",
                producer.token,
                "",
                "tc_submit",
                [("job_one", "fake"), ("job_two", "fake")],
            )
            try:
                assert uncommitted.wait(5)
                assert not repo.snapshot(["bg_batch"])
                replacement = pool.submit(replace)
                assert replacing.wait(5)
            finally:
                release.set()
            registration.result(timeout=5)
            response = replacement.result(timeout=5)
            assert isinstance(response, dict) and response["status"] == "case_exists"
        assert len(repo.snapshot(["bg_batch"])["bg_batch"]) == 2
    finally:
        producer.close()
        app._close_current_ctx()


def test_sqlite_busy_deadline_and_registration_before_enqueue(
    tmp_path: Path,
) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    repo = JobRepository(tmp_path / "case.db", "case", "run")
    producer = Producer(repo.path)
    repo.register("bg_lost", producer.token, "scope", "tc", [("job_lost", "fake")])
    producer.close()
    with sqlite3.connect(repo.path) as writer:
        writer.execute("BEGIN IMMEDIATE")
        start = time.monotonic()
        with pytest.raises(ObservationError, match="locked"):
            repo.snapshot(["bg_lost"], deadline=start + 0.04)
        assert time.monotonic() - start < 1
        assert repo.snapshot(["bg_lost"], reconcile=False)["bg_lost"][0]["state"] == "pending"
    assert repo.snapshot(["bg_lost"])["bg_lost"][0]["state"] == "interrupted"


def test_partial_enqueue_and_failed_registration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    repo = JobRepository(tmp_path / "case.db", "case", "run")
    invoked: list[str] = []

    def controlled(name: str) -> dict[str, str]:
        invoked.append(name)
        return {"source": "synthetic"}

    monkeypatch.setattr(app, "wait_for_resources", lambda tool: None)
    store = JobStore(1, {"controlled": controlled})
    original_submit = store._executor.submit
    calls = 0

    def fail_second(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("synthetic scheduler failure")
        return original_submit(*args, **kwargs)

    monkeypatch.setattr(store._executor, "submit", fail_second)
    tasks = [{"tool": "controlled", "args": {"name": name}} for name in ("one", "two", "three")]
    try:
        assert repo.seal("sealed", time.monotonic() + 2) == set()
        with pytest.raises(ObservationError, match="sealed"):
            store.submit_batch(tasks, repository=repo, scope="sealed")
        assert not store.batch_ids() and calls == 0
        batch = store.submit_batch(tasks, repository=repo, scope="accept")
        assert store.wait_for_batch(batch.batch_id, 10)
        rows = repo.snapshot([batch.batch_id])[batch.batch_id]
        assert [row["state"] for row in rows] == ["completed", "failed", "failed"]
        assert invoked == ["one"]
        assert "scheduler failure" in rows[1]["error"]
    finally:
        store.shutdown(wait=True)


def test_shared_delivery_has_one_winner_and_supports_repeat_reads(tmp_path: Path) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    repo = JobRepository(tmp_path / "case.db", "case")
    producer = Producer(repo.path)
    try:
        repo.register("bg_batch", producer.token, "", "tc", [("job_id", "fake")])
        assert repo.transition(
            "bg_batch",
            "job_id",
            producer.token,
            "pending",
            0,
            state="running",
            attempt=1,
            started_at=time.time(),
        )
        assert repo.transition(
            "bg_batch",
            "job_id",
            producer.token,
            "running",
            1,
            state="completed",
            finished_at=time.time(),
            result='{"tool_call_id":"tc_result"}',
        )
    finally:
        producer.close()

    observer = JobStore(1, {})
    start = threading.Barrier(2)

    def read() -> list[dict[str, Any]]:
        start.wait(timeout=5)
        result = observer.get_shared_results(repo, "bg_batch")
        assert result is not None
        return result

    try:
        with ThreadPoolExecutor(2) as pool:
            requests = [pool.submit(read) for _ in range(2)]
            assert sorted(len(request.result(timeout=10)) for request in requests) == [0, 1]
        repeated = observer.get_shared_results(repo, "bg_batch", only_new=False)
        assert repeated and repeated[0]["result"]["tool_call_id"] == "tc_result"
        assert observer.get_shared_results(repo, "bg_batch") == []
    finally:
        observer.shutdown(wait=True)


def test_projection_preserves_ids_and_bounds_encoded_metadata() -> None:
    projection = project_result(
        {
            "source": "α" * 16384,
            "source_name": "synthetic source",
            "tool_call_id": "tc_citation",
            "windows_indexed": 3,
            "citation_ids": ["tc_second"],
            "error_message": float("nan"),
            "raw": {"file_contents": "this has no place in a status DB"},
        }
    )
    assert len(projection.encode()) <= 16384
    assert json.loads(projection) == {
        "result_projected": True,
        "omitted_identifiers": ["source"],
        "result_truncated": True,
        "source_name": "synthetic source",
        "tool_call_id": "tc_citation",
        "windows_indexed": 3,
        "citation_ids": ["tc_second"],
    }


def test_sdk_attestation_requires_the_corresponding_successful_submit_call() -> None:
    from types import SimpleNamespace

    seen: set[str] = set()
    pending: set[str] = set()
    calls = [
        ToolUseBlock("submit", "mcp__mulder__start_extraction_batch", {}),
        ToolUseBlock("wrong", "mcp__mulder__wait_all", {}),
        ToolUseBlock("skipped", "mcp__mulder__start_extraction_batch", {}),
        ToolUseBlock("error", "mcp__mulder__start_extraction_batch", {}),
        ToolUseBlock("malformed", "mcp__mulder__start_extraction_batch", {}),
    ]
    payload = '{"status":"submitted","batch_id":"bg_registered"}'
    replies = [
        ToolResultBlock("submit", [{"type": "text", "text": payload}], False),
        ToolResultBlock("wrong", payload.replace("registered", "foreign"), False),
        ToolResultBlock("skipped", '{"status":"all_skipped","batch_id":"bg_skipped"}', False),
        ToolResultBlock("error", payload.replace("registered", "error"), True),
        ToolResultBlock("malformed", "model text bg_fake", False),
    ]
    for content in (calls, replies):
        SessionExecutor._extract_batch_ids_from_message(
            SimpleNamespace(content=content),
            seen,
            pending,
        )
    assert seen == {"bg_registered"}


@pytest.mark.asyncio()
@pytest.mark.parametrize("mode", ["attestation", "timeout", "db_error", "budget"])
async def test_incomplete_scope_stops_before_analyst(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    runner = Orchestrator("synthetic fixture", case_id="case", db_dir=tmp_path)
    repo = JobRepository(tmp_path / "case.db", "case", runner.report_run_id)
    producer = Producer(repo.path)
    attempts = 0

    async def executor(*args: Any, **kwargs: Any) -> ExecutionResults:
        nonlocal attempts
        attempts += 1
        if mode == "attestation":
            return ExecutionResults("plan", [], 0, False, batch_ids={"bg_unknown"})
        repo.register(
            "bg_work", producer.token, submission_scope.get(), "tc", [("job_work", "tool")]
        )
        if mode == "db_error":
            owner_path(repo.path, producer.token).unlink()
        if mode == "budget":
            raise TokenBudgetReached("synthetic budget stop")
        return ExecutionResults("plan", [], 0, False)

    analyst = AsyncMock()
    if mode in {"timeout", "budget"}:
        monkeypatch.setattr(runner_module, "_EXTRACTION_WAIT_SECONDS", 1.0)
    monkeypatch.setattr(
        runner._roles,
        "run_planner",
        AsyncMock(
            return_value=Plan(
                "plan",
                [{"tool": "controlled"}],
                [],
                [],
                "",
                0,
            )
        ),
    )
    monkeypatch.setattr(runner._roles, "run_executor", executor)
    monkeypatch.setattr(runner._roles, "run_analyst", analyst)
    expected = {
        "attestation": "outside this scope",
        "db_error": "Cannot verify",
        "timeout": "timed out",
        "budget": "timed out",
    }
    try:
        with pytest.raises(ExtractionBarrierError, match=expected[mode]):
            await asyncio.wait_for(runner._run_split_phase(EXTRACTION), timeout=10)
        analyst.assert_not_awaited()
        assert attempts == 1
    finally:
        producer.close()


@pytest.mark.asyncio()
async def test_concurrent_invocations_seal_distinct_scopes(tmp_path: Path) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    runner = Orchestrator("synthetic fixture", case_id="case", db_dir=tmp_path)
    repo = JobRepository(tmp_path / "case.db", "case", runner.report_run_id)
    ready = asyncio.Event()
    scopes: dict[str, str] = {}
    producer = Producer(repo.path)

    async def execute(label: str) -> ExecutionResults:
        scopes[label] = submission_scope.get()
        if len(scopes) == 2:
            ready.set()
        await asyncio.wait_for(ready.wait(), 5)
        assert submission_scope.get() == scopes[label]
        if label == "has-work":
            repo.register("bg_work", producer.token, scopes[label], "tc", [("job_work", "fake")])
            assert repo.transition(
                "bg_work", "job_work", producer.token, "pending", 0, state="running", attempt=1
            )
            assert repo.transition(
                "bg_work", "job_work", producer.token, "running", 1, state="completed"
            )
        return ExecutionResults(label, [], 0, False)

    try:
        work, empty = await asyncio.gather(
            runner._run_scoped_producer(lambda: execute("has-work")),
            runner._run_scoped_producer(lambda: execute("empty")),
        )
        assert len(set(scopes.values())) == 2 and not submission_scope.get()
        assert work.tool_calls == 1 and empty.tool_calls == 0
        for scope in scopes.values():
            with pytest.raises(ObservationError, match="sealed"):
                repo.register("bg_late", producer.token, scope, "tc", [("job_late", "fake")])
    finally:
        producer.close()


def test_persistence_failure_leaves_live_job_unresolved_without_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    repo = JobRepository(tmp_path / "case.db", "case", "run")
    original = repo.transition
    calls: list[str] = []

    def reject_terminal(*args: Any, **values: Any) -> bool:
        if values["state"] == "completed":
            raise ObservationError("synthetic terminal write failure")
        return original(*args, **values)

    def controlled() -> dict[str, str]:
        calls.append("ran")
        return {"status": "success"}

    monkeypatch.setattr(repo, "transition", reject_terminal)
    monkeypatch.setattr(app, "wait_for_resources", lambda tool: None)
    store = JobStore(1, {"controlled": controlled})
    try:
        batch = store.submit_batch([{"tool": "controlled"}], repository=repo, scope="scope")
        assert store.wait_for_batch(batch.batch_id, timeout=5)
        assert repo.snapshot([batch.batch_id])[batch.batch_id][0]["state"] == "running"
        assert calls == ["ran"]
    finally:
        store.shutdown(wait=True)
    assert repo.snapshot([batch.batch_id])[batch.batch_id][0]["state"] == "interrupted"
    assert calls == ["ran"]


def test_deferred_retry_drains_on_shutdown_in_original_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    repo = JobRepository(tmp_path / "case.db", "case", "run")
    context: ContextVar[str] = ContextVar("submission_context", default="missing")
    seen: list[tuple[str, str | None]] = []

    def controlled() -> dict[str, str]:
        seen.append((context.get(), current_batch_id.get()))
        context.set("changed inside tool")
        if len(seen) == 1:
            return {"status": "error", "error_type": "timeout"}
        return {"status": "success"}

    monkeypatch.setattr(app, "wait_for_resources", lambda tool: None)
    monkeypatch.setattr("mulder.server.jobs.should_defer", lambda others: True)
    store = JobStore(1, {"controlled": controlled})
    token = context.set("original")
    try:
        batch = store.submit_batch([{"tool": "controlled"}], repository=repo, scope="scope")
    finally:
        context.reset(token)
        store.shutdown(wait=True)
    [row] = repo.snapshot([batch.batch_id])[batch.batch_id]
    assert seen == [("original", batch.batch_id)] * 2
    assert (row["state"], row["attempt"]) == ("completed", 2)


@pytest.mark.asyncio()
@pytest.mark.parametrize("cancel_during", ["executor", "barrier", "executor_with_budget_stop"])
async def test_cancelled_extraction_stops_pipeline_before_later_phases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cancel_during: str,
) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    runner = Orchestrator("synthetic fixture", case_id="case", db_dir=tmp_path)
    repo = JobRepository(tmp_path / "case.db", "case", runner.report_run_id)
    producer = Producer(repo.path)
    groups: list[str] = []
    attempted: dict[str, str] = {}
    owners: dict[str, asyncio.Task[Any]] = {}
    probing = threading.Event()
    snapshot = JobRepository.snapshot
    split_phase = runner._run_split_phase
    analyst = AsyncMock()
    report = AsyncMock()

    def observe(self: JobRepository, *args: Any, **kwargs: Any) -> Any:
        rows = snapshot(self, *args, **kwargs)
        if kwargs.get("deadline") is not None:
            probing.set()
        return rows

    async def split(phase: Any, **kwargs: Any) -> PhaseResult:
        groups.append(phase.name)
        assert phase is EXTRACTION
        return await split_phase(phase, **kwargs)

    async def executor(*args: Any, task_system: str, **kwargs: Any) -> ExecutionResults:
        scope = submission_scope.get()
        if cancel_during == "executor_with_budget_stop" and task_system == "two":
            raise TokenBudgetReached("synthetic budget stop")
        attempted[task_system] = scope
        task = asyncio.current_task()
        assert task is not None
        owners[task_system] = task
        repo.register(
            f"bg_{scope}",
            producer.token,
            scope,
            "tc_submit",
            [(f"job_{scope}", "controlled")],
        )
        if cancel_during == "barrier" and task_system == "one":
            return ExecutionResults("plan", [], 0, False)
        raise asyncio.CancelledError("synthetic child cancellation")

    monkeypatch.setattr(JobRepository, "snapshot", observe)
    monkeypatch.setattr(
        runner, "_run_single_phase", AsyncMock(return_value=PhaseResult("catalog", True))
    )
    monkeypatch.setattr(
        runner, "_identify_systems_from_catalog", lambda result: (["one", "two"], {})
    )
    monkeypatch.setattr(runner, "_run_split_phase", split)
    monkeypatch.setattr(runner, "_run_report", report)
    monkeypatch.setattr(runner._evidence, "build_evidence_context", lambda system: "")
    monkeypatch.setattr(
        runner._roles,
        "run_planner",
        AsyncMock(
            return_value=Plan(
                "plan",
                [{"tool": "controlled"}],
                [],
                [],
                "",
                0,
            )
        ),
    )
    monkeypatch.setattr(runner._roles, "run_executor", executor)
    monkeypatch.setattr(runner._roles, "run_analyst", analyst)
    pipeline = asyncio.create_task(runner._run_pipeline(InvestigationResult()))
    try:
        if cancel_during == "barrier":
            assert await asyncio.to_thread(probing.wait, 5)
            owners["one"].cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(pipeline, 10)
        assert groups == ["extraction", "extraction"]
        analyst.assert_not_awaited()
        report.assert_not_awaited()
        assert attempted
        for scope in attempted.values():
            assert repo.snapshot([f"bg_{scope}"])[f"bg_{scope}"][0]["state"] == "pending"
            with pytest.raises(ObservationError, match="sealed"):
                repo.register("bg_late", producer.token, scope, "tc_late", [("job_late", "fake")])
    finally:
        if not pipeline.done():
            pipeline.cancel()
        producer.close()


@pytest.mark.asyncio()
async def test_sdk_catalog_continuation_and_executor_follow_up_seal_separately(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    CaseDB.create("case", "synthetic fixture", tmp_path).close()
    runner = Orchestrator("synthetic fixture", cwd=tmp_path, case_id="case", db_dir=tmp_path)
    repo = JobRepository(tmp_path / "case.db", "case", runner.report_run_id)
    producer = Producer(repo.path)
    catalog_scopes: list[str] = []
    executor_scopes: list[str] = []
    finished: list[str] = []
    reached_analyst: list[str] = []
    probes: dict[str, threading.Event] = {}
    completions: list[asyncio.Task[None]] = []
    snapshot = JobRepository.snapshot
    tool = "mcp__mulder__start_extraction_batch"

    def observe(self: JobRepository, *args: Any, **kwargs: Any) -> Any:
        rows = snapshot(self, *args, **kwargs)
        if kwargs.get("deadline") is not None:
            for batch_id in rows.keys() & probes.keys():
                probes[batch_id].set()
        return rows

    async def finish_after_probe(label: str, batch: str, job: str) -> None:
        assert await asyncio.to_thread(probes[batch].wait, 5)
        assert repo.transition(
            batch,
            job,
            producer.token,
            "running",
            1,
            state="completed",
            finished_at=time.time(),
            result='{"status":"success"}',
        )
        finished.append(label)

    async def query(*, prompt: str, options: ClaudeAgentOptions) -> AsyncIterator[object]:
        assert isinstance(options.mcp_servers, dict)
        scope = options.mcp_servers["mulder"]["env"][SCOPE_ENV]
        assert scope
        if options.system_prompt == CATALOG.single_system_prompt:
            catalog_scopes.append(scope)
            if len(catalog_scopes) == 1:
                yield AssistantMessage([TextBlock("catalog in progress")], model="fake")
                yield ResultMessage("error_max_turns", 0, 0, True, 1, "catalog-session")
                return
            assert scope == catalog_scopes[0]
            label = "catalog"
            text = '{"case_id":"case","evidence_root":"synthetic","systems":[{"name":"host"}]}'
        else:
            executor_scopes.append(scope)
            label = f"executor-{len(executor_scopes)}"
            text = '{"results":[]}'
        batch, job = f"bg_{label}", f"job_{label}"
        probes[batch] = threading.Event()
        repo.register(batch, producer.token, scope, "tc_submit", [(job, "controlled")])
        assert repo.transition(
            batch,
            job,
            producer.token,
            "pending",
            0,
            state="running",
            attempt=1,
            started_at=time.time(),
        )
        completions.append(asyncio.create_task(finish_after_probe(label, batch, job)))
        yield AssistantMessage([ToolUseBlock(f"use-{label}", tool, {})], model="fake")
        reported = json.dumps({"status": "submitted", "batch_id": batch})
        yield UserMessage([ToolResultBlock(f"use-{label}", [{"type": "text", "text": reported}])])
        yield AssistantMessage([TextBlock(text)], model="fake")
        yield ResultMessage("success", 0, 0, False, 1, label)

    async def planner(*args: Any, **kwargs: Any) -> Plan:
        assert "catalog" in finished
        return Plan("plan", [{"tool": "run_mmls", "args": {}}], [], [], "", 0)

    async def analyst(*args: Any, **kwargs: Any) -> AnalystResult:
        label = f"executor-{len(reached_analyst) + 1}"
        assert label in finished and not submission_scope.get()
        reached_analyst.append(label)
        follow_up = {"reason": "synthetic follow-up"} if len(reached_analyst) == 1 else None
        return AnalystResult(1, follow_up, [], 1)

    split_phase = runner._run_split_phase

    async def split(phase: Any, **kwargs: Any) -> PhaseResult:
        if phase is EXTRACTION:
            return await split_phase(phase, **kwargs)
        assert reached_analyst == ["executor-1", "executor-2"]
        return PhaseResult(phase.name, True)

    async def gate(phase: Any, result: PhaseResult) -> None:
        if phase is CATALOG:
            assert finished == ["catalog"]

    monkeypatch.setattr(JobRepository, "snapshot", observe)
    monkeypatch.setattr("mulder.orchestrator.session.query", query)
    monkeypatch.setattr(runner, "_validate_phase", gate)
    monkeypatch.setattr(runner, "_run_split_phase", split)
    monkeypatch.setattr(runner, "_run_report", AsyncMock(side_effect=lambda result: result))
    monkeypatch.setattr(runner._server, "build_consistency_report", lambda: "")
    monkeypatch.setattr(runner._evidence, "build_evidence_context", lambda system: "")
    monkeypatch.setattr(runner._roles, "run_planner", planner)
    monkeypatch.setattr(runner._roles, "run_analyst", analyst)
    try:
        await asyncio.wait_for(runner._run_pipeline(InvestigationResult()), 15)
        assert len(catalog_scopes) == len(executor_scopes) == 2
        assert len({catalog_scopes[0], *executor_scopes}) == 3
        assert finished == ["catalog", "executor-1", "executor-2"]
        assert reached_analyst == ["executor-1", "executor-2"]
        for scope in (catalog_scopes[0], *executor_scopes):
            with pytest.raises(ObservationError, match="sealed"):
                repo.register("bg_late", producer.token, scope, "tc_late", [("job_late", "fake")])
    finally:
        for probe in probes.values():
            probe.set()
        try:
            await asyncio.gather(*completions)
        finally:
            producer.close()
