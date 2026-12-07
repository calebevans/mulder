"""Exercise the private listener with synthetic cases and benign tools."""

from __future__ import annotations

import asyncio
import json
import os
import signal
from pathlib import Path
from typing import Any

import httpx2
import pytest

from mulder.db import CaseDB
from mulder.job_status import JobRepository
from mulder.orchestrator.errors import ManagedMCPError
from mulder.orchestrator.managed_mcp import ManagedMCP


async def rpc(
    owner: ManagedMCP,
    token: str,
    method: str,
    params: dict[str, Any] | None = None,
    **headers: str,
) -> httpx2.Response:
    request_headers = {"Accept": "application/json, text/event-stream", **headers}
    if token:
        request_headers["Authorization"] = f"Bearer {token}"
    async with httpx2.AsyncClient(trust_env=False, timeout=15) as client:
        return await client.post(
            owner.url,
            headers=request_headers,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        )


async def call(owner: ManagedMCP, token: str, name: str, **args: Any) -> dict[str, Any]:
    response = await rpc(owner, token, "tools/call", {"name": name, "arguments": args})
    assert response.status_code == 200
    payload = response.json()
    if "error" in payload:
        return {"denied": payload["error"]}
    result = payload["result"]
    assert result["isError"] is False, result["content"]
    data = json.loads(result["content"][0]["text"])
    assert isinstance(data, dict)
    return data


@pytest.mark.asyncio
@pytest.mark.usefixtures("loopback_network")
async def test_managed_grants_case_and_job_delivery(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    cases = evidence / "cases"
    evidence.mkdir()
    (evidence / "ordinary.txt").write_text("disposable evidence")
    with CaseDB.create("other", str(evidence), cases):
        pass
    (evidence / "foreign-link").symlink_to(cases / "other.db")
    reports = cases / "other.reports"
    reports.mkdir()
    (reports / "fixture-only.txt").write_text("another case's report")
    owner = ManagedMCP(cases, "pinned", "fixture-run", cpu_percent_limit=0)
    tools = frozenset(
        {
            "get_tool_guide",
            "scan_evidence",
            "open_case",
            "list_cases",
            "list_directory",
            "start_extraction_batch",
            "wait",
            "wait_all",
            "get_completed_results",
            "check_extraction_status",
            "run_parallel",
        }
    )
    try:
        await owner.start()
        async with owner.grant(tools, "first-scope") as token:
            assert (await rpc(owner, "", "tools/list")).status_code == 401
            assert (await rpc(owner, "fixture-invalid", "tools/list")).status_code == 401
            assert (
                await rpc(owner, token, "tools/list", Host="foreign.invalid")
            ).status_code >= 400
            assert (
                await rpc(owner, token, "tools/list", Origin="https://foreign.invalid")
            ).status_code >= 400
            discovery = (await rpc(owner, token, "tools/list")).json()
            assert {tool["name"] for tool in discovery["result"]["tools"]} == tools
            assert (
                "error"
                in (
                    await rpc(
                        owner,
                        token,
                        "tools/call",
                        {
                            "name": "submit_finding",
                            "arguments": {},
                            "_meta": {"role": "report"},
                        },
                    )
                ).json()
            )
            mismatch = await rpc(
                owner,
                token,
                "tools/call",
                {
                    "name": "open_case",
                    "arguments": {"case_id": "other"},
                },
            )
            assert mismatch.json()["result"]["isError"]
            listed = await call(owner, token, "list_cases")
            assert listed["results"] == []
            assert (await call(owner, token, "scan_evidence", evidence_path=str(evidence)))[
                "case_id"
            ] == "pinned"
            listed = await call(owner, token, "list_cases")
            assert [row["case_id"] for row in listed["results"]] == ["pinned"]
            directory = await call(
                owner, token, "list_directory", path=str(evidence), recursive=True
            )
            entries = {item["name"]: item for item in directory["results"]}
            assert entries == {
                "cases": {"name": "cases", "type": "directory"},
                "ordinary.txt": {
                    "name": "ordinary.txt",
                    "type": "file",
                    "size_bytes": 19,
                    "size_human": "19 B",
                },
            }
            mixed = await call(
                owner,
                token,
                "run_parallel",
                tasks=[
                    {"tool": "get_tool_guide", "args": {"category": "case_management"}},
                    {"tool": "run_parallel", "args": {"tasks": [{"tool": "submit_finding"}]}},
                ],
            )
            assert "not available" in json.dumps(mixed)
            refused = await call(
                owner,
                token,
                "start_extraction_batch",
                tasks=[
                    {"tool": "submit_finding"},
                ],
            )
            assert refused["status"] == "error"
            submitted = await call(
                owner,
                token,
                "start_extraction_batch",
                tasks=[
                    {"tool": "mcp__mulder__get_tool_guide", "args": {"category": "all"}},
                ],
            )
            batch = submitted["batch_id"]
            assert (await call(owner, token, "open_case", case_id="pinned"))["status"] == "success"
            assert (await call(owner, token, "wait", batch_id=batch, seconds=10))[
                "status"
            ] == "done"
            status = await call(owner, token, "check_extraction_status", batch_id=batch)
            assert status["all_succeeded"]
            job = JobRepository(cases / "pinned.db", "pinned", "fixture-run").snapshot([batch])[
                batch
            ][0]["job_id"]
            raw = await call(owner, token, "wait", job_id=job, seconds=10)
            assert "case_management" in json.dumps(raw)
            for scope in ("", "different-scope"):
                async with owner.grant(tools, scope) as outsider:
                    for name, args in (
                        ("wait", {"job_id": job}),
                        ("wait", {"batch_id": batch}),
                        ("check_extraction_status", {"batch_id": batch}),
                        ("get_completed_results", {"batch_id": batch}),
                    ):
                        assert (
                            "Unknown"
                            in (await call(owner, outsider, name, **args))["error_message"]
                        )
                    assert (
                        batch
                        in (
                            await call(
                                owner,
                                outsider,
                                "wait_all",
                                batch_ids=[batch],
                            )
                        )["invalid_batches"]
                    )
            first = await call(owner, token, "get_completed_results", batch_id=batch)
            assert first["results_returned"] == 1
            again = await call(owner, token, "get_completed_results", batch_id=batch)
            assert again["results_returned"] == 0

        assert (await rpc(owner, token, "tools/list")).status_code == 401
        async with owner.grant(tools, "first-scope") as resumed:
            observed = await call(owner, resumed, "get_completed_results", batch_id=batch)
            assert observed["results_returned"] == 1
            projected = await call(owner, resumed, "wait", job_id=job, seconds=10)
            assert projected["result"]["result_projected"] is True
    finally:
        await owner.close()
    assert owner.process is not None and owner.process.returncode == 0
    assert token not in (cases / "mulder.log").read_text()
    assert token not in (cases / "pinned.audit.jsonl").read_text()


@pytest.mark.asyncio
@pytest.mark.usefixtures("loopback_network")
async def test_distinct_runs_and_case_contention(tmp_path: Path) -> None:
    owners = [
        ManagedMCP(tmp_path, "first", "run-a"),
        ManagedMCP(tmp_path, "second", "run-b"),
        ManagedMCP(tmp_path, "first", "run-c"),
    ]
    first, second, contender = owners
    try:
        await asyncio.gather(first.start(), second.start())
        assert first.url != second.url
        assert first.process is not None and second.process is not None
        assert first.process.pid != second.process.pid
        async with first.grant(frozenset({"list_cases"})) as token:
            assert (await rpc(second, token, "tools/list")).status_code == 401
        with pytest.raises(ManagedMCPError, match="already owns case"):
            await contender.start()
        os.kill(first.process.pid, signal.SIGKILL)
        await asyncio.wait_for(first.failure.wait(), timeout=5)
        await first.close()
        replacement = ManagedMCP(tmp_path, "first", "run-d")
        try:
            await replacement.start()
        finally:
            await replacement.close()
    finally:
        await asyncio.gather(*(owner.close() for owner in owners))


@pytest.mark.asyncio
@pytest.mark.usefixtures("loopback_network")
async def test_runner_reconciles_registered_jobs_on_child_exit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from functools import partial

    from mulder.orchestrator import runner as runner_module
    from mulder.orchestrator.types import InvestigationResult

    evidence = tmp_path / "evidence"
    evidence.mkdir()
    cases = tmp_path / "cases"
    case = "child-loss"
    with CaseDB.create(case, str(evidence), cases):
        pass
    target = evidence / "synthetic.txt"
    target.write_text("benign extraction fixture")
    marker = tmp_path / "helper.pid"
    strings = tmp_path / "strings"
    strings.write_text(f"#!/bin/sh\nprintf '%s' \"$$\" > '{marker}'\nexec sleep 120\n")
    strings.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setattr(runner_module, "ManagedMCP", partial(ManagedMCP, cpu_percent_limit=0))
    runner = runner_module.Orchestrator(str(evidence), cwd=tmp_path, case_id=case, db_dir=cases)
    batch_ids: list[str] = []
    helper_pid = None

    async def pipeline(result: InvestigationResult) -> InvestigationResult:
        nonlocal helper_pid
        owner = runner._session.managed_mcp
        assert owner is not None and owner.process is not None
        tools = frozenset({"start_extraction_batch", "get_tool_guide", "run_strings", "wait"})
        async with owner.grant(tools, "admitted-scope") as token:
            terminal = await call(
                owner,
                token,
                "start_extraction_batch",
                tasks=[{"tool": "get_tool_guide"}],
            )
            batch_ids.append(terminal["batch_id"])
            assert (await call(owner, token, "wait", batch_id=batch_ids[0]))["status"] == "done"
            active = await call(
                owner,
                token,
                "start_extraction_batch",
                tasks=[{"tool": "run_strings", "args": {"target_path": str(target)}}],
            )
            batch_ids.append(active["batch_id"])
            async with asyncio.timeout(10):
                while not marker.exists() or not marker.stat().st_size:
                    await asyncio.sleep(0.05)
            helper_pid = int(marker.read_text())
            assert os.getpgid(helper_pid) == owner.process.pid
            os.kill(owner.process.pid, signal.SIGKILL)
            await asyncio.sleep(30)
            pytest.fail("Pipeline continued after the managed server exited")

    monkeypatch.setattr(runner, "_run_pipeline", pipeline)
    with pytest.raises(ManagedMCPError, match="lost|exited"):
        await runner.run()
    assert helper_pid is not None
    await _until_dead(helper_pid)
    repository = JobRepository(cases / f"{case}.db", case, runner.report_run_id)
    rows = repository.snapshot(batch_ids, reconcile=False)
    assert rows[batch_ids[0]][0]["state"] == "completed"
    assert rows[batch_ids[1]][0]["state"] == "interrupted"


async def _until_dead(pid: int) -> None:
    import psutil

    async with asyncio.timeout(15):
        while True:
            try:
                if psutil.Process(pid).status() == psutil.STATUS_ZOMBIE:
                    return
            except psutil.NoSuchProcess:
                return
            await asyncio.sleep(0.05)


@pytest.mark.asyncio
@pytest.mark.usefixtures("loopback_network")
async def test_owner_sigkill_fences_and_drains_without_parent(tmp_path: Path) -> None:
    import sys

    owner = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        """
import asyncio
import sys
from pathlib import Path
from mulder.orchestrator.managed_mcp import ManagedMCP

async def run():
    endpoint = ManagedMCP(Path(sys.argv[1]), "owner-death", "fixture")
    await endpoint.start()
    async with endpoint.grant(frozenset({"wait"})) as token:
        print(endpoint.process.pid, endpoint.url, token, flush=True)
        await asyncio.Event().wait()

asyncio.run(run())
""",
        str(tmp_path),
        stdout=asyncio.subprocess.PIPE,
    )
    call_task: asyncio.Task[httpx2.Response] | None = None
    endpoint = ManagedMCP(tmp_path, "owner-death", "fixture")
    server_pid = None
    try:
        assert owner.stdout is not None
        ready = await asyncio.wait_for(owner.stdout.readline(), timeout=40)
        pid, endpoint.url, token = ready.decode().split()
        server_pid = int(pid)
        call_task = asyncio.create_task(
            rpc(
                endpoint,
                token,
                "tools/call",
                {"name": "wait", "arguments": {"seconds": 300}},
            )
        )
        async with asyncio.timeout(10):
            log = tmp_path / "mulder.log"
            while "called wait" not in log.read_text():
                await asyncio.sleep(0.05)
        owner.kill()
        await owner.wait()
        with pytest.raises((httpx2.NetworkError, httpx2.RemoteProtocolError)):
            await call_task
        await _until_dead(server_pid)
        with pytest.raises(httpx2.ConnectError):
            await rpc(endpoint, token, "tools/list")
    finally:
        if owner.returncode is None:
            owner.kill()
        await owner.wait()
        if call_task is not None:
            await asyncio.gather(call_task, return_exceptions=True)
        if server_pid is not None:
            await _until_dead(server_pid)


def test_fresh_interpreter_loads_all_phase_tool_lists() -> None:
    import subprocess
    import sys

    subprocess.run(
        [
            sys.executable,
            "-c",
            """
from mulder.orchestrator.phases import (
    ALTERNATIVE_NARRATIVE, CATALOG, CROSS_SYSTEM, EXTRACTION, REPORT,
)
from mulder.server.app import _cfg, _ctx, _job_store
from mulder.server.tool_access import Role, get_tools_for_role

assert _cfg is _ctx is _job_store is None
assert CATALOG.single_allowed_tools == get_tools_for_role(Role.CATALOG)
assert "mcp__mulder__list_cases" in CATALOG.single_allowed_tools
assert "mcp__mulder__submit_finding" not in CATALOG.single_allowed_tools
assert REPORT.single_allowed_tools == get_tools_for_role(Role.REPORT)
assert "mcp__mulder__finalize_report" in REPORT.single_allowed_tools
for phase, roles in [
    (EXTRACTION, (Role.EXTRACT_PLANNER, Role.EXTRACT_EXECUTOR, Role.EXTRACT_ANALYST)),
    (CROSS_SYSTEM, (Role.CROSS_PLANNER, Role.CROSS_EXECUTOR, Role.CROSS_ANALYST)),
    (ALTERNATIVE_NARRATIVE, (
        Role.NARRATIVE_PLANNER, Role.NARRATIVE_EXECUTOR, Role.NARRATIVE_ANALYST,
    )),
]:
    for name, role in zip(("planner", "executor", "analyst"), roles, strict=True):
        tools = getattr(phase, f"{name}_allowed_tools")
        assert tools and tools == get_tools_for_role(role)
""",
        ],
        check=True,
        timeout=30,
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("loopback_network")
async def test_startup_timeout_closes_socket_and_reaps_child(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mulder.orchestrator import managed_mcp

    monkeypatch.setattr(managed_mcp, "START_TIMEOUT", 0.01)
    owner = ManagedMCP(tmp_path, "startup-timeout", "fixture-run")
    with pytest.raises(ManagedMCPError, match="startup or discovery"):
        await owner.start()
    assert owner.process is not None and owner.process.returncode is not None
    await owner.close()
    with pytest.raises(httpx2.ConnectError):
        await rpc(owner, "", "tools/list")
