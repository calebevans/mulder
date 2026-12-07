"""Run bundled Claude against a loopback fixture provider and real Mulder."""

from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import socket
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import claude_agent_sdk
import psutil
import pytest
import uvicorn
from claude_agent_sdk import ClaudeAgentOptions
from claude_agent_sdk import query as sdk_query
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from mulder.db import CaseDB
from mulder.orchestrator import session as session_module
from mulder.orchestrator.display import InvestigationDashboard
from mulder.orchestrator.managed_mcp import ManagedMCP
from mulder.orchestrator.models import ModelConfig
from mulder.orchestrator.session import SessionExecutor
from mulder.server.managed_protocol import TOKEN_ENV

GUIDE = "mcp__mulder__get_tool_guide"
LIST = "mcp__mulder__list_cases"


def _sse(model: str, action: dict[str, Any]) -> str:
    use = action["type"] == "tool_use"
    key = "input" if use else "text"
    delta = (
        {"type": "input_json_delta", "partial_json": json.dumps(action[key])}
        if use
        else {"type": "text_delta", "text": action[key]}
    )
    events: list[dict[str, Any]] = [
        {
            "type": "message_start",
            "message": {
                "id": "msg_" + uuid4().hex,
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [],
                "stop_reason": None,
                "stop_sequence": None,
                "usage": {"input_tokens": 10, "output_tokens": 0},
            },
        },
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": {**action, key: {} if use else ""},
        },
        {"type": "content_block_delta", "index": 0, "delta": delta},
        {"type": "content_block_stop", "index": 0},
        {
            "type": "message_delta",
            "delta": {
                "stop_reason": "tool_use" if use else "end_turn",
                "stop_sequence": None,
            },
            "usage": {"output_tokens": 12},
        },
        {"type": "message_stop"},
    ]
    return "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events)


@pytest.mark.asyncio
@pytest.mark.usefixtures("loopback_network")
async def test_concurrent_real_hosts_resume_and_no_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    sdk_package = Path(claude_agent_sdk.__file__).parent
    cli = sdk_package / "_bundled" / "claude"
    if not os.access(cli, os.X_OK):
        pytest.skip("The pinned SDK's bundled Claude binary is unavailable")

    home = tmp_path / "home"
    home.mkdir()
    for key in tuple(os.environ):
        if key.startswith(("ANTHROPIC_", "CLAUDE_CODE_", "CLAUDE_CONFIG_DIR")):
            monkeypatch.delenv(key)
    monkeypatch.setenv(TOKEN_ENV, "inherited-credential-canary")
    with CaseDB.create("synthetic-pin", str(tmp_path), tmp_path):
        pass
    with CaseDB.create("unrelated-synthetic-case", str(tmp_path), tmp_path):
        pass

    owner = ManagedMCP(tmp_path, "synthetic-pin", "fixture-real-host", cpu_percent_limit=0)
    rendezvous = asyncio.Event()
    observations: dict[str, tuple[int, str, str | None]] = {}
    requests: list[bytes] = []
    consumed: set[str] = set()
    errors: list[Exception] = []
    credentials: dict[str, str] = {}

    async def query(prompt: str, options: ClaudeAgentOptions) -> AsyncIterator[Any]:
        label = prompt.rsplit("-", 1)[-1]
        credential = options.env[TOKEN_ENV]
        credentials[label] = credential
        assert options.strict_mcp_config
        assert isinstance(options.mcp_servers, dict)
        assert ("mulder" in options.mcp_servers) == bool(credential)
        options.extra_args["debug-file"] = str(home / f"{label}.debug.log")
        stream: Any = sdk_query(prompt=prompt, options=options)
        try:
            async for message in stream:
                yield message
        finally:
            await stream.aclose()

    monkeypatch.setattr(session_module, "query", query)
    expected = {"first": {GUIDE, LIST}, "second": {LIST}, "resumed": {GUIDE}, "empty": set()}

    async def messages(request: Request) -> Response:
        try:
            assert request.client is not None and request.client.host == "127.0.0.1"
            raw = await request.body()
            requests.append(raw)
            body = json.loads(raw)
            content = body["messages"][-1]["content"]
            tool_results = [
                block
                for block in content
                if isinstance(block, dict) and block.get("type") == "tool_result"
            ]
            action: dict[str, Any]
            if tool_results:
                block = tool_results[0]
                label = next(
                    label
                    for label, (_, _, action) in observations.items()
                    if action == block["tool_use_id"]
                )
                assert not block.get("is_error")
                result = json.dumps(block)
                assert ("synthetic-pin" if label == "second" else "case_management") in result
                assert "unrelated-synthetic-case" not in result
                consumed.add(label)
                action = {"type": "text", "text": "fixture finished"}
            else:
                found = re.findall(r"managed-fixture-(first|second|resumed|empty)", raw.decode())
                label = found[-1]
                offered = {tool["name"] for tool in body.get("tools", [])}
                assert offered == expected[label], (label, offered)
                hosts = [
                    child
                    for child in psutil.Process().children()
                    if str(cli) in child.cmdline()
                    and "--strict-mcp-config" in child.cmdline()
                    and credentials[label] == child.environ().get(TOKEN_ENV)
                    and child.pid not in {prior[0] for prior in observations.values()}
                ]
                assert hosts
                child = hosts[0]
                credential = child.environ().get(TOKEN_ENV, "")
                assert not credential or len(credential) == 64
                assert not credential or all(credential not in arg for arg in child.cmdline())
                assert str(owner.url) in " ".join(child.cmdline()) if credential else True
                assert all("mulder.cli" not in p.cmdline() for p in child.children(recursive=True))
                if label == "empty":
                    observations[label] = (child.pid, credential, None)
                    action = {"type": "text", "text": "fixture finished"}
                else:
                    tool = LIST if label == "second" else GUIDE
                    action_id = "toolu_" + uuid4().hex
                    observations[label] = (child.pid, credential, action_id)
                    if label in {"first", "second"}:
                        if {"first", "second"} <= observations.keys():
                            rendezvous.set()
                        await asyncio.wait_for(rendezvous.wait(), 25)
                    action = {
                        "type": "tool_use",
                        "name": tool,
                        "id": action_id,
                        "input": {"category": "all"} if tool == GUIDE else {},
                    }
            return Response(_sse(body["model"], action), media_type="text/event-stream")
        except Exception as exc:
            errors.append(exc)
            return Response(status_code=400)

    fixture = Starlette(routes=[Route("/v1/messages", messages, methods=["POST"])])
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(fixture, log_level="error", access_log=False))
        provider = asyncio.create_task(server.serve(sockets=[listener]))
        session = SessionExecutor(
            InvestigationDashboard(),
            ModelConfig(),
            str(tmp_path),
            {
                "HOME": str(home),
                "CLAUDE_CONFIG_DIR": str(home / "config"),
                "ANTHROPIC_BASE_URL": url,
                "ANTHROPIC_API_KEY": "fixture-key",
                "ANTHROPIC_AUTH_TOKEN": "",
                "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            },
            "low",
            show_cli_stderr=True,
            wrapup=False,
        )
        session.managed_mcp = owner

        async def launch(
            label: str, allowed: list[str], blocked: list[str], resume: str = ""
        ) -> Any:
            return await session.execute(
                "Use the tool directed by the test provider.",
                f"managed-fixture-{label}",
                "claude-sonnet-4-6",
                allowed,
                blocked,
                3,
                resume=resume,
            )

        try:
            async with asyncio.timeout(90):
                while not server.started:
                    await asyncio.sleep(0.01)
                await owner.start()
                first, second = await asyncio.gather(
                    launch("first", [GUIDE, LIST], []),
                    launch("second", [LIST], []),
                )
                assert not errors, errors
                assert (
                    first.session_id
                    and second.session_id
                    and first.session_id != second.session_id
                )
                resumed = await launch("resumed", [GUIDE, LIST], [LIST], first.session_id)
                assert resumed.session_id == first.session_id
                empty = await launch("empty", [], [], resumed.session_id)
                assert empty.session_id == first.session_id
        finally:
            server.should_exit = True
            await provider
            await owner.close()

    assert not errors, errors
    assert set(observations) == set(expected)
    assert consumed == {"first", "second", "resumed"}
    assert len({pid for pid, _, _ in observations.values()}) == 4
    assert len({key for _, key, _ in observations.values() if key}) == 3
    assert owner.process is not None
    logs = (tmp_path / "mulder.log").read_text()
    calls = re.findall(r"Managed MCP invocation (\w+) called (\w+) \(pid=(\d+)\)", logs)
    assert sorted(name for _, name, _ in calls) == [
        "get_tool_guide",
        "get_tool_guide",
        "list_cases",
    ]
    assert len({invocation for invocation, _, _ in calls}) == 3
    assert {int(pid) for _, _, pid in calls} == {owner.process.pid}
    stdout, stderr = capfd.readouterr()
    payloads = b"\n".join(requests) + (stdout + stderr).encode()
    for file in tmp_path.rglob("*"):
        if file.is_file():
            payloads += file.read_bytes()
    assert b"inherited-credential-canary" not in payloads
    assert all(key.encode() not in payloads for _, key, _ in observations.values() if key)


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX process ownership")
@pytest.mark.asyncio
@pytest.mark.usefixtures("loopback_network")
@pytest.mark.parametrize("stop_signal", [signal.SIGTERM, signal.SIGKILL])
async def test_real_cli_terminates_connected_host(
    tmp_path: Path,
    stop_signal: signal.Signals,
) -> None:
    import sys

    from tests.test_managed_mcp import _until_dead

    if sys.platform != "linux":
        pytest.skip("the managed Claude parent-death hook is Linux-specific")
    cli = Path(claude_agent_sdk.__file__).parent / "_bundled" / "claude"
    if not os.access(cli, os.X_OK):
        pytest.skip("The pinned SDK's bundled Claude binary is unavailable")

    evidence = tmp_path / "evidence"
    evidence.mkdir()
    source = evidence / "fixture.log"
    source.write_text("synthetic log fixture")
    cases = tmp_path / "cases"
    with CaseDB.create("owner-death", str(evidence), cases) as db:
        db.register_source("fixture.log", str(source), "hash-fixture", "fixture", 1)
    connected = asyncio.Event()
    release = asyncio.Event()
    errors: list[Exception] = []
    action_id = "toolu_" + uuid4().hex

    async def messages(request: Request) -> Response:
        try:
            body = await request.json()
            offered = {tool["name"] for tool in body.get("tools", [])}
            assert {LIST, "mcp__mulder__scan_evidence"} <= offered
            assert not {GUIDE, "mcp__mulder__submit_finding", "Bash"} & offered
            content = body["messages"][-1]["content"]
            results = [
                item
                for item in content
                if isinstance(item, dict) and item.get("tool_use_id") == action_id
            ]
            action: dict[str, Any]
            if results:
                assert not results[0].get("is_error"), results
                assert "owner-death" in json.dumps(results)
                connected.set()
                await release.wait()
                action = {"type": "text", "text": "fixture ended"}
            else:
                action = {"type": "tool_use", "name": LIST, "id": action_id, "input": {}}
            return Response(_sse(body["model"], action), media_type="text/event-stream")
        except Exception as exc:
            errors.append(exc)
            connected.set()
            return Response(status_code=400)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        uri = f"http://127.0.0.1:{listener.getsockname()[1]}"
        fixture = Starlette(routes=[Route("/v1/messages", messages, methods=["POST"])])
        server = uvicorn.Server(uvicorn.Config(fixture, log_level="error", access_log=False))
        provider = asyncio.create_task(server.serve(sockets=[listener]))
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("ANTHROPIC_", "CLAUDE_CODE_", "CLAUDE_CONFIG_DIR"))
        }
        environment.update(
            {
                "HOME": str(tmp_path),
                "CLAUDE_CONFIG_DIR": str(tmp_path / "config"),
                "ANTHROPIC_BASE_URL": uri,
                "ANTHROPIC_API_KEY": "fixture-key",
                "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            }
        )
        owner = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "mulder.cli",
            "investigate",
            str(evidence),
            "owner-death",
            "--db-dir",
            str(cases),
            "--cwd",
            str(tmp_path / "work"),
            "--model",
            "claude-sonnet-4-6",
            "--no-thinking",
            env=environment,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        claude_pids: list[int] = []
        server_pids: list[int] = []
        try:
            await asyncio.wait_for(connected.wait(), 60)
            assert not errors, errors
            for child in psutil.Process(owner.pid).children():
                command = child.cmdline()
                if str(cli) in command:
                    claude_pids.append(child.pid)
                if "mulder.server.managed" in command:
                    server_pids.append(child.pid)
            assert len(claude_pids) == len(server_pids) == 1
            logs = (cases / "mulder.log").read_text()
            assert f"called list_cases (pid={server_pids[0]})" in logs
            owner.send_signal(stop_signal)
            if stop_signal == signal.SIGTERM:
                await asyncio.sleep(0.1)
                if owner.returncode is None:
                    owner.send_signal(stop_signal)
            output, _ = await asyncio.wait_for(owner.communicate(), 45)
            async with asyncio.timeout(5):
                await asyncio.gather(*(_until_dead(pid) for pid in [*claude_pids, *server_pids]))
            if stop_signal == signal.SIGTERM:
                assert owner.returncode == 1
                assert b"Investigation INCOMPLETE" in output
                (report,) = cases.glob("owner-death.reports/partial-*/owner-death.report.md")
                assert "interrupted (Ctrl-C or SIGTERM)" in report.read_text()
            else:
                assert owner.returncode == -signal.SIGKILL
        finally:
            if owner.returncode is None:
                owner.kill()
                await owner.wait()
            release.set()
            server.should_exit = True
            await provider
            for pid in [*claude_pids, *server_pids]:
                await _until_dead(pid)
