"""run_parallel may only dispatch tools the calling session could call itself."""

from __future__ import annotations

from typing import Any
from unittest.mock import Mock, patch

import anyio
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from mulder.server import app
from mulder.server.helpers import current_batch_id
from mulder.server.tool_access import ALLOWED_TOOLS_ENV, Role, get_tools_for_role, may_dispatch

_calls: list[str] = []


async def _allowed_tool() -> dict[str, str]:
    _calls.append("allowed_tool")
    return {"status": "ok"}


async def _forbidden_tool() -> dict[str, str]:
    _calls.append("forbidden_tool")
    return {"status": "ok"}


def _run(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    _calls.clear()
    stubs = {"allowed_tool": _allowed_tool, "forbidden_tool": _forbidden_tool}
    with (
        patch.dict(app._tool_dispatch, stubs),
        patch("mulder.server.app.has_ctx", return_value=False),
    ):
        result = anyio.run(app.run_parallel, tasks)
    return [r["result"] for r in result["parallel_results"]]


@pytest.mark.parametrize("prefix", ["", "mcp__mulder__"])
def test_unset_env_restricts_nothing(monkeypatch: pytest.MonkeyPatch, prefix: str) -> None:
    """A standalone ``mulder serve`` has no session allowlist."""
    monkeypatch.delenv(ALLOWED_TOOLS_ENV, raising=False)

    assert may_dispatch("anything")
    results = _run([{"tool": prefix + "forbidden_tool"}])

    assert results[0]["status"] == "ok"


@pytest.mark.parametrize("prefix", ["", "mcp__mulder__"])
def test_task_outside_the_sessions_allowlist_is_refused(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, prefix: str
) -> None:
    monkeypatch.setenv(ALLOWED_TOOLS_ENV, "mcp__mulder__allowed_tool,mcp__mulder__wait")

    with caplog.at_level("WARNING"):
        results = _run([{"tool": prefix + "forbidden_tool"}, {"tool": prefix + "allowed_tool"}])

    assert "not available through run_parallel" in results[0]["error"]
    assert results[1]["status"] == "ok"
    assert _calls == ["allowed_tool"]
    assert "forbidden_tool" in caplog.text


def test_a_tool_another_role_may_call_is_still_refused_for_this_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The check is the caller's own allowlist, not 'some executor may call it'."""
    # update_finding is not an executor tool, but an analyst session may call it.
    executor = get_tools_for_role(Role.EXTRACT_EXECUTOR)
    monkeypatch.setenv(ALLOWED_TOOLS_ENV, ",".join(executor))

    assert not may_dispatch("update_finding")
    assert not may_dispatch("deduplicate_findings")
    assert may_dispatch("run_volatility")


@pytest.mark.parametrize("tool", ["run_parallel", "start_extraction_batch"])
def test_dispatchers_are_held_to_the_same_rule(monkeypatch: pytest.MonkeyPatch, tool: str) -> None:
    monkeypatch.setenv(ALLOWED_TOOLS_ENV, "mcp__mulder__allowed_tool")

    assert not may_dispatch(tool)
    [result] = _run([{"tool": tool, "args": {"tasks": [{"tool": "forbidden_tool"}]}}])

    assert "not available through run_parallel" in result["error"]
    assert _calls == []


def test_empty_allowlist_refuses_everything(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ALLOWED_TOOLS_ENV, "")

    assert not may_dispatch("allowed_tool")
    results = _run([{"tool": "allowed_tool"}, {"tool": "mcp__mulder__allowed_tool"}])
    assert all("not available through run_parallel" in result["error"] for result in results)


@pytest.mark.parametrize("loaded", [False, True])
def test_malformed_members_keep_siblings_and_audit_order(
    monkeypatch: pytest.MonkeyPatch, loaded: bool
) -> None:
    monkeypatch.delenv(ALLOWED_TOOLS_ENV, raising=False)
    ctx = Mock(case_id="case-stub")
    monkeypatch.setattr(app, "has_ctx", lambda: loaded)
    monkeypatch.setattr(app, "get_ctx", lambda: ctx)

    async def echo(count: int, case_id: str) -> dict[str, Any]:
        assert current_batch_id.get()
        return {"tool_call_id": "tc_echo", "count": count, "case_id": case_id}

    async def no_id() -> dict[str, str]:
        return {"status": "ok"}

    async def broken() -> None:
        raise ValueError("test failure")

    for name, handler in {"echo": echo, "no_id": no_id, "broken": broken}.items():
        monkeypatch.setitem(app._tool_dispatch, name, handler)

    args = {"count": "7"}
    if not loaded:
        args["case_id"] = "case-stub"
    tasks: list[Any] = [
        {},
        {"tool": "echo", "args": None},
        {"tool": "mcp__mulder__echo", "args": args},
        {"tool": ["echo"]},
        {"tool": "mcp__other__echo"},
        {"tool": "mcp__mulder__mcp__mulder__echo"},
        {"tool": "echo", "args": {"count": "bad", "case_id": "case-stub"}},
        {"tool": "no_id"},
        "echo",
        {"tool": "broken"},
    ]
    out = anyio.run(app.run_parallel, tasks)
    entries = out["parallel_results"]
    labels = [
        None,
        "echo",
        "mcp__mulder__echo",
        None,
        "mcp__other__echo",
        "mcp__mulder__mcp__mulder__echo",
        "echo",
        "no_id",
        None,
        "broken",
    ]
    assert [entry["tool"] for entry in entries] == labels
    assert out["total_tasks"] == len(tasks)
    assert entries[2]["result"] == {"tool_call_id": "tc_echo", "count": 7, "case_id": "case-stub"}
    assert entries[7]["result"] == {"status": "ok"}
    errors = [entry["result"]["error"] for i, entry in enumerate(entries) if i not in {2, 7}]
    expected = [
        "missing required",
        "must be an object",
        "must be a string",
        "Unknown tool",
        "Unknown tool",
        "count",
        "missing required",
        "test failure",
    ]
    for needle, error in zip(expected, errors, strict=True):
        assert needle in error
    if loaded:
        [audit] = ctx.audit.log_tool_call.call_args_list
        assert audit.kwargs["params"] == {"tasks": labels}
        assert audit.kwargs["sub_calls"] == ["tc_echo"]
        assert audit.kwargs["status"] is None
    else:
        ctx.audit.log_tool_call.assert_not_called()


def test_prefixed_and_bare_heavy_tasks_run_serially_after_parallel_tasks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(ALLOWED_TOOLS_ENV, raising=False)
    monkeypatch.setattr(app, "has_ctx", lambda: False)
    events: list[str] = []

    async def record(name: str) -> None:
        events.append(f"start {name}")
        await anyio.sleep(0)
        events.append(f"end {name}")

    monkeypatch.setitem(app._tool_dispatch, "record", record)
    monkeypatch.setitem(app._tool_dispatch, "run_bulk_extractor", record)
    anyio.run(
        app.run_parallel,
        [
            {"tool": "mcp__mulder__run_bulk_extractor", "args": {"name": "heavy 1"}},
            {"tool": "run_bulk_extractor", "args": {"name": "heavy 2"}},
            {"tool": "record", "args": {"name": "light"}},
        ],
    )
    assert events == [
        "start light",
        "end light",
        "start heavy 1",
        "end heavy 1",
        "start heavy 2",
        "end heavy 2",
    ]


def test_nested_batch_keeps_guards_and_parent_audit_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ALLOWED_TOOLS_ENV, "mcp__mulder__run_parallel")
    ctx = Mock(case_id="case-stub")
    monkeypatch.setattr(app, "has_ctx", lambda: True)
    monkeypatch.setattr(app, "get_ctx", lambda: ctx)
    monkeypatch.setitem(app._tool_dispatch, "forbidden_tool", _forbidden_tool)
    out = anyio.run(
        app.run_parallel,
        [
            {
                "tool": "mcp__mulder__run_parallel",
                "args": {
                    "tasks": [
                        {"tool": "open_case"},
                        {"tool": "mcp__mulder__open_case"},
                        {"tool": "mcp__mulder__forbidden_tool"},
                    ]
                },
            }
        ],
    )
    nested = out["parallel_results"][0]["result"]
    switch_bare, switch_prefixed, denied = nested["parallel_results"]
    assert switch_bare["result"] == switch_prefixed["result"]
    assert "switches cases" in switch_bare["result"]["error"]
    assert "not available" in denied["result"]["error"]
    child_audit, parent_audit = ctx.audit.log_tool_call.call_args_list
    assert child_audit.kwargs["sub_calls"] == []
    assert child_audit.kwargs["status"] == "error"
    assert parent_audit.kwargs["sub_calls"] == [nested["batch_id"]]


def test_mcp_batch_schema_and_member_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ALLOWED_TOOLS_ENV, raising=False)
    monkeypatch.setattr(app, "has_ctx", lambda: False)
    monkeypatch.setitem(app._tool_dispatch, "allowed_tool", _allowed_tool)

    async def invoke() -> None:
        tool = next(tool for tool in await app.mcp.list_tools() if tool.name == "run_parallel")
        tasks_schema = tool.input_schema["properties"]["tasks"]
        assert tool.input_schema["required"] == ["tasks"]
        assert tasks_schema["type"] == "array"
        assert tasks_schema["items"]["type"] == "object"
        with pytest.raises(ToolError):
            await app.mcp.call_tool("run_parallel", {"tasks": ["allowed_tool"]})
        response = await app.mcp.call_tool(
            "run_parallel", {"tasks": [{}, {"tool": "mcp__mulder__allowed_tool"}]}
        )
        malformed, valid = response.model_dump(by_alias=True)["structuredContent"][
            "parallel_results"
        ]
        assert "missing required" in malformed["result"]["error"]
        assert valid["result"]["status"] == "ok"

    anyio.run(invoke)
