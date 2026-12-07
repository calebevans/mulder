"""Request-bound authorization for the private investigation listener."""

from __future__ import annotations

import inspect
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TOOL_PREFIX = "mcp__mulder__"


def tool_name(name: str) -> str:
    return name.removeprefix(TOOL_PREFIX)


@dataclass(frozen=True)
class Principal:
    invocation: str
    tools: frozenset[str]
    scope: str
    observations: frozenset[str]
    discovery: frozenset[str]


principal: ContextVar[Principal | None] = ContextVar("managed_mcp_principal", default=None)


def validate_call(name: str, fn: Any, /, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """Enforce rights and bind the case before any managed handler effects."""
    from mulder.server.app import get_cfg, managed_case

    case = managed_case()
    if case is None:
        return kwargs
    caller = principal.get()
    if caller is None or name not in caller.tools:
        raise ValueError(f"{name} is not available to this invocation")
    signature = inspect.signature(fn)
    bound = signature.bind_partial(*args, **kwargs)
    if "case_id" in signature.parameters:
        if "case_id" not in bound.arguments or (
            bound.arguments["case_id"] is None and signature.parameters["case_id"].default is None
        ):
            kwargs["case_id"] = case
        elif bound.arguments["case_id"] != case:
            raise ValueError("case_id must match the investigation case")
    root = get_cfg().db_dir
    for parameter, value in bound.arguments.items():
        if parameter in {"path", "directory"} or parameter.endswith(("_path", "_dir", "_paths")):
            for path in value if isinstance(value, list) else [value]:
                if isinstance(path, str) and path:
                    check_evidence_path(Path(path), root, case)
    return kwargs


def check_evidence_path(path: Path, root: Path, case: str) -> None:
    """Reject access to shared case storage through generic evidence arguments."""
    from mulder.path_policy import PathPolicyError
    from mulder.patterns import case_extract_dir

    target = path.expanduser().resolve()
    if target == root or target == root / "extracted":
        raise PathPolicyError("Access denied to shared case storage")
    if target.is_relative_to(root / "extracted") and not target.is_relative_to(
        case_extract_dir(root, case)
    ):
        raise PathPolicyError("Access denied to another case's extractions")
    if target.parent == root and (
        ".db" in target.suffixes
        or target.name.endswith((".db-wal", ".db-shm", ".db-journal"))
        or target.name in {"mulder.log", "orchestrator.log"}
        or any(
            target.name.endswith(suffix)
            for suffix in (
                ".audit.jsonl",
                ".plaso",
                ".report.md",
                ".model_usage.json",
                ".iocs.csv",
            )
        )
    ):
        raise PathPolicyError("Access denied to case records through an evidence path")
