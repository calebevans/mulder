"""Audit-reference admission and historical report annotations."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from mulder.audit import AuditLog

# Finding-management tools, and resolve_question, which closes a question on a
# finding: their output is the investigation's bookkeeping, not evidence, and
# citing one (even a rejected submission) would let a finding vouch for itself.
_FINDING_TOOLS = frozenset(
    {
        "submit_finding",
        "update_finding",
        "delete_finding",
        "get_findings",
        "submit_narrative",
        "finalize_report",
        "deduplicate_findings",
        "resolve_question",
    }
)


def _is_citable(
    audit: AuditLog,
    ref: str,
    seen: frozenset[str] = frozenset(),
    refused: frozenset[str] = _FINDING_TOOLS,
) -> bool:
    """True if *ref* is a logged, successful call to an evidence tool.

    An aggregate entry (one that lists ``sub_calls``, such as a ``run_parallel``
    batch) is citable only through its children: at least one of them must be
    citable in turn, so an empty batch, a batch of failed calls or a batch that
    only wrapped a findings tool cannot launder them into evidence.

    ``refused`` names the tools whose calls do not count. ``resolve_question``
    passes a wider set than a finding is held to.
    """
    entry = audit.get_tool_call(ref)
    if (
        entry is None
        or ref in seen
        or entry.get("status") == "error"
        or entry.get("tool_name") in refused
    ):
        return False
    sub_calls = entry.get("sub_calls")
    if sub_calls is None:
        return True
    children = sub_calls if isinstance(sub_calls, list) else []
    return any(
        isinstance(child, str) and _is_citable(audit, child, seen | {ref}, refused)
        for child in children
    )


def historical_citation_note(
    entries: Mapping[str, Mapping[str, Any]],
    ref: str,
    seen: frozenset[str] = frozenset(),
) -> str:
    """Explain a known invalid reference or one the saved audit cannot verify."""
    if ref in seen:
        return "Invalid: circular batch reference"
    entry = entries.get(ref)
    if entry is None:
        return "Unverifiable: call absent from the available audit"
    name = entry.get("tool_name")
    if isinstance(name, str) and name in _FINDING_TOOLS:
        return "Invalid: investigation bookkeeping call"
    if entry.get("status") == "error":
        return "Invalid: failed call"
    children = entry.get("sub_calls")
    if children is not None or name == "run_parallel":
        if not isinstance(children, list):
            return "Unverifiable: batch children unavailable"
        notes = [
            historical_citation_note(entries, child, seen | {ref})
            if isinstance(child, str)
            else "Unverifiable: malformed child reference"
            for child in children
        ]
        if "" in notes:
            return ""
        if any(note.startswith("Unverifiable") for note in notes):
            return "Unverifiable: batch has unverified children and no verified evidence call"
        return "Invalid: batch contains no citable call"
    if not isinstance(name, str) or not name or entry.get("status") not in (None, "success"):
        return "Unverifiable: call type or result status unavailable"
    # AuditLog has always represented ordinary successful calls without a
    # status field. Preserve valid searches, including zero-result queries.
    return ""
