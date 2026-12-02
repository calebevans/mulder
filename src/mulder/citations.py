"""Audit-reference admission and historical report annotations."""

from __future__ import annotations

from collections.abc import Callable, Mapping

from mulder.audit import AuditLog
from mulder.questions import FINDING_BOOKKEEPING_TOOLS, NO_EVIDENCE_TOOLS


def is_citable(audit: AuditLog, ref: str) -> bool:
    """True when the logged call passes the shared evidence-reference policy."""
    return not _citation_note(audit.get_tool_call, ref, frozenset())


def uncitable_refs(
    audit: AuditLog, refs: list[str], *, allow_legacy_context: bool = False
) -> list[str]:
    """Return rejected references, optionally accepting historical context calls.

    A question can still rely on a historical finding with auxiliary context
    calls if a separate reference passes the full evidence-reference policy.
    """
    refused = FINDING_BOOKKEEPING_TOOLS if allow_legacy_context else NO_EVIDENCE_TOOLS
    return [ref for ref in refs if _citation_note(audit.get_tool_call, ref, frozenset(), refused)]


def historical_citation_note(
    entries: Mapping[str, Mapping[str, object]],
    ref: str,
) -> str:
    """Explain a known invalid reference or one the saved audit cannot verify."""
    return _citation_note(entries.get, ref, frozenset())


def _citation_note(
    lookup: Callable[[str], Mapping[str, object] | None],
    ref: str,
    seen: frozenset[str],
    refused: frozenset[str] = NO_EVIDENCE_TOOLS,
) -> str:
    if ref in seen:
        return "Invalid: circular batch reference"
    entry = lookup(ref)
    if entry is None:
        return "Unverifiable: call absent from the available audit"
    name = entry.get("tool_name")
    if isinstance(name, str) and name in refused:
        return "Invalid: investigation bookkeeping call"
    if entry.get("status") == "error":
        return "Invalid: failed call"
    if not isinstance(name, str) or not name or entry.get("status") not in (None, "success"):
        return "Unverifiable: call type or result status unavailable"
    children = entry.get("sub_calls")
    if children is not None or name == "run_parallel":
        if not isinstance(children, list):
            return "Unverifiable: batch children unavailable"
        notes = [
            _citation_note(lookup, child, seen | {ref}, refused)
            if isinstance(child, str)
            else "Unverifiable: malformed child reference"
            for child in children
        ]
        if "" in notes:
            return ""
        if any(note.startswith("Unverifiable") for note in notes):
            return "Unverifiable: batch has unverified children and no verified evidence call"
        return "Invalid: batch contains no citable call"
    # AuditLog has always represented ordinary successful calls without a
    # status field. Preserve valid searches, including zero-result queries.
    return ""
