"""Deterministic narrative checks against saved finding records."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from mulder.models import Finding

_FIELD = re.compile(
    r"(?i)(?:[-*] )?(Finding )?([\w-]+)[ \t]*[:—][ \t]*"
    r"(confirmed|inference)[ \t]*/[ \t]*(critical|high|medium|low|info)\.?"
)
_PLACEHOLDER = re.compile(r"\{\{\s*finding\.([\w-]+)\.(severity|confidence)\s*\}\}")


def _prose_lines(narrative: str) -> Iterator[str]:
    """Exclude Markdown code blocks and quoted lines from literal checks."""
    fence = ""
    for line in narrative.splitlines():
        if line.startswith(("    ", "\t")):
            continue
        content = line.strip()
        if fence:
            if content.startswith(fence) and not content.strip(fence[0]):
                fence = ""
        elif content.startswith(("```", "~~~")):
            fence = content[0] * (len(content) - len(content.lstrip(content[0])))
        elif not content.startswith(">"):
            yield content


def narrative_issues(
    narrative: str,
    findings: Sequence[Finding],
    revisions: tuple[int, int | None],
) -> list[str]:
    """Check explicit status declarations and references, leaving general prose to review."""
    if not narrative.strip():
        return []
    current, captured = revisions
    issues = []
    if captured is None:
        issues.append("Narrative provenance is unknown. Resubmit against the current findings.")
    elif captured != current:
        issues.append("Findings changed after narrative submission. Review and resubmit it.")

    by_id = {finding.finding_id.casefold(): finding for finding in findings}
    by_title: dict[str, list[Finding]] = {}
    for finding in findings:
        by_title.setdefault(finding.title.casefold(), []).append(finding)
    for finding_id, _ in _PLACEHOLDER.findall(narrative):
        if finding_id.casefold() not in by_id:
            issues.append(f"Narrative status placeholder names missing finding {finding_id}.")

    rendered = render_finding_status(narrative, findings)
    for line in _prose_lines(rendered):
        if declaration := _FIELD.fullmatch(line):
            explicit, finding_id, confidence, severity = declaration.groups()
            target = by_id.get(finding_id.casefold())
            if target is None and (explicit or finding_id.casefold().startswith("f_")):
                issues.append(f"Narrative status declaration names missing finding {finding_id}.")
            elif target and (confidence.casefold(), severity.casefold()) != (
                target.confidence,
                target.severity,
            ):
                issues.append(
                    f"Finding {target.finding_id} is {target.confidence}/{target.severity}. "
                    "Its explicit narrative declaration disagrees."
                )
        confidence, _, title = line.casefold().partition(" ")
        if confidence == "confirmed":
            title = title.strip()
            matches = by_title.get(title, []) or by_title.get(title.removesuffix("."), [])
            if len(matches) == 1 and matches[0].confidence != confidence:
                issues.append(
                    f"Finding {matches[0].finding_id} is {matches[0].confidence}. "
                    "Its standalone narrative confidence statement disagrees."
                )
    return list(dict.fromkeys(issues))


def render_finding_status(narrative: str, findings: Sequence[Finding]) -> str:
    """Fill supported finding status placeholders with current structured values."""
    by_id = {finding.finding_id.casefold(): finding for finding in findings}

    def substitute(match: re.Match[str]) -> str:
        finding = by_id.get(match[1].casefold())
        return str(getattr(finding, match[2])) if finding else "[finding unavailable]"

    return _PLACEHOLDER.sub(substitute, narrative)
