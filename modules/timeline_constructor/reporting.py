"""Offline markdown reporting for Timeline Constructor outputs."""

from __future__ import annotations

from pathlib import Path

from common.timeline_schema import Finding, TimelineEvent
from modules.timeline_constructor.correlation import CorrelationLink


def write_timeline_report(
    events: list[TimelineEvent],
    links: list[CorrelationLink],
    findings: list[Finding],
    output_path: Path | str,
    *,
    title: str = "Timeline Constructor report",
) -> Path:
    """Write timeline, correlation links, and findings to local markdown."""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# {title}",
        "",
        "Generated offline. Evidence files were not executed and nothing was uploaded.",
        "",
        f"Events: {len(events)}",
        f"Correlation links: {len(links)}",
        f"Findings: {len(findings)}",
        "",
        "## Timeline (UTC)",
        "",
    ]
    for event in events:
        lines.append(
            f"- `{event.timestamp_utc.isoformat()}` | {event.action} | "
            f"{event.host or '-'} | {event.actor or '-'} | {event.target or '-'}"
        )
    lines.extend(["", "## Correlations", ""])
    if not links:
        lines.append("No correlation links.")
    for link in links:
        lines.append(f"- `{link.kind}`: {link.summary}")
    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.append("No findings.")
    for finding in findings:
        lines.append(f"- **{finding.title}** ({finding.severity}): {finding.summary}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
