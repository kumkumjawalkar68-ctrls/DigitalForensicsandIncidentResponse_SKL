"""Offline markdown reporting for Patient Zero findings."""

from __future__ import annotations

from pathlib import Path

from common.timeline_schema import Finding


def write_patient_zero_report(
    findings: list[Finding],
    output_path: Path | str,
    *,
    title: str = "Patient Zero report",
) -> Path:
    """Write findings to a local markdown file. No network transfer occurs.

    Args:
        findings: Findings produced by correlation.
        output_path: Destination markdown path.
        title: Report heading.

    Returns:
        The path written.
    """

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# {title}",
        "",
        "Generated offline. Evidence files were not executed and nothing was uploaded.",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No findings.")
    for finding in findings:
        when = finding.timestamp_utc.isoformat() if finding.timestamp_utc else "n/a"
        lines.extend(
            [
                f"### {finding.title}",
                "",
                f"- Severity: `{finding.severity}`",
                f"- Time (UTC): {when}",
                f"- Summary: {finding.summary}",
                "",
            ]
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
