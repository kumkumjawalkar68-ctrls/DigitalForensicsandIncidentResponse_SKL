"""Offline narrative reports. This module has no network path."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from pz.core.store import load_bundle
from pz.models.schemas import CaseBundle, Finding


class OfflineNarrativeGenerator:
    """Fill a fixed narrative from case records on this machine.

    The class is the seam a future on-box model could replace. The default
    implementation only formats structured findings. It does not call a model
    API and it does not upload the report.
    """

    name = "offline-template"

    def build_markdown(self, bundle: CaseBundle) -> str:
        lines = [
            "# Windows incident report",
            "",
            "Generated offline by pz. No case data was uploaded.",
            f"Generator: {self.name} (no network).",
            "",
            "## Case",
            "",
            f"- Name: `{_md(bundle.case.name)}`",
            f"- Id: `{bundle.case.case_id}`",
            f"- Created (UTC): {bundle.case.created_at_utc.isoformat()}",
            "- Offline only: yes",
            f"- Description: {_md(bundle.case.description) or 'None'}",
            "",
            "## Narrative",
            "",
            _narrative(bundle.findings, len(bundle.events)),
            "",
            "## Findings",
            "",
        ]
        if not bundle.findings:
            lines.append("No findings stored.")
        for finding in bundle.findings:
            when = finding.timestamp_utc.isoformat() if finding.timestamp_utc else "n/a"
            lines.extend(
                [
                    f"### {_md(finding.title)}",
                    "",
                    f"- Module: `{finding.module}`",
                    f"- Severity: `{finding.severity}`",
                    f"- Time (UTC): {when}",
                    f"- Summary: {_md(finding.summary)}",
                ]
            )
            for key, value in sorted(finding.attributes.items()):
                lines.append(f"- {key}: `{_md(value)}`")
            if finding.evidence_refs:
                lines.append("- Evidence:")
                for ref in finding.evidence_refs:
                    locator = ref.record_locator or "file"
                    lines.append(
                        f"  - `{ref.evidence_id}` {locator} sha256 `{ref.sha256}`"
                    )
            lines.append("")

        lines.extend(["## Timeline", ""])
        lines.append(f"Events: {len(bundle.events)}")
        shown = bundle.events[:50]
        if not shown:
            lines.append("No timeline events stored.")
        for event in shown:
            lines.append(
                "- {time} {action} `{target}` host `{host}` user `{user}` pid `{pid}`".format(
                    time=event.timestamp_utc.isoformat(),
                    action=event.action,
                    target=_md(event.target or ""),
                    host=_md(event.host or ""),
                    user=_md(event.actor or ""),
                    pid=_md(event.details.get("pid", "")),
                )
            )
        if len(bundle.events) > len(shown):
            lines.append(f"- {len(bundle.events) - len(shown)} later events omitted.")
        lines.extend(["", "## Evidence", ""])
        if not bundle.evidence:
            lines.append("No evidence registered.")
        for item in bundle.evidence:
            lines.append(
                f"- `{item.evidence_id}` kind `{item.kind}` bytes {item.size_bytes} "
                f"sha256 `{item.sha256}`"
            )
            lines.append(f"  - path: `{_md(item.original_path)}`")
        lines.extend(
            [
                "",
                "This report is a local file. pz did not send it anywhere.",
                "",
            ]
        )
        return "\n".join(lines)


def generate_report(case_dir: Path, output: Path | None = None) -> Path:
    """Write the offline report into the case reports directory."""

    bundle = load_bundle(case_dir)
    text = OfflineNarrativeGenerator().build_markdown(bundle)
    if output is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output = case_dir / "reports" / f"report-{stamp}.md"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    return output


def _narrative(findings: list[Finding], event_count: int) -> str:
    patient = [finding for finding in findings if finding.module == "patient_zero"]
    earliest = next(
        (finding for finding in patient if finding.title.startswith("Earliest")),
        None,
    )
    parent = next(
        (finding for finding in patient if finding.title.startswith("Parent")),
        None,
    )
    sentences: list[str] = []
    if earliest is not None:
        when = earliest.timestamp_utc.isoformat() if earliest.timestamp_utc else "an unknown time"
        sentences.append(
            "The earliest observed process start matching "
            f"{earliest.attributes.get('indicator', 'the indicator')} was "
            f"{earliest.attributes.get('image', 'unknown')} at {when} "
            f"on host {earliest.attributes.get('host', 'unknown')}."
        )
    if parent is not None:
        sentences.append(
            "That process was observed under parent "
            f"{parent.attributes.get('parent_image', 'unknown')}."
        )
    if not sentences:
        sentences.append(
            "No patient-zero narrative is available yet. "
            "Build the timeline, then run patient-zero analyze."
        )
    sentences.append(f"The timeline contains {event_count} normalized event(s).")
    sentences.append("This narrative was assembled locally from the case database.")
    return " ".join(sentences)


def _md(value: str) -> str:
    return value.replace("`", "'")
