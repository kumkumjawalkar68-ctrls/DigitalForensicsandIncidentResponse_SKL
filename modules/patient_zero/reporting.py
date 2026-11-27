"""Offline Patient Zero report writers.

Produces events.json, events.csv, findings.json, evidence_manifest.json, and
summary.md under an investigator-chosen output directory. No network transfer.
"""

from __future__ import annotations

import csv
import json
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from common.evidence import EvidenceManifest
from common.timeline_schema import Finding, TimelineEvent
from modules.patient_zero.correlation import CorrelationHit


def write_patient_zero_outputs(
    *,
    output_dir: Path | str,
    case_id: str,
    events: list[TimelineEvent],
    findings: list[Finding],
    hits: list[CorrelationHit],
    evidence_manifest: EvidenceManifest,
    warnings: list[str],
    sources_examined: list[str],
) -> dict[str, Path]:
    """Write the standard Patient Zero report bundle.

    Returns:
        Mapping of artifact name to written path.
    """

    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)

    events_json = root / "events.json"
    events_csv = root / "events.csv"
    findings_json = root / "findings.json"
    manifest_json = root / "evidence_manifest.json"
    summary_md = root / "summary.md"

    events_json.write_text(
        json.dumps([_event_dict(event) for event in events], indent=2) + "\n",
        encoding="utf-8",
    )
    _write_events_csv(events, events_csv)
    findings_json.write_text(
        json.dumps([finding.model_dump(mode="json") for finding in findings], indent=2)
        + "\n",
        encoding="utf-8",
    )
    manifest_json.write_text(
        json.dumps(_manifest_dict(evidence_manifest), indent=2) + "\n",
        encoding="utf-8",
    )
    summary_md.write_text(
        build_summary_markdown(
            case_id=case_id,
            events=events,
            findings=findings,
            hits=hits,
            evidence_manifest=evidence_manifest,
            warnings=warnings,
            sources_examined=sources_examined,
        ),
        encoding="utf-8",
    )
    return {
        "events.json": events_json,
        "events.csv": events_csv,
        "findings.json": findings_json,
        "evidence_manifest.json": manifest_json,
        "summary.md": summary_md,
    }


def write_patient_zero_report(
    findings: list[Finding],
    output_path: Path | str,
    *,
    title: str = "Patient Zero report",
) -> Path:
    """Backward-compatible single markdown writer used by older call sites."""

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


def build_summary_markdown(
    *,
    case_id: str,
    events: list[TimelineEvent],
    findings: list[Finding],
    hits: list[CorrelationHit],
    evidence_manifest: EvidenceManifest,
    warnings: list[str],
    sources_examined: list[str],
) -> str:
    visits = [event for event in events if event.action == "url_visited"]
    downloads = [event for event in events if event.action == "file_downloaded"]
    lnks = [
        event
        for event in events
        if event.action in {"shortcut_opened", "shortcut_metadata_only"}
    ]

    lines = [
        "# Patient Zero summary",
        "",
        "Generated offline. Evidence files were not executed. No URLs were fetched.",
        "",
        "## Case",
        "",
        f"- Case ID: `{case_id or 'n/a'}`",
        f"- Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"- Evidence sources examined: {len(sources_examined)}",
        "",
        "## Evidence sources examined",
        "",
    ]
    if sources_examined:
        for source in sources_examined:
            lines.append(f"- `{source}`")
    else:
        lines.append("- None")

    lines.extend(
        [
            "",
            "## Browser activity summary",
            "",
            f"- Visit events: {len(visits)}",
            f"- Unique URLs: {len({(event.target or '') for event in visits if event.target})}",
            "",
            "## Download activity summary",
            "",
            f"- Download events: {len(downloads)}",
            f"- Heuristic suspicion flags: {sum(1 for event in downloads if any(tag.startswith('suspicious:') for tag in event.tags))}",
            "",
            "## LNK analysis summary",
            "",
            f"- Shortcut events: {len(lnks)}",
            f"- Metadata-only (unparsed) shortcuts: {sum(1 for event in lnks if event.action == 'shortcut_metadata_only')}",
            "",
            "## Potential initial access sequences",
            "",
        ]
    )
    if not hits:
        lines.append("- No explainable visit/download/LNK sequences were correlated.")
    for hit in hits:
        lines.extend(
            [
                f"### Rule `{hit.rule}` (confidence={hit.confidence})",
                "",
                hit.explanation,
                "",
                f"- Supporting event IDs: {', '.join(hit.event_ids)}",
                f"- Timestamps (UTC): {', '.join(hit.timestamps_utc)}",
                f"- Source artefacts: {', '.join(f'`{path}`' for path in hit.source_paths)}",
                "",
            ]
        )

    lines.extend(["## Supporting findings", ""])
    if not findings:
        lines.append("- No findings stored.")
    for finding in findings:
        lines.append(f"- **{finding.title}**: {finding.summary}")

    lines.extend(
        [
            "",
            "## Parser warnings",
            "",
        ]
    )
    all_warnings = list(warnings) + [
        warning for event in events for warning in event.warnings
    ]
    if not all_warnings:
        lines.append("- None")
    else:
        for warning in list(dict.fromkeys(all_warnings)):
            lines.append(f"- {warning}")

    lines.extend(
        [
            "",
            "## Limitations",
            "",
            "- Analysis is limited to imported forensic artefacts.",
            "- Correlation does not prove that phishing or malware execution occurred.",
            "- Suspicious-download flags are transparent heuristics for analyst review.",
            "- No external network enrichment was performed.",
            "- Shortcut targets and downloaded files were not executed.",
            "",
            "## Analyst interpretation",
            "",
            "Treat correlated sequences as **potential initial-access activity requiring "
            "analyst validation**. Confirm with additional host/network evidence before "
            "concluding that phishing or successful exploitation took place.",
            "",
            "## Evidence manifest summary",
            "",
            f"- Root: `{evidence_manifest.root_path}`",
            f"- Items: {len(evidence_manifest.items)}",
            f"- Acquisition errors: {evidence_manifest.error_count}",
            "",
        ]
    )
    return "\n".join(lines)


def _write_events_csv(events: list[TimelineEvent], path: Path) -> None:
    fieldnames = [
        "event_id",
        "case_id",
        "timestamp_original",
        "timestamp_utc",
        "timezone_status",
        "source",
        "artifact_type",
        "event_type",
        "description",
        "user",
        "hostname",
        "source_path",
        "evidence_hash",
        "target",
        "confidence",
        "warnings",
        "tags",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for event in events:
            writer.writerow(
                {
                    "event_id": event.event_id,
                    "case_id": event.case_id,
                    "timestamp_original": event.timestamp_original,
                    "timestamp_utc": event.timestamp_utc.isoformat() if event.timestamp_utc else "",
                    "timezone_status": event.timezone_status,
                    "source": event.source,
                    "artifact_type": event.artifact_type,
                    "event_type": event.event_type or event.action,
                    "description": event.description,
                    "user": event.user or "",
                    "hostname": event.hostname or "",
                    "source_path": event.source_path,
                    "evidence_hash": event.evidence_hash,
                    "target": event.target or "",
                    "confidence": event.confidence,
                    "warnings": " | ".join(event.warnings),
                    "tags": ",".join(event.tags),
                }
            )


def _event_dict(event: TimelineEvent) -> dict[str, Any]:
    return event.model_dump(mode="json")


def _manifest_dict(manifest: EvidenceManifest) -> dict[str, Any]:
    return {
        "case_id": manifest.case_id,
        "root_path": manifest.root_path,
        "generated_at_utc": manifest.generated_at_utc,
        "item_count": len(manifest.items),
        "error_count": manifest.error_count,
        "read_only": True,
        "items": [asdict(item) if is_dataclass(item) else item for item in manifest.items],
        "errors": list(manifest.errors),
    }
