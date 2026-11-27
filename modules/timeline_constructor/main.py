"""Orchestrate Timeline Constructor ingestion, normalization, and correlation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from common.logging_config import get_logger
from common.timeline_schema import Finding, TimelineEvent
from modules.timeline_constructor.correlation import (
    CorrelationLink,
    correlate_events,
    findings_from_links,
)
from modules.timeline_constructor.ingestion import ingest_many
from modules.timeline_constructor.normalizer import normalize_events
from modules.timeline_constructor.reporting import write_timeline_report

LOGGER = get_logger("modules.timeline_constructor")


@dataclass(frozen=True)
class TimelineBuildResult:
    """Result of a Timeline Constructor run."""

    events: list[TimelineEvent]
    links: list[CorrelationLink]
    findings: list[Finding]
    report_path: Path | None


def build_timeline(
    paths: list[Path],
    *,
    case_id: str = "",
    report_path: Path | None = None,
    source_timezone: str | None = None,
) -> TimelineBuildResult:
    """Ingest evidence paths into a correlated UTC timeline.

    Args:
        paths: Evidence files to parse read-only.
        case_id: Optional case identifier.
        report_path: Optional local markdown output path.
        source_timezone: Optional IANA timezone for naive timestamps.

    Returns:
        Normalized events, correlation links, findings, and optional report path.
    """

    raw = ingest_many(paths, case_id=case_id)
    events = normalize_events(raw, source_timezone=source_timezone)
    links = correlate_events(events)
    findings = findings_from_links(links, events)
    written: Path | None = None
    if report_path is not None:
        written = write_timeline_report(events, links, findings, report_path)
    LOGGER.info(
        "timeline_constructor events=%s links=%s findings=%s",
        len(events),
        len(links),
        len(findings),
    )
    return TimelineBuildResult(
        events=events,
        links=links,
        findings=findings,
        report_path=written,
    )
