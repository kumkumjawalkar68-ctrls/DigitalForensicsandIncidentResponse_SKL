"""Orchestrate Patient Zero parsing, correlation, and local reporting."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from common.logging_config import get_logger
from common.timeline_schema import Finding, TimelineEvent
from modules.patient_zero.browser_parser import parse_browser_history
from modules.patient_zero.correlation import findings_from_chain, reconstruct_access_chain
from modules.patient_zero.download_parser import parse_downloads
from modules.patient_zero.lnk_parser import parse_lnk
from modules.patient_zero.reporting import write_patient_zero_report

LOGGER = get_logger("modules.patient_zero")


@dataclass(frozen=True)
class PatientZeroResult:
    """Bundle returned by a Patient Zero run."""

    events: list[TimelineEvent]
    findings: list[Finding]
    report_path: Path | None


def run_patient_zero(
    *,
    indicator: str,
    browser_history: Path | None = None,
    downloads: Path | None = None,
    shortcuts: list[Path] | None = None,
    lookback_hours: int = 24,
    report_path: Path | None = None,
    case_id: str = "",
) -> PatientZeroResult:
    """Parse supplied artifacts, reconstruct an access chain, optionally report.

    Every artifact path is opened read-only. Named download/shortcut targets are
    never executed.
    """

    events: list[TimelineEvent] = []
    if browser_history is not None:
        events.extend(parse_browser_history(browser_history, case_id=case_id))
    if downloads is not None:
        events.extend(parse_downloads(downloads, case_id=case_id))
    for shortcut in shortcuts or []:
        events.extend(parse_lnk(shortcut, case_id=case_id))

    events.sort(key=lambda event: (event.timestamp_utc, event.event_id))
    chain = reconstruct_access_chain(
        events,
        indicator,
        lookback=timedelta(hours=max(lookback_hours, 1)),
    )
    findings = findings_from_chain(chain)
    written: Path | None = None
    if report_path is not None:
        written = write_patient_zero_report(findings, report_path)
    LOGGER.info("patient_zero events=%s findings=%s", len(events), len(findings))
    return PatientZeroResult(events=events, findings=findings, report_path=written)
