"""Orchestrate Patient Zero discovery, parsing, correlation, and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from common.evidence import EvidenceManifest, build_evidence_manifest
from common.hashing import EvidenceSafetyError
from common.logging_config import configure_module_logging, get_logger
from common.timeline_schema import Finding, TimelineEvent
from modules.patient_zero.behaviour import BehaviourAnalysis, analyse_behaviour, correlate_with_initial_access
from modules.patient_zero.browser_parser import parse_browser_history, parse_history_directory
from modules.patient_zero.correlation import (
    CorrelationHit,
    correlate_initial_access,
    findings_from_chain,
    reconstruct_access_chain,
)
from modules.patient_zero.download_parser import (
    correlate_downloads_with_visits,
    parse_downloads,
    parse_downloads_directory,
)
from modules.patient_zero.evtx_ingest import ingest_evtx_directory
from modules.patient_zero.lnk_parser import parse_lnk, parse_lnk_directory
from modules.patient_zero.process_tree import ProcessTreeResult, reconstruct_process_tree
from modules.patient_zero.reporting import write_patient_zero_outputs, write_patient_zero_report
from modules.patient_zero.sysmon_events import normalize_endpoint_events

LOGGER = get_logger("modules.patient_zero")


@dataclass(frozen=True)
class PatientZeroResult:
    """Bundle returned by a Patient Zero run."""

    events: list[TimelineEvent]
    findings: list[Finding]
    hits: list[CorrelationHit] = field(default_factory=list)
    report_path: Path | None = None
    output_files: dict[str, Path] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    evidence_manifest: EvidenceManifest | None = None
    process_tree: ProcessTreeResult | None = None
    behaviour: BehaviourAnalysis | None = None


def run_patient_zero_directory(
    evidence_dir: Path | str,
    output_dir: Path | str,
    *,
    case_id: str = "",
    lookback_hours: int = 24,
    verbose: bool = False,
) -> PatientZeroResult:
    """Analyse a Windows-origin evidence directory on macOS/Kali.

    Supports browser History, downloads, LNK files, and Sysmon/Security EVTX
    (or lab XML/JSON event exports). Original evidence is never modified or executed.
    """

    root = Path(evidence_dir)
    out = Path(output_dir)
    if root.is_symlink() or not root.is_dir():
        raise EvidenceSafetyError(f"Evidence directory must be a real directory: {root}")

    if verbose:
        configure_module_logging(out / "logs", name="dfir", level=10)  # DEBUG
    else:
        configure_module_logging(out / "logs", name="dfir")

    manifest = build_evidence_manifest(root, case_id=case_id)
    # Documentation sidecars (README.md) are recorded in the manifest but are not
    # forensic parse failures — keep them out of the analyst warning stream.
    warnings: list[str] = [
        message
        for message in manifest.errors
        if not message.casefold().endswith(": unsupported evidence suffix: .md")
    ]
    sources: list[str] = []

    visit_events, visit_warnings = parse_history_directory(root, case_id=case_id)
    warnings.extend(visit_warnings)
    download_events, download_warnings = parse_downloads_directory(root, case_id=case_id)
    warnings.extend(download_warnings)
    download_events = correlate_downloads_with_visits(download_events, visit_events)
    lnk_events, lnk_warnings = parse_lnk_directory(root, case_id=case_id)
    warnings.extend(lnk_warnings)

    # Endpoint behaviour from exported Windows event logs.
    evtx_result = ingest_evtx_directory(root, case_id=case_id)
    warnings.extend(evtx_result.warnings)
    endpoint_events, endpoint_warnings = normalize_endpoint_events(
        evtx_result.events,
        case_id=case_id,
    )
    warnings.extend(endpoint_warnings)
    process_tree = reconstruct_process_tree(endpoint_events)
    warnings.extend(process_tree.warnings)
    behaviour = analyse_behaviour(endpoint_events, process_tree, case_id=case_id)
    warnings.extend(behaviour.warnings)
    download_exec_findings = correlate_with_initial_access(
        download_events,
        process_tree,
        lookback=timedelta(hours=max(lookback_hours, 1)),
        case_id=case_id,
    )

    endpoint_timeline = [item.timeline_event for item in endpoint_events]
    events = [*visit_events, *download_events, *lnk_events, *endpoint_timeline]
    events.sort(
        key=lambda event: (
            event.timestamp_utc.isoformat() if event.timestamp_utc else event.timestamp_original,
            event.event_id,
        )
    )
    for event in events:
        if event.source_path:
            sources.append(event.source_path)
    sources = list(dict.fromkeys([*sources, *evtx_result.sources]))

    correlation = correlate_initial_access(
        events,
        lookback=timedelta(hours=max(lookback_hours, 1)),
        case_id=case_id,
    )
    findings = [
        *correlation.findings,
        *behaviour.finding_models,
        *download_exec_findings,
    ]

    output_files = write_patient_zero_outputs(
        output_dir=out,
        case_id=case_id,
        events=events,
        findings=findings,
        hits=correlation.hits,
        evidence_manifest=manifest,
        warnings=warnings,
        sources_examined=sources,
        process_tree=process_tree,
        behaviour=behaviour,
    )
    LOGGER.info(
        "patient_zero directory events=%s findings=%s processes=%s",
        len(events),
        len(findings),
        len(process_tree.nodes),
    )
    return PatientZeroResult(
        events=events,
        findings=findings,
        hits=correlation.hits,
        report_path=output_files["summary.md"],
        output_files=output_files,
        warnings=warnings,
        evidence_manifest=manifest,
        process_tree=process_tree,
        behaviour=behaviour,
    )


def run_patient_zero(
    *,
    indicator: str | None = None,
    browser_history: Path | None = None,
    downloads: Path | None = None,
    shortcuts: list[Path] | None = None,
    lookback_hours: int = 24,
    report_path: Path | None = None,
    case_id: str = "",
    evidence_dir: Path | None = None,
    output_dir: Path | None = None,
    verbose: bool = False,
) -> PatientZeroResult:
    """Parse supplied artifacts and reconstruct potential initial-access activity.

    Prefer ``evidence_dir`` + ``output_dir`` for full-directory analysis.
    """

    if evidence_dir is not None:
        if output_dir is None:
            raise ValueError("--output-dir is required when --evidence-dir is set.")
        return run_patient_zero_directory(
            evidence_dir,
            output_dir,
            case_id=case_id,
            lookback_hours=lookback_hours,
            verbose=verbose,
        )

    events: list[TimelineEvent] = []
    warnings: list[str] = []
    if browser_history is not None:
        events.extend(parse_browser_history(browser_history, case_id=case_id))
    if downloads is not None:
        events.extend(parse_downloads(downloads, case_id=case_id))
    for shortcut in shortcuts or []:
        events.extend(parse_lnk(shortcut, case_id=case_id))

    events.sort(
        key=lambda event: (
            event.timestamp_utc.isoformat() if event.timestamp_utc else "",
            event.event_id,
        )
    )

    findings: list[Finding]
    hits: list[CorrelationHit]
    if indicator:
        chain = reconstruct_access_chain(
            events,
            indicator,
            lookback=timedelta(hours=max(lookback_hours, 1)),
        )
        findings = findings_from_chain(chain)
        hits = []
    else:
        correlation = correlate_initial_access(
            events,
            lookback=timedelta(hours=max(lookback_hours, 1)),
            case_id=case_id,
        )
        findings = correlation.findings
        hits = correlation.hits

    written: Path | None = None
    output_files: dict[str, Path] = {}
    if report_path is not None:
        written = write_patient_zero_report(findings, report_path)
        output_files["summary.md"] = written
    LOGGER.info("patient_zero events=%s findings=%s", len(events), len(findings))
    return PatientZeroResult(
        events=events,
        findings=findings,
        hits=hits,
        report_path=written,
        output_files=output_files,
        warnings=warnings,
    )
