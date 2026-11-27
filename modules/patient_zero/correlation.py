"""Explainable initial-access correlation for Patient Zero.

Correlates browser visits, downloads, and LNK metadata into potential sequences
for analyst validation. Never claims a phishing attack occurred solely because
a URL or executable was observed. Performs no network requests and does not
execute files.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from common.timeline_schema import Finding, TimelineEvent


DELIVERY_ACTIONS = frozenset(
    {
        "url_visited",
        "url_clicked",
        "file_downloaded",
        "attachment_saved",
        "shortcut_opened",
        "shortcut_metadata_only",
        "email_received",
        "process_start",
    }
)


@dataclass(frozen=True)
class AccessStage:
    """One ordered step in a reconstructed initial-access path."""

    role: str
    event: TimelineEvent


@dataclass(frozen=True)
class AccessChain:
    """Ordered delivery and execution stages for one indicator."""

    indicator: str
    stages: list[AccessStage]


@dataclass(frozen=True)
class CorrelationHit:
    """One explainable correlation between supporting events."""

    rule: str
    explanation: str
    confidence: str
    event_ids: tuple[str, ...]
    timestamps_utc: tuple[str, ...]
    source_paths: tuple[str, ...]
    tags: tuple[str, ...] = ()


@dataclass
class CorrelationResult:
    """Correlation outputs for reporting."""

    hits: list[CorrelationHit] = field(default_factory=list)
    chains: list[AccessChain] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def correlate_initial_access(
    events: list[TimelineEvent],
    *,
    lookback: timedelta = timedelta(hours=24),
    case_id: str = "",
) -> CorrelationResult:
    """Run explainable correlation rules across Patient Zero events."""

    ordered = sorted(
        events,
        key=lambda event: (
            event.timestamp_utc or datetime.min.replace(tzinfo=timezone.utc),
            event.event_id,
        ),
    )
    visits = [event for event in ordered if event.action == "url_visited"]
    downloads = [event for event in ordered if event.action == "file_downloaded"]
    shortcuts = [
        event
        for event in ordered
        if event.action in {"shortcut_opened", "shortcut_metadata_only"}
    ]

    hits: list[CorrelationHit] = []
    hits.extend(_rule_visit_then_download(visits, downloads, lookback))
    hits.extend(_rule_download_then_lnk(downloads, shortcuts, lookback))
    hits.extend(_rule_visit_download_lnk(visits, downloads, shortcuts, lookback))

    chains: list[AccessChain] = []
    for download in downloads:
        indicator = download.details.get("attachment_name") or _base(download.target) or download.event_id
        try:
            chains.append(
                build_initial_access_chain(ordered, indicator, lookback=lookback)
            )
        except LookupError:
            continue

    findings = findings_from_hits(hits, case_id=case_id)
    for chain in chains:
        findings.extend(findings_from_chain(chain, module="patient_zero"))
    return CorrelationResult(hits=hits, chains=chains, findings=findings)


def reconstruct_access_chain(
    events: list[TimelineEvent],
    indicator: str,
    *,
    lookback: timedelta = timedelta(hours=24),
) -> AccessChain:
    """Public helper used by older call sites and focused indicator hunts."""

    return build_initial_access_chain(events, indicator, lookback=lookback)


def build_initial_access_chain(
    events: list[TimelineEvent],
    indicator: str,
    *,
    lookback: timedelta,
) -> AccessChain:
    """Build a potential access chain ending near the indicator."""

    needle = indicator.strip()
    if not needle:
        raise ValueError("Indicator cannot be empty.")

    ordered = sorted(
        events,
        key=lambda event: (
            event.timestamp_utc or datetime.min.replace(tzinfo=timezone.utc),
            event.event_id,
        ),
    )
    anchors = [event for event in ordered if _matches(event, needle)]
    if not anchors:
        raise LookupError(f"No timeline event matches indicator {indicator!r}.")

    priority = {
        "process_start": 0,
        "file_downloaded": 1,
        "shortcut_opened": 1,
        "shortcut_metadata_only": 2,
        "attachment_saved": 2,
    }
    anchor = sorted(
        anchors,
        key=lambda event: (
            priority.get(event.action, 3),
            event.timestamp_utc or datetime.max.replace(tzinfo=timezone.utc),
            event.event_id,
        ),
    )[0]
    anchor_time = anchor.timestamp_utc or datetime.now(timezone.utc)
    window_start = anchor_time - lookback

    preceding = [
        event
        for event in ordered
        if event.action in DELIVERY_ACTIONS
        and (event.timestamp_utc or anchor_time) >= window_start
        and (event.timestamp_utc or anchor_time) <= anchor_time
        and _same_context(anchor, event)
    ]

    stages: list[AccessStage] = []
    seen: set[str] = set()
    for event in preceding:
        if event.event_id in seen:
            continue
        seen.add(event.event_id)
        stages.append(AccessStage(role=_role_for(event, anchor), event=event))
    if anchor.event_id not in seen:
        stages.append(
            AccessStage(
                role="execution" if anchor.action == "process_start" else "anchor",
                event=anchor,
            )
        )
    return AccessChain(indicator=needle, stages=stages)


def findings_from_chain(chain: AccessChain, *, module: str = "patient_zero") -> list[Finding]:
    """Convert an access chain into reportable findings."""

    from uuid import uuid4

    findings: list[Finding] = []
    lines: list[str] = []
    refs = []
    for index, stage in enumerate(chain.stages, start=1):
        event = stage.event
        when = event.timestamp_utc.isoformat() if event.timestamp_utc else event.timestamp_original
        lines.append(f"{index}. [{stage.role}] {when} {event.action} {event.target or ''}".strip())
        refs.extend(event.evidence_refs)
        findings.append(
            Finding(
                finding_id=f"FD-{uuid4().hex[:12]}",
                case_id=event.case_id,
                module=module,
                title=f"Initial-access stage: {stage.role}",
                severity="medium",
                summary=(
                    f"{stage.role} at {when}: {event.action} {event.target or 'unknown'}."
                ),
                timestamp_utc=event.timestamp_utc,
                evidence_refs=list(event.evidence_refs),
                attributes={
                    "indicator": chain.indicator,
                    "role": stage.role,
                    "action": event.action,
                    "target": event.target or "",
                    "stage_index": str(index),
                    "source_path": event.source_path,
                    "evidence_hash": event.evidence_hash,
                },
            )
        )

    findings.insert(
        0,
        Finding(
            finding_id=f"FD-{uuid4().hex[:12]}",
            case_id=chain.stages[0].event.case_id if chain.stages else "",
            module=module,
            title="Potential initial-access sequence requiring analyst validation",
            severity="medium",
            summary=(
                f"Potential initial-access sequence requiring analyst validation "
                f"({len(chain.stages)} stage(s) for {chain.indicator}). "
                "This is not a determination that phishing occurred. "
                + " | ".join(lines)
            ),
            timestamp_utc=chain.stages[0].event.timestamp_utc if chain.stages else None,
            evidence_refs=refs,
            attributes={
                "indicator": chain.indicator,
                "stage_count": str(len(chain.stages)),
                "interpretation": "requires_analyst_validation",
            },
        ),
    )
    return findings


def findings_from_hits(hits: list[CorrelationHit], *, case_id: str = "") -> list[Finding]:
    from uuid import uuid4

    findings: list[Finding] = []
    for hit in hits:
        findings.append(
            Finding(
                finding_id=f"FD-{uuid4().hex[:12]}",
                case_id=case_id,
                module="patient_zero",
                title="Potential initial-access sequence requiring analyst validation",
                severity="medium" if hit.confidence != "low" else "low",
                summary=f"{hit.explanation} (rule={hit.rule}, confidence={hit.confidence})",
                timestamp_utc=_parse_iso(hit.timestamps_utc[0]) if hit.timestamps_utc else None,
                attributes={
                    "correlation_rule": hit.rule,
                    "confidence": hit.confidence,
                    "event_ids": ",".join(hit.event_ids),
                    "source_paths": " | ".join(hit.source_paths),
                    "timestamps_utc": ",".join(hit.timestamps_utc),
                    "interpretation": "requires_analyst_validation",
                },
            )
        )
    return findings


def _rule_visit_then_download(
    visits: list[TimelineEvent],
    downloads: list[TimelineEvent],
    lookback: timedelta,
) -> list[CorrelationHit]:
    hits: list[CorrelationHit] = []
    for download in downloads:
        url = (download.details.get("url") or "").casefold()
        if not url or download.timestamp_utc is None:
            continue
        for visit in visits:
            visit_url = (visit.details.get("url") or visit.target or "").casefold()
            if not visit_url or visit.timestamp_utc is None:
                continue
            if visit_url != url:
                continue
            if not (download.timestamp_utc - lookback <= visit.timestamp_utc <= download.timestamp_utc):
                continue
            hits.append(
                CorrelationHit(
                    rule="visit_url_equals_download_url",
                    explanation=(
                        "A browser visit URL matches a later download URL within the "
                        "lookback window. Potential initial-access sequence requiring "
                        "analyst validation."
                    ),
                    confidence="medium",
                    event_ids=(visit.event_id, download.event_id),
                    timestamps_utc=(
                        visit.timestamp_utc.isoformat(),
                        download.timestamp_utc.isoformat(),
                    ),
                    source_paths=(visit.source_path, download.source_path),
                    tags=("browser", "download"),
                )
            )
    return hits


def _rule_download_then_lnk(
    downloads: list[TimelineEvent],
    shortcuts: list[TimelineEvent],
    lookback: timedelta,
) -> list[CorrelationHit]:
    hits: list[CorrelationHit] = []
    for shortcut in shortcuts:
        if shortcut.timestamp_utc is None:
            continue
        shortcut_name = _base(shortcut.target) or shortcut.details.get("attachment_name", "")
        shortcut_target = (shortcut.target or "").casefold()
        for download in downloads:
            if download.timestamp_utc is None:
                continue
            if not (
                shortcut.timestamp_utc - lookback
                <= download.timestamp_utc
                <= shortcut.timestamp_utc
            ):
                continue
            download_path = (download.target or "").casefold()
            download_name = download.details.get("attachment_name", "").casefold()
            related = False
            if download_path and shortcut_target and download_path == shortcut_target:
                related = True
            if download_name and shortcut_name and download_name == shortcut_name.casefold():
                related = True
            if download_name and download_name == _base(shortcut.source_path):
                related = True
            if not related:
                continue
            hits.append(
                CorrelationHit(
                    rule="download_path_or_name_matches_lnk",
                    explanation=(
                        "A download target path/name relates to a Windows shortcut "
                        "observed later. Potential initial-access sequence requiring "
                        "analyst validation."
                    ),
                    confidence="medium",
                    event_ids=(download.event_id, shortcut.event_id),
                    timestamps_utc=(
                        download.timestamp_utc.isoformat(),
                        shortcut.timestamp_utc.isoformat(),
                    ),
                    source_paths=(download.source_path, shortcut.source_path),
                    tags=("download", "lnk"),
                )
            )
    return hits


def _rule_visit_download_lnk(
    visits: list[TimelineEvent],
    downloads: list[TimelineEvent],
    shortcuts: list[TimelineEvent],
    lookback: timedelta,
) -> list[CorrelationHit]:
    hits: list[CorrelationHit] = []
    for pair in _rule_download_then_lnk(downloads, shortcuts, lookback):
        download_id = pair.event_ids[0]
        download = next((item for item in downloads if item.event_id == download_id), None)
        if download is None or download.timestamp_utc is None:
            continue
        url = (download.details.get("url") or "").casefold()
        if not url:
            continue
        for visit in visits:
            if visit.timestamp_utc is None:
                continue
            visit_url = (visit.details.get("url") or visit.target or "").casefold()
            if visit_url != url:
                continue
            if not (download.timestamp_utc - lookback <= visit.timestamp_utc <= download.timestamp_utc):
                continue
            hits.append(
                CorrelationHit(
                    rule="visit_then_download_then_lnk",
                    explanation=(
                        "Observed visit → download → shortcut relationship across "
                        "imported artefacts. Potential initial-access sequence "
                        "requiring analyst validation."
                    ),
                    confidence="high",
                    event_ids=(visit.event_id, *pair.event_ids),
                    timestamps_utc=(
                        visit.timestamp_utc.isoformat(),
                        *pair.timestamps_utc,
                    ),
                    source_paths=(visit.source_path, *pair.source_paths),
                    tags=("browser", "download", "lnk"),
                )
            )
    return hits


def _matches(event: TimelineEvent, needle: str) -> bool:
    text = needle.casefold()
    candidates = [
        event.target or "",
        _base(event.target or ""),
        event.details.get("attachment_name", ""),
        event.details.get("url", ""),
        event.details.get("sha256", ""),
        event.source_path,
        _base(event.source_path),
    ]
    return any(text == value.casefold() or text in value.casefold() for value in candidates if value)


def _same_context(anchor: TimelineEvent, other: TimelineEvent) -> bool:
    if anchor.host and other.host and anchor.host != other.host:
        return False
    if anchor.actor and other.actor and anchor.actor.casefold() != other.actor.casefold():
        return False
    return True


def _role_for(event: TimelineEvent, anchor: TimelineEvent) -> str:
    if event.event_id == anchor.event_id:
        return "execution" if event.action == "process_start" else "anchor"
    mapping = {
        "url_visited": "url_visited",
        "file_downloaded": "file_downloaded",
        "shortcut_opened": "shortcut_opened",
        "shortcut_metadata_only": "shortcut_metadata_only",
        "email_received": "email_received",
        "process_start": "parent_process",
    }
    return mapping.get(event.action, event.action)


def _base(path: str | None) -> str:
    if not path:
        return ""
    return Path(path.replace("\\", "/")).name.casefold()


def _parse_iso(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None
