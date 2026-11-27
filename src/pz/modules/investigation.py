"""Build a UTC execution timeline and find the earliest matching process."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime

from pz.core.ids import new_id
from pz.core.store import list_evidence, list_timeline, replace_findings, replace_timeline
from pz.core.values import base_name
from pz.errors import NoMatchError, ParseError
from pz.logging_config import get_logger
from pz.models.schemas import EvidenceRef, Finding, TimelineEvent
from pz.parsers.dispatch import parse_evidence

LOGGER = get_logger("pz.timeline")


@dataclass(frozen=True)
class TimelineBuildResult:
    events: list[TimelineEvent]
    errors: list[str]


def build_timeline(case_dir) -> TimelineBuildResult:
    """Parse every registered file and replace the stored timeline.

    A bad file is reported and skipped. Files that parse are ordered by UTC
    time. Repeating a build replaces the previous timeline, so the result
    matches the evidence that is registered now.
    """

    from pathlib import Path

    case_path = Path(case_dir)
    events: list[TimelineEvent] = []
    errors: list[str] = []
    for item in list_evidence(case_path):
        try:
            events.extend(parse_evidence(item))
        except ParseError as exc:
            errors.append(f"{item.evidence_id}: {exc}")
            LOGGER.warning("evidence parse failed id=%s", item.evidence_id)

    ordered = _dedupe_and_sort(events)
    replace_timeline(case_path, ordered)
    case_id = ordered[0].case_id if ordered else _case_id_from_errors(case_path)
    replace_findings(case_path, "execution_timeline", _error_findings(case_id, errors))
    LOGGER.info("timeline build events=%s errors=%s", len(ordered), len(errors))
    return TimelineBuildResult(events=ordered, errors=errors)


def dedupe_key(event: TimelineEvent) -> str:
    raw = "|".join(
        [
            event.timestamp_utc.isoformat(),
            event.source,
            event.action,
            event.host or "",
            event.actor or "",
            event.target or "",
            event.details.get("sha256", ""),
            event.details.get("pid", ""),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _dedupe_and_sort(events: list[TimelineEvent]) -> list[TimelineEvent]:
    seen: set[str] = set()
    unique: list[TimelineEvent] = []
    for event in events:
        key = dedupe_key(event)
        if key in seen:
            continue
        seen.add(key)
        unique.append(event)
    unique.sort(key=lambda event: (event.timestamp_utc, event.action, event.target or ""))
    return unique


def _case_id_from_errors(case_dir) -> str:
    from pz.core.store import load_case

    return load_case(case_dir).case_id


def _error_findings(case_id: str, errors: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for message in errors:
        findings.append(
            Finding(
                finding_id=new_id("FD"),
                case_id=case_id,
                module="execution_timeline",
                title="Evidence parse error",
                severity="info",
                summary=message,
                attributes={"error": message},
            )
        )
    return findings


def matching_process_starts(events: list[TimelineEvent], indicator: str) -> list[TimelineEvent]:
    """Process starts whose file name or SHA-256 equals the indicator."""

    needle = indicator.strip()
    if not needle:
        return []
    digest = _is_sha256(needle)
    matched: list[TimelineEvent] = []
    for event in events:
        if event.action != "process_start":
            continue
        if digest:
            if event.details.get("sha256", "").casefold() == needle.casefold():
                matched.append(event)
            continue
        target = event.target or ""
        names = {target.casefold(), base_name(target).casefold()}
        if needle.casefold() in names:
            matched.append(event)
    matched.sort(key=lambda event: (event.timestamp_utc, event.event_id))
    return matched


def find_parent(event: TimelineEvent, events: list[TimelineEvent]) -> TimelineEvent | None:
    """Closest earlier process start on the same host with pid == this ppid."""

    ppid = event.details.get("ppid", "")
    if not ppid:
        return None
    candidates = [
        other
        for other in events
        if other.action == "process_start"
        and other.host == event.host
        and other.details.get("pid") == ppid
        and other.timestamp_utc <= event.timestamp_utc
        and other.event_id != event.event_id
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda other: other.timestamp_utc)


def identify_patient_zero(events: list[TimelineEvent], indicator: str, case_id: str) -> list[Finding]:
    """Earliest observed process start for an indicator the analyst supplied.

    This does not decide that a file is malicious. It reports what the imported
    artifacts show. Shortcut opens and other actions are not treated as execution.
    """

    matched = matching_process_starts(events, indicator)
    if not matched:
        raise NoMatchError(
            f"No process start in the timeline matches {indicator!r}. "
            "Check the indicator, or build the timeline after adding evidence."
        )

    earliest = matched[0]
    parent = find_parent(earliest, events)
    parent_image = earliest.details.get("parent_image") or (parent.target if parent else "")
    refs = list(earliest.evidence_refs)
    findings = [
        Finding(
            finding_id=new_id("FD"),
            case_id=case_id,
            module="patient_zero",
            title="Earliest observed process start",
            severity="high",
            summary=(
                f"The earliest imported process start matching {indicator} is "
                f"{earliest.target or 'unknown'} at {earliest.timestamp_utc.isoformat()}."
            ),
            timestamp_utc=earliest.timestamp_utc,
            evidence_refs=refs,
            attributes=_attributes(earliest, indicator, len(matched), parent_image),
        )
    ]
    if parent_image or parent is not None:
        parent_refs: list[EvidenceRef] = list(refs)
        if parent is not None:
            parent_refs.extend(parent.evidence_refs)
        findings.append(
            Finding(
                finding_id=new_id("FD"),
                case_id=case_id,
                module="patient_zero",
                title="Parent context for earliest execution",
                severity="medium",
                summary=(
                    f"The earliest matching process was observed with parent "
                    f"{parent_image or 'unknown'}."
                ),
                timestamp_utc=parent.timestamp_utc if parent else earliest.timestamp_utc,
                evidence_refs=parent_refs,
                attributes={
                    "indicator": indicator,
                    "parent_image": parent_image,
                    "parent_pid": parent.details.get("pid", "") if parent else "",
                    "child_image": earliest.target or "",
                    "child_pid": earliest.details.get("pid", ""),
                },
            )
        )
    return findings


def analyze_patient_zero(case_dir, indicator: str) -> list[Finding]:
    from pathlib import Path

    case_path = Path(case_dir)
    events = list_timeline(case_path)
    if not events:
        raise NoMatchError(
            "The timeline is empty. Run `pz timeline build` after adding evidence."
        )
    case_id = events[0].case_id
    try:
        findings = identify_patient_zero(events, indicator, case_id)
    except NoMatchError:
        replace_findings(case_path, "patient_zero", [])
        raise
    replace_findings(case_path, "patient_zero", findings)
    return findings


def _attributes(
    event: TimelineEvent,
    indicator: str,
    match_count: int,
    parent_image: str,
) -> dict[str, str]:
    return {
        "indicator": indicator,
        "image": event.target or "",
        "sha256": event.details.get("sha256", ""),
        "pid": event.details.get("pid", ""),
        "ppid": event.details.get("ppid", ""),
        "parent_image": parent_image,
        "host": event.host or "",
        "user": event.actor or "",
        "command_line": event.details.get("command_line", ""),
        "match_count": str(match_count),
    }


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and all(character in "0123456789abcdefABCDEF" for character in value)


def earliest_timestamp(events: list[TimelineEvent]) -> datetime | None:
    if not events:
        return None
    return min(event.timestamp_utc for event in events)
