"""Find the earliest observed process start for an analyst-supplied indicator."""

from __future__ import annotations

from pathlib import Path

from pz.core.ids import new_id
from pz.core.store import list_timeline, replace_findings
from pz.core.values import base_name
from pz.errors import NoMatchError
from pz.models.schemas import EvidenceRef, Finding, TimelineEvent


def analyze_patient_zero(case_dir: Path, indicator: str) -> list[Finding]:
    """Store patient-zero findings for one indicator.

    An empty timeline, or a timeline with no match, clears stale findings for
    this module so an old hunt cannot be mistaken for the current one.
    """

    events = list_timeline(case_dir)
    if not events:
        replace_findings(case_dir, "patient_zero", [])
        raise NoMatchError(
            "The timeline is empty. Run `pz timeline build` after adding evidence."
        )
    try:
        findings = identify_patient_zero(events, indicator, events[0].case_id)
    except NoMatchError:
        replace_findings(case_dir, "patient_zero", [])
        raise
    replace_findings(case_dir, "patient_zero", findings)
    return findings


def matching_process_starts(events: list[TimelineEvent], indicator: str) -> list[TimelineEvent]:
    """Process starts whose file name or SHA-256 equals the indicator.

    Shortcut opens and other actions are ignored. A partial name is not enough:
    the indicator must be the file name, the full path, or a 64-character SHA-256.
    """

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
    """Closest earlier process start on the same host whose pid equals this ppid."""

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
    return max(candidates, key=lambda other: (other.timestamp_utc, other.event_id))


def identify_patient_zero(
    events: list[TimelineEvent],
    indicator: str,
    case_id: str,
) -> list[Finding]:
    """Earliest observed process start for an indicator.

    This reports what the imported artifacts show. It does not decide that a
    file is malicious, and it does not open the program that was named.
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
            evidence_refs=list(earliest.evidence_refs),
            attributes=_attributes(earliest, indicator, len(matched), parent_image),
        )
    ]
    if parent_image or parent is not None:
        parent_refs: list[EvidenceRef] = list(earliest.evidence_refs)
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
