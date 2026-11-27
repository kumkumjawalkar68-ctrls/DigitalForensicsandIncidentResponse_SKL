"""Normalize registered evidence into one UTC timeline."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from pz.core.ids import new_id
from pz.core.store import list_evidence, load_case, replace_findings, replace_timeline
from pz.errors import ParseError
from pz.logging_config import get_logger
from pz.models.schemas import Finding, TimelineEvent
from pz.parsers.dispatch import parse_evidence

LOGGER = get_logger("pz.execution_timeline")


@dataclass(frozen=True)
class TimelineBuildResult:
    events: list[TimelineEvent]
    errors: list[str]


def build_timeline(case_dir: Path) -> TimelineBuildResult:
    """Parse registered files and replace the stored timeline.

    A file that cannot be parsed is reported and skipped. The original file
    is never launched. Running the build again replaces the previous timeline
    so it matches the evidence registered now.
    """

    events: list[TimelineEvent] = []
    errors: list[str] = []
    for item in list_evidence(case_dir):
        try:
            events.extend(parse_evidence(item))
        except ParseError as exc:
            errors.append(f"{item.evidence_id}: {exc}")
            LOGGER.warning(
                "evidence parse failed id=%s",
                item.evidence_id,
                extra={"case_id": item.case_id},
            )

    ordered = dedupe_and_sort(events)
    replace_timeline(case_dir, ordered)
    case_id = ordered[0].case_id if ordered else load_case(case_dir).case_id
    replace_findings(case_dir, "execution_timeline", error_findings(case_id, errors))
    LOGGER.info(
        "timeline build events=%s errors=%s",
        len(ordered),
        len(errors),
        extra={"case_id": case_id},
    )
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


def dedupe_and_sort(events: list[TimelineEvent]) -> list[TimelineEvent]:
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


def error_findings(case_id: str, errors: list[str]) -> list[Finding]:
    return [
        Finding(
            finding_id=new_id("FD"),
            case_id=case_id,
            module="execution_timeline",
            title="Evidence parse error",
            severity="info",
            summary=message,
            attributes={"error": message},
        )
        for message in errors
    ]
