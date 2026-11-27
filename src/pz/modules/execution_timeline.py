"""Timeline Constructor — forensic event correlation and reconstruction.

Parsers feed a shared UTC timeline. This module deduplicates, sorts, filters,
and correlates events across evidence sources. It never launches evidence files.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from pz.core.ids import new_id
from pz.core.store import list_evidence, load_case, replace_findings, replace_timeline
from pz.core.values import base_name
from pz.errors import ParseError
from pz.logging_config import get_logger
from pz.models.schemas import Finding, TimelineEvent
from pz.parsers.dispatch import parse_evidence

LOGGER = get_logger("pz.timeline_constructor")

MODULE_NAME = "timeline_constructor"


@dataclass(frozen=True)
class TimelineBuildResult:
    events: list[TimelineEvent]
    errors: list[str]


@dataclass(frozen=True)
class CorrelationLink:
    """One relationship between two timeline events."""

    kind: str
    left_event_id: str
    right_event_id: str
    summary: str


@dataclass(frozen=True)
class CorrelationResult:
    links: list[CorrelationLink]
    findings: list[Finding]


def build_timeline(case_dir: Path) -> TimelineBuildResult:
    """Parse registered files and replace the stored UTC timeline.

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
    replace_findings(case_dir, MODULE_NAME, error_findings(case_id, errors))
    LOGGER.info(
        "timeline build events=%s errors=%s",
        len(ordered),
        len(errors),
        extra={"case_id": case_id},
    )
    return TimelineBuildResult(events=ordered, errors=errors)


def filter_events(
    events: list[TimelineEvent],
    *,
    action: str | None = None,
    host: str | None = None,
    actor: str | None = None,
    contains: str | None = None,
) -> list[TimelineEvent]:
    """Return events matching optional investigator filters."""

    selected = list(events)
    if action:
        needle = action.casefold()
        selected = [event for event in selected if event.action.casefold() == needle]
    if host:
        needle = host.casefold()
        selected = [event for event in selected if (event.host or "").casefold() == needle]
    if actor:
        needle = actor.casefold()
        selected = [event for event in selected if (event.actor or "").casefold() == needle]
    if contains:
        needle = contains.casefold()
        selected = [
            event
            for event in selected
            if needle in (event.target or "").casefold()
            or needle in base_name(event.target or "").casefold()
            or needle in event.details.get("command_line", "").casefold()
            or needle in event.details.get("url", "").casefold()
            or needle in event.details.get("attachment_name", "").casefold()
            or needle in event.details.get("email_subject", "").casefold()
        ]
    return selected


def correlate_timeline(case_dir: Path) -> CorrelationResult:
    """Derive parent/child and hash-based links from the stored timeline."""

    from pz.core.store import list_timeline

    case = load_case(case_dir)
    events = list_timeline(case_dir)
    links = correlate_events(events)
    findings = correlation_findings(case.case_id, links, events)
    replace_findings(case_dir, f"{MODULE_NAME}.correlate", findings)
    LOGGER.info(
        "timeline correlate links=%s",
        len(links),
        extra={"case_id": case.case_id},
    )
    return CorrelationResult(links=links, findings=findings)


def correlate_events(events: list[TimelineEvent]) -> list[CorrelationLink]:
    """Link process parents by pid/ppid and processes that share a SHA-256."""

    by_id = {event.event_id: event for event in events}
    links: list[CorrelationLink] = []
    seen: set[tuple[str, str, str]] = set()

    process_starts = [event for event in events if event.action == "process_start"]
    for child in process_starts:
        ppid = child.details.get("ppid", "")
        if not ppid:
            continue
        parents = [
            other
            for other in process_starts
            if other.host == child.host
            and other.details.get("pid") == ppid
            and other.timestamp_utc <= child.timestamp_utc
            and other.event_id != child.event_id
        ]
        if not parents:
            continue
        parent = max(parents, key=lambda event: (event.timestamp_utc, event.event_id))
        key = ("parent_child", parent.event_id, child.event_id)
        if key in seen:
            continue
        seen.add(key)
        links.append(
            CorrelationLink(
                kind="parent_child",
                left_event_id=parent.event_id,
                right_event_id=child.event_id,
                summary=(
                    f"{parent.target or 'unknown'} (pid {parent.details.get('pid', '?')}) "
                    f"-> {child.target or 'unknown'} (pid {child.details.get('pid', '?')})"
                ),
            )
        )

    by_hash: dict[str, list[TimelineEvent]] = {}
    for event in events:
        digest = event.details.get("sha256", "").casefold()
        if len(digest) != 64:
            continue
        by_hash.setdefault(digest, []).append(event)
    for digest, group in by_hash.items():
        if len(group) < 2:
            continue
        ordered = sorted(group, key=lambda event: (event.timestamp_utc, event.event_id))
        first = ordered[0]
        for other in ordered[1:]:
            key = ("same_sha256", first.event_id, other.event_id)
            if key in seen:
                continue
            seen.add(key)
            links.append(
                CorrelationLink(
                    kind="same_sha256",
                    left_event_id=first.event_id,
                    right_event_id=other.event_id,
                    summary=(
                        f"Shared SHA-256 {digest[:12]}… across "
                        f"{first.action}/{base_name(first.target or '')} and "
                        f"{other.action}/{base_name(other.target or '')}"
                    ),
                )
            )

    # Keep only links whose endpoints still exist (defensive).
    return [link for link in links if link.left_event_id in by_id and link.right_event_id in by_id]


def correlation_findings(
    case_id: str,
    links: list[CorrelationLink],
    events: list[TimelineEvent],
) -> list[Finding]:
    by_id = {event.event_id: event for event in events}
    findings: list[Finding] = []
    for link in links:
        left = by_id[link.left_event_id]
        right = by_id[link.right_event_id]
        refs = list(left.evidence_refs) + list(right.evidence_refs)
        findings.append(
            Finding(
                finding_id=new_id("FD"),
                case_id=case_id,
                module=MODULE_NAME,
                title=f"Correlated events ({link.kind})",
                severity="info",
                summary=link.summary,
                timestamp_utc=min(left.timestamp_utc, right.timestamp_utc),
                evidence_refs=refs,
                attributes={
                    "kind": link.kind,
                    "left_event_id": link.left_event_id,
                    "right_event_id": link.right_event_id,
                },
            )
        )
    return findings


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
            event.details.get("url", ""),
            event.details.get("attachment_name", ""),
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
            module=MODULE_NAME,
            title="Evidence parse error",
            severity="info",
            summary=message,
            attributes={"error": message},
        )
        for message in errors
    ]
