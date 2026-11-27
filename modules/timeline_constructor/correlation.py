"""Correlate normalized timeline events across evidence sources."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from common.timeline_schema import Finding, TimelineEvent


@dataclass(frozen=True)
class CorrelationLink:
    """A directed or associative relationship between two events."""

    kind: str
    left_event_id: str
    right_event_id: str
    summary: str


def correlate_events(events: list[TimelineEvent]) -> list[CorrelationLink]:
    """Discover parent/child process links and shared SHA-256 relationships."""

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
        if len(digest) == 64:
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
                        f"{first.action}/{_base(first.target)} and "
                        f"{other.action}/{_base(other.target)}"
                    ),
                )
            )

    # Download path basename matching a later shortcut or process target.
    downloads = [event for event in events if event.action == "file_downloaded"]
    for download in downloads:
        name = _base(download.target)
        if not name:
            continue
        for later in events:
            if later.timestamp_utc < download.timestamp_utc:
                continue
            if later.event_id == download.event_id:
                continue
            if _base(later.target) != name and later.details.get("attachment_name", "").casefold() != name:
                continue
            key = ("download_to_use", download.event_id, later.event_id)
            if key in seen:
                continue
            seen.add(key)
            links.append(
                CorrelationLink(
                    kind="download_to_use",
                    left_event_id=download.event_id,
                    right_event_id=later.event_id,
                    summary=(
                        f"Download {download.target or name} precedes "
                        f"{later.action} {later.target or name}"
                    ),
                )
            )
    return links


def findings_from_links(
    links: list[CorrelationLink],
    events: list[TimelineEvent],
    *,
    module: str = "timeline_constructor",
) -> list[Finding]:
    """Turn correlation links into findings with evidence references."""

    from uuid import uuid4

    by_id = {event.event_id: event for event in events}
    findings: list[Finding] = []
    for link in links:
        left = by_id[link.left_event_id]
        right = by_id[link.right_event_id]
        findings.append(
            Finding(
                finding_id=f"FD-{uuid4().hex[:12]}",
                module=module,
                title=f"Correlated events ({link.kind})",
                severity="info",
                summary=link.summary,
                timestamp_utc=min(left.timestamp_utc, right.timestamp_utc),
                evidence_refs=list(left.evidence_refs) + list(right.evidence_refs),
                attributes={
                    "kind": link.kind,
                    "left_event_id": link.left_event_id,
                    "right_event_id": link.right_event_id,
                },
            )
        )
    return findings


def _base(path: str | None) -> str:
    if not path:
        return ""
    return Path(path.replace("\\", "/")).name.casefold()
