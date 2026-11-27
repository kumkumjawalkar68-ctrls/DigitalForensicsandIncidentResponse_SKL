"""Normalize and deduplicate forensic timeline events to UTC order."""

from __future__ import annotations

import hashlib

from common.timeline_schema import TimelineEvent
from common.timestamps import ensure_utc


def event_fingerprint(event: TimelineEvent) -> str:
    """Stable fingerprint used to drop exact duplicate observations."""

    raw = "|".join(
        [
            ensure_utc(event.timestamp_utc).isoformat(),
            event.source,
            event.action,
            event.host or "",
            event.actor or "",
            event.target or "",
            event.details.get("sha256", ""),
            event.details.get("pid", ""),
            event.details.get("url", ""),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def normalize_events(events: list[TimelineEvent]) -> list[TimelineEvent]:
    """Deduplicate events and sort them into a single UTC timeline.

    Args:
        events: Raw events from one or more parsers.

    Returns:
        Deduplicated events sorted by timestamp, action, then target.
    """

    seen: set[str] = set()
    unique: list[TimelineEvent] = []
    for event in events:
        normalized = event.model_copy(
            update={"timestamp_utc": ensure_utc(event.timestamp_utc)}
        )
        key = event_fingerprint(normalized)
        if key in seen:
            continue
        seen.add(key)
        unique.append(normalized)
    unique.sort(key=lambda item: (item.timestamp_utc, item.action, item.target or ""))
    return unique
