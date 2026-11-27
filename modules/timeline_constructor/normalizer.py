"""Normalize and deduplicate forensic timeline events to UTC order."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from common.timeline_schema import TimelineEvent


def _stamp_key(event: TimelineEvent) -> str:
    stamp = event.timestamp_utc
    if stamp is None:
        return event.timestamp_original or ""
    if stamp.tzinfo is not None:
        return stamp.astimezone(timezone.utc).isoformat()
    return stamp.isoformat()


def event_fingerprint(event: TimelineEvent) -> str:
    """Stable fingerprint used to drop exact duplicate observations."""

    raw = "|".join(
        [
            _stamp_key(event),
            event.source,
            event.action or event.event_type,
            event.host or event.hostname or "",
            event.actor or event.user or "",
            event.target or "",
            event.details.get("sha256", "") or event.artifact_metadata.get("sha256", ""),
            event.details.get("pid", "") or event.artifact_metadata.get("pid", ""),
            event.details.get("url", "") or event.artifact_metadata.get("url", ""),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def normalize_events(
    events: list[TimelineEvent],
    *,
    source_timezone: str | None = None,
) -> list[TimelineEvent]:
    """Deduplicate events and sort them into a single UTC timeline.

    Aware timestamps are normalised to UTC. Naive timestamps are only converted
    when ``source_timezone`` is supplied by the investigator; otherwise they
    keep ``timezone_status='naive'`` and a warning instead of inventing UTC.

    Args:
        events: Raw events from one or more parsers.
        source_timezone: Optional IANA timezone for naive source values.

    Returns:
        Deduplicated events sorted by timestamp, action, then target.
    """

    from common.timestamps import parse_timestamp

    seen: set[str] = set()
    unique: list[TimelineEvent] = []
    for event in events:
        updates: dict[str, object] = {}
        stamp = event.timestamp_utc
        if stamp is not None and stamp.tzinfo is not None:
            updates["timestamp_utc"] = stamp.astimezone(timezone.utc)
            updates["timezone_status"] = event.timezone_status or "known"
        elif stamp is not None and stamp.tzinfo is None:
            result = parse_timestamp(
                stamp,
                source_timezone=source_timezone,
                assume_utc=False,
                require_timezone=False,
            )
            updates["timestamp_utc"] = result.utc
            updates["timezone_status"] = result.timezone_status  # type: ignore[assignment]
            if result.warnings:
                updates["warnings"] = list(event.warnings) + result.warnings
        elif event.timestamp_original and stamp is None and source_timezone:
            result = parse_timestamp(
                event.timestamp_original,
                source_timezone=source_timezone,
                require_timezone=False,
            )
            updates["timestamp_utc"] = result.utc
            updates["timezone_status"] = result.timezone_status  # type: ignore[assignment]
            if result.warnings:
                updates["warnings"] = list(event.warnings) + result.warnings

        normalized = event.model_copy(update=updates) if updates else event
        key = event_fingerprint(normalized)
        if key in seen:
            continue
        seen.add(key)
        unique.append(normalized)

    def sort_key(item: TimelineEvent) -> tuple:
        stamp = item.timestamp_utc or datetime.min.replace(tzinfo=timezone.utc)
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return (stamp, item.action or item.event_type, item.target or "")

    unique.sort(key=sort_key)
    return unique
