"""Tests for Timeline Constructor normalization."""

from __future__ import annotations

from datetime import datetime, timezone

from common.timeline_schema import TimelineEvent
from modules.timeline_constructor.normalizer import normalize_events


def _event(event_id: str, stamp: str, action: str, target: str) -> TimelineEvent:
    return TimelineEvent(
        event_id=event_id,
        timestamp_utc=datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(
            timezone.utc
        ),
        source="test",
        action=action,
        target=target,
    )


def test_normalize_dedupes_and_sorts() -> None:
    events = [
        _event("b", "2024-03-10T09:00:00Z", "process_start", "b.exe"),
        _event("a", "2024-03-10T08:00:00Z", "url_visited", "https://example"),
        _event("dup", "2024-03-10T08:00:00Z", "url_visited", "https://example"),
    ]
    normalized = normalize_events(events)
    assert len(normalized) == 2
    assert normalized[0].action == "url_visited"
    assert normalized[1].action == "process_start"
