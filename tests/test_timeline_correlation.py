"""Tests for Timeline Constructor correlation."""

from __future__ import annotations

from datetime import datetime, timezone

from common.timeline_schema import TimelineEvent
from modules.timeline_constructor.correlation import correlate_events
from modules.timeline_constructor.ingestion import ingest_path
from modules.timeline_constructor.normalizer import normalize_events


def test_parent_child_correlation() -> None:
    events = [
        TimelineEvent(
            event_id="p",
            timestamp_utc=datetime(2024, 3, 10, 8, 0, tzinfo=timezone.utc),
            source="test",
            host="HOST1",
            action="process_start",
            target=r"C:\Windows\explorer.exe",
            details={"pid": "100", "ppid": "4", "sha256": ""},
        ),
        TimelineEvent(
            event_id="c",
            timestamp_utc=datetime(2024, 3, 10, 8, 1, tzinfo=timezone.utc),
            source="test",
            host="HOST1",
            action="process_start",
            target=r"C:\Temp\payload.exe",
            details={"pid": "200", "ppid": "100", "sha256": ""},
        ),
    ]
    links = correlate_events(events)
    assert any(link.kind == "parent_child" for link in links)


def test_ingest_and_correlate_phishing_sample() -> None:
    events = normalize_events(ingest_path("samples/phishing_initial_access.json"))
    links = correlate_events(events)
    assert events[0].action == "email_received"
    assert any(link.kind == "parent_child" for link in links)
