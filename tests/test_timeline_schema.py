"""Tests for the shared forensic event schema."""

from __future__ import annotations

from datetime import datetime, timezone

from common.timeline_schema import TimelineEvent, make_event


def test_make_event_records_provenance() -> None:
    event = make_event(
        event_id="TL-1",
        source="browser_history",
        event_type="url_visited",
        timestamp_original="2024-03-10T08:00:00Z",
        timestamp_utc=datetime(2024, 3, 10, 8, 0, tzinfo=timezone.utc),
        timezone_status="known",
        timestamp_precision="second",
        source_path="/evidence/history.json",
        evidence_hash="a" * 64,
        user="jdoe",
        hostname="HOST1",
        target="https://example.test",
        warnings=[],
    )
    assert event.event_type == "url_visited"
    assert event.action == "url_visited"
    assert event.user == "jdoe"
    assert event.hostname == "HOST1"
    assert event.evidence_hash == "a" * 64
    assert event.source_path.endswith("history.json")


def test_legacy_fields_still_construct() -> None:
    event = TimelineEvent(
        event_id="TL-2",
        timestamp_utc=datetime(2024, 3, 10, 9, 0, tzinfo=timezone.utc),
        source="execution_json",
        action="process_start",
        host="HOST1",
        actor="jdoe",
        target=r"C:\Temp\a.exe",
        details={"pid": "1"},
    )
    assert event.event_type == "process_start"
    assert event.hostname == "HOST1"
    assert event.user == "jdoe"
    assert event.timestamp_original.endswith("+00:00") or "2024-03-10" in event.timestamp_original
    assert event.artifact_metadata["pid"] == "1"
