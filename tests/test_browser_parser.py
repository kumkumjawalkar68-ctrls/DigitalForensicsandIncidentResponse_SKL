"""Tests for Patient Zero browser history parsing."""

from __future__ import annotations

from pathlib import Path

from modules.patient_zero.browser_parser import (
    discover_history_databases,
    parse_browser_history,
)


def test_parse_browser_visits_json() -> None:
    path = Path("sample-evidence/browser_visits.json")
    events = parse_browser_history(path, case_id="CASE-TEST")
    assert len(events) == 2
    assert events[0].action == "url_visited"
    assert events[0].details["url"].startswith("https://")
    assert events[0].case_id == "CASE-TEST"


def test_parse_chromium_history_sqlite() -> None:
    history = Path(
        "sample-evidence/case01/patient_zero/Users/jdoe/AppData/Local/Google/"
        "Chrome/User Data/Default/History"
    )
    events = parse_browser_history(history, case_id="CASE01")
    assert len(events) >= 2
    assert all(event.timezone_status == "known" for event in events)
    assert all(event.evidence_hash for event in events)
    assert any("invoice" in (event.target or "").casefold() for event in events)


def test_discover_history_under_case01() -> None:
    found = discover_history_databases("sample-evidence/case01/patient_zero")
    assert any(path.name == "History" for path in found)
