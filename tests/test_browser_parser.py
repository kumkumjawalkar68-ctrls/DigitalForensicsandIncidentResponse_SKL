"""Tests for Patient Zero browser history parsing."""

from __future__ import annotations

from pathlib import Path

from modules.patient_zero.browser_parser import parse_browser_history


def test_parse_browser_visits_json() -> None:
    path = Path("sample-evidence/browser_visits.json")
    events = parse_browser_history(path, case_id="CASE-TEST")
    assert len(events) == 2
    assert events[0].action == "url_visited"
    assert events[0].details["url"].startswith("https://")
    assert events[0].case_id == "CASE-TEST"
