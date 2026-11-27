"""Tests for Patient Zero download history parsing."""

from __future__ import annotations

from pathlib import Path

from modules.patient_zero.download_parser import parse_downloads


def test_parse_downloads_json() -> None:
    path = Path("sample-evidence/downloads.json")
    events = parse_downloads(path)
    assert len(events) == 1
    assert events[0].action == "file_downloaded"
    assert events[0].details["attachment_name"] == "Invoice_88421.lnk"
    assert len(events[0].details["sha256"]) == 64
