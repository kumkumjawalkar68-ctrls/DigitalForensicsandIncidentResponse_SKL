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
    assert any(tag.startswith("suspicious:") for tag in events[0].tags)


def test_parse_chromium_downloads_sqlite() -> None:
    history = Path(
        "sample-evidence/case01/patient_zero/Users/jdoe/AppData/Local/Google/"
        "Chrome/User Data/Default/History"
    )
    events = parse_downloads(history, case_id="CASE01")
    assert len(events) == 1
    assert events[0].details["attachment_name"] == "Invoice_88421.lnk"
    assert "shortcut_download" in " ".join(events[0].warnings) or any(
        "shortcut" in tag for tag in events[0].tags
    )
    assert events[0].details.get("url_chain")
