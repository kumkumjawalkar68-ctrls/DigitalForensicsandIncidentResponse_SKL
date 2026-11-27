"""Tests for Patient Zero LNK parsing helpers."""

from __future__ import annotations

from pathlib import Path

from common.evidence import open_evidence_readonly
from modules.patient_zero.lnk_parser import events_from_lnk_info


def test_events_from_lnk_info_does_not_require_target_execution(tmp_path: Path) -> None:
    evidence = tmp_path / "Invoice_88421.lnk"
    evidence.write_bytes(b"not-a-real-lnk-but-hashable")
    handle = open_evidence_readonly(evidence)
    info = {
        "header": {"creation_time": "2024-03-10T08:13:30+00:00"},
        "link_info": {"local_base_path": r"C:\Users\jdoe\AppData\Local\Temp\update_client.exe"},
        "string_data": {"command_line_arguments": "--silent"},
    }
    events = events_from_lnk_info(info, handle)
    assert len(events) == 1
    assert events[0].action == "shortcut_opened"
    assert events[0].target.endswith("update_client.exe")
    assert events[0].details["command_line"] == "--silent"
