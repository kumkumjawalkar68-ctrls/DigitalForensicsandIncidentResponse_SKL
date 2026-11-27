"""Additional Patient Zero coverage discovered during implementation audit."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest
from typer.testing import CliRunner

from common.timestamps import chromium_to_utc
from modules.patient_zero.behaviour import analyse_behaviour, correlate_with_initial_access
from modules.patient_zero.browser_parser import BrowserParseError, parse_browser_history
from modules.patient_zero.cli import app
from modules.patient_zero.download_parser import DownloadParseError, parse_downloads
from modules.patient_zero.evtx_ingest import RawWindowsEvent, ingest_evtx_path
from modules.patient_zero.lnk_parser import parse_lnk
from modules.patient_zero.main import run_patient_zero_directory
from modules.patient_zero.process_tree import reconstruct_process_tree
from modules.patient_zero.sysmon_events import normalize_endpoint_events


runner = CliRunner()


def test_cli_requires_evidence_inputs() -> None:
    result = runner.invoke(app, [])
    assert result.exit_code == 1
    assert "evidence-dir" in result.output.casefold() or "browser-history" in result.output.casefold()


def test_cli_requires_output_dir_with_evidence_dir() -> None:
    result = runner.invoke(
        app,
        ["--evidence-dir", "sample-evidence/case01/patient_zero"],
    )
    assert result.exit_code == 1
    assert "output-dir" in result.output.casefold()


def test_cli_missing_evidence_directory() -> None:
    result = runner.invoke(
        app,
        [
            "--evidence-dir",
            "/tmp/patient_zero_missing_dir_audit",
            "--output-dir",
            "/tmp/patient_zero_missing_out_audit",
        ],
    )
    assert result.exit_code == 1
    assert "evidence" in result.output.casefold()


def test_cli_case01_produces_forensic_outputs(tmp_path: Path) -> None:
    out = tmp_path / "reports"
    result = runner.invoke(
        app,
        [
            "--evidence-dir",
            "sample-evidence/case01/patient_zero",
            "--output-dir",
            str(out),
            "--case-id",
            "CASE01",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Findings:" in result.output
    findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert isinstance(findings, list) and findings
    assert any(
        "analyst validation" in item.get("summary", "").casefold()
        or "analyst validation" in item.get("title", "").casefold()
        for item in findings
    )
    tree = json.loads((out / "process_tree.json").read_text(encoding="utf-8"))
    assert tree["processes"]
    events = json.loads((out / "events.json").read_text(encoding="utf-8"))
    assert any(event.get("action") == "process_create" for event in events)
    assert any(event.get("timestamp_utc") for event in events)


def test_valid_sample_lnk_is_parsed() -> None:
    path = Path(
        "sample-evidence/case01/patient_zero/Users/jdoe/Downloads/Invoice_88421.lnk"
    )
    events = parse_lnk(path, case_id="CASE01")
    assert len(events) == 1
    assert events[0].action == "shortcut_opened"
    assert events[0].target and "Invoice_88421.pdf" in events[0].target
    assert events[0].evidence_hash
    assert events[0].timestamp_utc is not None


def test_invalid_lnk_falls_back_to_metadata_only(tmp_path: Path) -> None:
    path = tmp_path / "broken.lnk"
    path.write_text("not a windows shortcut", encoding="utf-8")
    events = parse_lnk(path, case_id="CASE01")
    assert events[0].action == "shortcut_metadata_only"
    assert any("not parsed" in warning.casefold() for warning in events[0].warnings)
    assert events[0].evidence_hash


def test_corrupt_browser_json_raises() -> None:
    path = Path("sample-evidence/case01/patient_zero/exports/browser_visits.json")
    # Use an in-memory temp copy with broken JSON.
    broken = path.parent / "_broken_visits_audit.json"
    try:
        broken.write_text("{not-json", encoding="utf-8")
        with pytest.raises(BrowserParseError):
            parse_browser_history(broken)
    finally:
        broken.unlink(missing_ok=True)


def test_corrupt_downloads_json_raises(tmp_path: Path) -> None:
    path = tmp_path / "downloads.json"
    path.write_text('{"downloads": "nope"}', encoding="utf-8")
    with pytest.raises(DownloadParseError):
        parse_downloads(path)


def test_chromium_timestamp_conversion_is_utc() -> None:
    # Chromium timestamps are microseconds since 1601-01-01 UTC.
    target = datetime(2024, 3, 10, 8, 10, 0, tzinfo=timezone.utc)
    chromium = (int(target.timestamp()) + 11_644_473_600) * 1_000_000
    utc = chromium_to_utc(chromium)
    assert utc.tzinfo is not None
    assert utc == target


def test_empty_evidence_directory_still_writes_reports(tmp_path: Path) -> None:
    evidence = tmp_path / "empty"
    evidence.mkdir()
    output = tmp_path / "out"
    result = run_patient_zero_directory(evidence, output, case_id="EMPTY")
    assert result.events == []
    assert (output / "summary.md").is_file()
    assert (output / "process_tree.json").is_file()
    assert (output / "findings.json").is_file()


def test_unsupported_extension_does_not_abort(tmp_path: Path) -> None:
    evidence = tmp_path / "mix"
    evidence.mkdir()
    (evidence / "notes.md").write_text("# notes", encoding="utf-8")
    (evidence / "random.bin").write_bytes(b"\x00\x01\x02")
    fixture = Path("sample-evidence/case01/patient_zero/sysmon/sysmon_events.json")
    (evidence / "sysmon_events.json").write_text(fixture.read_text(encoding="utf-8"), encoding="utf-8")
    result = run_patient_zero_directory(evidence, tmp_path / "out", case_id="MIX")
    assert result.process_tree is not None
    assert result.process_tree.nodes
    assert not any(
        "unsupported evidence suffix: .md" in warning.casefold() for warning in result.warnings
    )


def test_security_4688_process_create_supported() -> None:
    raw = RawWindowsEvent(
        event_id="4688",
        provider="Microsoft-Windows-Security-Auditing",
        computer="WIN11-LAB",
        timestamp_original="2024-03-10T08:20:00Z",
        timestamp_utc_iso="2024-03-10T08:20:00+00:00",
        timezone_status="known",
        record_id="50",
        channel="Security",
        fields={
            "NewProcessName": "C:\\Temp\\child.exe",
            "NewProcessId": "0x1234",
            "ProcessId": "0x100",
            "ParentProcessName": "C:\\Windows\\explorer.exe",
            "CommandLine": "child.exe",
            "SubjectUserName": "jdoe",
        },
        source_path="security.evtx",
        evidence_hash="c" * 64,
        record_locator="evtx:50",
    )
    endpoint, warnings = normalize_endpoint_events([raw], case_id="CASE01")
    assert not warnings
    assert len(endpoint) == 1
    assert endpoint[0].sysmon_id == "4688"
    assert endpoint[0].process_id == "4660"  # 0x1234
    tree = reconstruct_process_tree(endpoint)
    assert len(tree.nodes) == 1


def test_download_correlated_to_process_image() -> None:
    from common.timeline_schema import TimelineEvent
    from modules.patient_zero.process_tree import ProcessNode, ProcessTreeResult

    download = TimelineEvent(
        event_id="TL-dl",
        case_id="CASE01",
        timestamp_original="2024-03-10T08:00:00+00:00",
        timestamp_utc=datetime(2024, 3, 10, 8, 0, tzinfo=timezone.utc),
        source="download_history",
        artifact_type="downloads_json",
        action="file_downloaded",
        description="download",
        target=r"C:\Users\jdoe\Downloads\test_malware.exe",
        source_path="downloads.json",
        evidence_hash="a" * 64,
    )
    tree = ProcessTreeResult(
        nodes={
            "guid:{abc}": ProcessNode(
                key="guid:{abc}",
                process_guid="{abc}",
                process_id="4000",
                image=r"C:\Users\jdoe\Downloads\test_malware.exe",
                process_name="test_malware.exe",
                command_line="test_malware.exe",
                parent_process_guid="",
                parent_process_id="",
                parent_image="",
                parent_key=None,
                parent_resolved=False,
                created_utc=datetime(2024, 3, 10, 8, 15, tzinfo=timezone.utc),
                terminated_utc=None,
                user="jdoe",
                hashes="",
                source_event_ids=["TL-1"],
                source_paths=["sysmon.json"],
            )
        },
        roots=["guid:{abc}"],
    )
    findings = correlate_with_initial_access([download], tree, case_id="CASE01")
    assert findings
    assert findings[0].attributes["evidence_class"] == "correlated"


def test_case01_process_tree_resolves_malware_parent() -> None:
    result = ingest_evtx_path(
        "sample-evidence/case01/patient_zero/sysmon/sysmon_events.json",
        case_id="CASE01",
    )
    endpoint, _ = normalize_endpoint_events(result.events, case_id="CASE01")
    tree = reconstruct_process_tree(endpoint)
    malware = next(
        node
        for node in tree.nodes.values()
        if node.process_name.casefold() == "test_malware.exe"
    )
    assert malware.parent_resolved is True
    parent = tree.nodes[malware.parent_key or ""]
    assert parent.process_name.casefold() == "explorer.exe"
    behaviour = analyse_behaviour(endpoint, tree, case_id="CASE01")
    assert behaviour.findings
    assert all(item.evidence_class for item in behaviour.findings)


def test_history_sqlite_missing_tables_handled(tmp_path: Path) -> None:
    db = tmp_path / "History"
    connection = sqlite3.connect(db)
    connection.execute("CREATE TABLE unrelated(id INTEGER)")
    connection.commit()
    connection.close()
    with pytest.raises(BrowserParseError):
        parse_browser_history(db)
