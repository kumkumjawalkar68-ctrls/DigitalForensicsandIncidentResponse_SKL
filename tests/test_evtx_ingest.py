"""Tests for EVTX / synthetic event ingestion resilience."""

from __future__ import annotations

from pathlib import Path

from modules.patient_zero.evtx_ingest import ingest_evtx_directory, ingest_evtx_path
from modules.patient_zero.main import run_patient_zero_directory


def test_corrupt_file_does_not_abort_directory(tmp_path: Path) -> None:
    root = tmp_path / "ev"
    root.mkdir()
    bad = root / "broken.evtx"
    bad.write_bytes(b"not-an-evtx-file")
    good = Path("sample-evidence/case01/patient_zero/sysmon/sysmon_events.json")
    # Copy synthetic fixture beside corrupt file.
    target = root / "sysmon_events.json"
    target.write_text(good.read_text(encoding="utf-8"), encoding="utf-8")

    result = ingest_evtx_directory(root, case_id="CASE-X")
    assert result.events  # synthetic events still ingested
    assert any("broken.evtx" in warning or "Failed to ingest" in warning for warning in result.warnings)


def test_original_evidence_unchanged_after_pipeline(tmp_path: Path) -> None:
    evidence = Path("sample-evidence/case01/patient_zero")
    history = evidence / "Users/jdoe/AppData/Local/Google/Chrome/User Data/Default/History"
    before = history.read_bytes()
    run_patient_zero_directory(evidence, tmp_path / "out", case_id="CASE01")
    after = history.read_bytes()
    assert before == after
    assert (tmp_path / "out" / "process_tree.json").is_file()
    assert (tmp_path / "out" / "process_inventory.csv").is_file()
    assert (tmp_path / "out" / "behaviour_findings.json").is_file()
