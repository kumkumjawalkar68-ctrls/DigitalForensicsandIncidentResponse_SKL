"""Integration tests for Patient Zero directory analysis."""

from __future__ import annotations

from pathlib import Path

from modules.patient_zero.main import run_patient_zero_directory


def test_case01_directory_pipeline(tmp_path: Path) -> None:
    evidence = Path("sample-evidence/case01/patient_zero")
    output = tmp_path / "out"
    result = run_patient_zero_directory(
        evidence,
        output,
        case_id="CASE01",
        lookback_hours=24,
    )
    assert result.events
    assert any(event.action == "url_visited" for event in result.events)
    assert any(event.action == "file_downloaded" for event in result.events)
    assert (output / "events.json").is_file()
    assert (output / "events.csv").is_file()
    assert (output / "findings.json").is_file()
    assert (output / "evidence_manifest.json").is_file()
    assert (output / "summary.md").is_file()
    summary = (output / "summary.md").read_text(encoding="utf-8")
    assert "Potential initial-access" in summary or "potential initial-access" in summary.casefold()
    assert "analyst validation" in summary.casefold()
