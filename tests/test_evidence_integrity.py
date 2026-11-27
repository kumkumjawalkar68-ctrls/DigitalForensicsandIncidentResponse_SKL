"""Tests for read-only evidence integrity checks."""

from __future__ import annotations

from pathlib import Path

import pytest

from pz.core.store import add_evidence, init_case, list_findings
from pz.modules.evidence_integrity import check_one, verify_evidence


@pytest.fixture
def case_dir(tmp_path: Path) -> Path:
    root = tmp_path / "case"
    init_case(root, "integrity-lab", "Synthetic integrity checks")
    return root


@pytest.fixture
def sample_json(tmp_path: Path) -> Path:
    path = tmp_path / "execution.json"
    path.write_text(
        '{"events":[{"timestamp_utc":"2024-01-02T03:04:05Z","action":"process_start",'
        '"target":"C:\\\\Windows\\\\Temp\\\\demo.exe","host":"HOST1","actor":"user1",'
        '"details":{"pid":"100","ppid":"4"}}]}\n',
        encoding="utf-8",
    )
    return path


def test_check_one_ok(case_dir: Path, sample_json: Path) -> None:
    item = add_evidence(case_dir, sample_json, kind="execution_json")
    result = check_one(item)
    assert result.status == "ok"
    assert result.current_sha256 == item.sha256
    assert result.current_size_bytes == item.size_bytes


def test_verify_detects_changed_file(case_dir: Path, sample_json: Path) -> None:
    add_evidence(case_dir, sample_json, kind="execution_json")
    sample_json.write_text(sample_json.read_text(encoding="utf-8") + "\n", encoding="utf-8")

    report = verify_evidence(case_dir)

    assert report.problem_count == 1
    assert report.checks[0].status == "changed"
    findings = list_findings(case_dir)
    assert len(findings) == 1
    assert findings[0].module == "evidence_integrity"
    assert findings[0].attributes["status"] == "changed"


def test_verify_detects_missing_file(case_dir: Path, sample_json: Path) -> None:
    add_evidence(case_dir, sample_json, kind="execution_json")
    sample_json.unlink()

    report = verify_evidence(case_dir)

    assert report.checks[0].status == "missing"
    assert not report.all_ok
    assert list_findings(case_dir)[0].title.startswith("Registered evidence file is missing")


def test_clean_verify_clears_stale_findings(tmp_path: Path) -> None:
    case_dir = tmp_path / "clean-case"
    init_case(case_dir, "clean", "")
    evidence = tmp_path / "good.json"
    original = '{"events":[]}\n'
    evidence.write_text(original, encoding="utf-8")
    add_evidence(case_dir, evidence, kind="execution_json")

    assert verify_evidence(case_dir).all_ok
    assert list_findings(case_dir) == []

    evidence.write_text('{"events":[],"note":"tampered"}\n', encoding="utf-8")
    assert verify_evidence(case_dir).problem_count == 1
    assert list_findings(case_dir)

    evidence.write_text(original, encoding="utf-8")
    restored = verify_evidence(case_dir)
    assert restored.all_ok
    assert list_findings(case_dir) == []
