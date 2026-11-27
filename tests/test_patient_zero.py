"""Tests for Patient Zero phishing / initial-access reconstruction."""

from __future__ import annotations

from pathlib import Path

import pytest

from pz.core.store import add_evidence, init_case, list_findings
from pz.errors import NoMatchError
from pz.modules.execution_timeline import build_timeline
from pz.modules.patient_zero import (
    analyze_patient_zero,
    build_initial_access_chain,
    reconstruct_initial_access,
)


@pytest.fixture
def case_dir(tmp_path: Path) -> Path:
    root = tmp_path / "case"
    init_case(root, "patient-zero-lab", "Synthetic phishing chain")
    return root


@pytest.fixture
def phishing_sample(tmp_path: Path) -> Path:
    source = Path(__file__).resolve().parents[1] / "samples" / "phishing_initial_access.json"
    destination = tmp_path / "phishing_initial_access.json"
    destination.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    return destination


def _load_timeline(case_dir: Path, sample: Path):
    add_evidence(case_dir, sample, kind="execution_json")
    return build_timeline(case_dir).events


def test_analyze_earliest_process_start(case_dir: Path, phishing_sample: Path) -> None:
    _load_timeline(case_dir, phishing_sample)
    findings = analyze_patient_zero(case_dir, "update_client.exe")
    assert findings[0].module == "patient_zero"
    assert "update_client.exe" in findings[0].summary
    assert findings[0].attributes["parent_image"].endswith("explorer.exe")


def test_reconstruct_includes_email_and_execution(
    case_dir: Path, phishing_sample: Path
) -> None:
    events = _load_timeline(case_dir, phishing_sample)
    chain = build_initial_access_chain(
        events,
        "update_client.exe",
        lookback=__import__("datetime").timedelta(hours=24),
    )
    roles = [stage.role for stage in chain.stages]
    assert "email_received" in roles
    assert "attachment_saved" in roles
    assert "shortcut_opened" in roles
    assert "execution" in roles
    assert chain.stages[0].event.action == "email_received"

    findings = reconstruct_initial_access(case_dir, "update_client.exe")
    titles = [finding.title for finding in findings]
    assert any("chain reconstructed" in title.lower() for title in titles)
    assert any("phishing email" in title.lower() for title in titles)
    stored = list_findings(case_dir)
    assert all(finding.module == "patient_zero" for finding in stored)


def test_no_match_clears_findings(case_dir: Path, phishing_sample: Path) -> None:
    _load_timeline(case_dir, phishing_sample)
    analyze_patient_zero(case_dir, "update_client.exe")
    assert list_findings(case_dir)
    with pytest.raises(NoMatchError):
        analyze_patient_zero(case_dir, "definitely-missing.exe")
    assert list_findings(case_dir) == []
