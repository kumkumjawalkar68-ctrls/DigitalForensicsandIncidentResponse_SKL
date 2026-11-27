"""Tests for Timeline Constructor build, filter, and correlate."""

from __future__ import annotations

from pathlib import Path

import pytest

from pz.core.store import add_evidence, init_case, list_timeline
from pz.modules.execution_timeline import (
    build_timeline,
    correlate_events,
    filter_events,
)


@pytest.fixture
def case_dir(tmp_path: Path) -> Path:
    root = tmp_path / "case"
    init_case(root, "timeline-lab", "Synthetic correlation")
    return root


@pytest.fixture
def phishing_sample(tmp_path: Path) -> Path:
    source = Path(__file__).resolve().parents[1] / "samples" / "phishing_initial_access.json"
    destination = tmp_path / "phishing_initial_access.json"
    destination.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    return destination


def test_build_timeline_from_phishing_sample(case_dir: Path, phishing_sample: Path) -> None:
    add_evidence(case_dir, phishing_sample, kind="execution_json")
    result = build_timeline(case_dir)
    assert not result.errors
    assert len(result.events) == 6
    assert result.events[0].action == "email_received"
    assert list_timeline(case_dir)[0].action == "email_received"


def test_filter_events_by_action_and_contains(case_dir: Path, phishing_sample: Path) -> None:
    add_evidence(case_dir, phishing_sample, kind="execution_json")
    events = build_timeline(case_dir).events
    starts = filter_events(events, action="process_start")
    assert len(starts) == 3
    matched = filter_events(events, contains="update_client.exe")
    assert any(event.action == "process_start" for event in matched)
    assert any("Invoice_88421.lnk" in (event.target or "") for event in matched) or any(
        "update_client" in event.details.get("command_line", "") for event in matched
    )


def test_correlate_parent_child_links(case_dir: Path, phishing_sample: Path) -> None:
    add_evidence(case_dir, phishing_sample, kind="execution_json")
    events = build_timeline(case_dir).events
    links = correlate_events(events)
    kinds = {link.kind for link in links}
    assert "parent_child" in kinds
    assert any("update_client.exe" in link.summary for link in links)
