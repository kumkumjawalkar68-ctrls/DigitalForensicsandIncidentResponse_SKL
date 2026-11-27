"""Tests for Sysmon process-tree reconstruction and behaviour correlation."""

from __future__ import annotations

from pathlib import Path

from modules.patient_zero.behaviour import analyse_behaviour
from modules.patient_zero.evtx_ingest import ingest_evtx_path, parse_event_xml
from modules.patient_zero.process_tree import reconstruct_process_tree
from modules.patient_zero.sysmon_events import normalize_endpoint_events


def test_synthetic_sysmon_process_tree() -> None:
    result = ingest_evtx_path(
        "sample-evidence/case01/patient_zero/sysmon/sysmon_events.json",
        case_id="CASE01",
    )
    assert result.events
    endpoint, warnings = normalize_endpoint_events(result.events, case_id="CASE01")
    assert not warnings
    tree = reconstruct_process_tree(endpoint)

    names = {node.process_name.casefold() for node in tree.nodes.values()}
    assert "test_malware.exe" in names
    assert "helper.exe" in names
    assert "cmd.exe" in names

    malware = next(node for node in tree.nodes.values() if node.process_name.casefold() == "test_malware.exe")
    helper = next(node for node in tree.nodes.values() if node.process_name.casefold() == "helper.exe")
    cmd = next(node for node in tree.nodes.values() if node.process_name.casefold() == "cmd.exe")

    assert helper.parent_key == malware.key
    assert helper.parent_resolved is True
    assert cmd.parent_key == helper.key
    assert cmd.terminated_utc is not None

    behaviour = analyse_behaviour(endpoint, tree, case_id="CASE01")
    rules = {item.rule for item in behaviour.findings}
    assert "execution_from_user_writable_path" in rules
    assert "file_create_then_execute" in rules
    assert "interesting_registry_modification" in rules
    assert "network_from_user_writable_process" in rules


def test_parse_sysmon_xml_shape() -> None:
    xml = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-Sysmon"/>
        <EventID>1</EventID>
        <TimeCreated SystemTime="2024-03-10T09:00:00.000000Z"/>
        <EventRecordID>42</EventRecordID>
        <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
        <Computer>WIN11-LAB</Computer>
      </System>
      <EventData>
        <Data Name="ProcessGuid">{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}</Data>
        <Data Name="ProcessId">5555</Data>
        <Data Name="Image">C:\\Temp\\demo.exe</Data>
        <Data Name="CommandLine">demo.exe</Data>
        <Data Name="ParentProcessGuid">{00000000-0000-0000-0000-000000000001}</Data>
        <Data Name="ParentProcessId">1000</Data>
        <Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>
        <Data Name="User">WIN11-LAB\\jdoe</Data>
        <Data Name="Hashes">SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</Data>
      </EventData>
    </Event>
    """
    raw = parse_event_xml(
        xml,
        source_path="/lab/sysmon.xml",
        evidence_hash="a" * 64,
        record_locator="xml:test",
    )
    assert len(raw) == 1
    assert raw[0].event_id == "1"
    assert raw[0].fields["Image"].endswith("demo.exe")
    endpoint, _ = normalize_endpoint_events(raw, case_id="CASE01")
    tree = reconstruct_process_tree(endpoint)
    assert len(tree.nodes) == 1


def test_pid_reuse_does_not_fabricate_parent() -> None:
    # Two creates share parent PID 999 at different times without GUIDs for parent.
    fixture = Path("sample-evidence/case01/patient_zero/sysmon/sysmon_events.json")
    # Build minimal synthetic events with ambiguous parent PID and no parent GUID.
    from modules.patient_zero.evtx_ingest import RawWindowsEvent
    from modules.patient_zero.sysmon_events import StructuredEndpointEvent
    from common.timeline_schema import TimelineEvent
    from datetime import datetime, timezone

    def make_create(pid, ppid, guid, parent_guid, image, when, event_id):
        raw = RawWindowsEvent(
            event_id="1",
            provider="Microsoft-Windows-Sysmon",
            computer="LAB",
            timestamp_original=when,
            timestamp_utc_iso=when,
            timezone_status="known",
            record_id=event_id,
            channel="Microsoft-Windows-Sysmon/Operational",
            fields={
                "ProcessGuid": guid,
                "ProcessId": pid,
                "Image": image,
                "CommandLine": image,
                "ParentProcessGuid": parent_guid,
                "ParentProcessId": ppid,
                "ParentImage": "C:\\Windows\\explorer.exe",
                "User": "LAB\\user",
                "Hashes": "",
            },
            source_path="synthetic",
            evidence_hash="b" * 64,
            record_locator=event_id,
        )
        endpoint, _ = normalize_endpoint_events([raw])
        return endpoint[0]

    e1 = make_create(
        "10",
        "999",
        "{aaaa}",
        "",
        "C:\\a.exe",
        "2024-01-01T10:00:00+00:00",
        "1",
    )
    e2 = make_create(
        "11",
        "999",
        "{bbbb}",
        "",
        "C:\\b.exe",
        "2024-01-01T11:00:00+00:00",
        "2",
    )
    # Parent PID 999 never appears as a create -> unresolved, not fabricated.
    tree = reconstruct_process_tree([e1, e2])
    assert all(not node.parent_resolved for node in tree.nodes.values())
    assert all("not found" in node.unresolved_reason for node in tree.nodes.values())
