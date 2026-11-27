"""Read Windows Event Log XML. The log file is not launched."""

from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree

from pz.core.ids import new_id
from pz.core.timestamps import parse_utc
from pz.core.values import clip, normalize_pid
from pz.errors import ParseError
from pz.models.schemas import EvidenceItem, TimelineEvent
from pz.parsers.common import evidence_ref
from pz.safety import redact_text


def parse_evtx_file(path: Path, item: EvidenceItem) -> list[TimelineEvent]:
    """Parse process-creation records from an .evtx file.

    Only Security 4688 and Sysmon process-create (event id 1) become timeline
    events. Other records are skipped. Nothing in the log is launched.
    """

    if path.is_symlink():
        raise ParseError(f"Refusing to follow symlink: {path}")
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise ParseError("python-evtx is not installed.") from exc

    events: list[TimelineEvent] = []
    failures = 0
    try:
        with Evtx(str(path)) as log:
            for index, record in enumerate(log.records()):
                try:
                    xml = record.xml()
                    locator = _record_label(record, index)
                    events.extend(events_from_evtx_xml(xml, item, record_locator=locator))
                except Exception:
                    failures += 1
    except ParseError:
        raise
    except Exception as exc:
        raise ParseError(f"Could not read EVTX file {path.name}: {exc}") from exc

    if failures and not events:
        raise ParseError(f"No process-creation events could be read from {path.name}.")
    return events


def events_from_evtx_xml(
    xml: str,
    item: EvidenceItem,
    record_locator: str,
) -> list[TimelineEvent]:
    """Map one event's XML into zero or one timeline event."""

    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise ParseError(f"Event XML at {record_locator} is not well formed.") from exc

    system = _first(root, "System")
    if system is None:
        return []

    event_id = (_text(_first(system, "EventID")) or "").strip()
    provider_node = _first(system, "Provider")
    provider = provider_node.attrib.get("Name", "") if provider_node is not None else ""
    created = _first(system, "TimeCreated")
    stamp = created.attrib.get("SystemTime", "") if created is not None else ""
    computer = (_text(_first(system, "Computer")) or "").strip()
    fields = _data_map(root)

    if event_id == "4688":
        image = fields.get("NewProcessName", "")
        parent = fields.get("ParentProcessName", "")
        user = fields.get("SubjectUserName", "")
        command = fields.get("CommandLine", "")
        pid = fields.get("NewProcessId", "")
        ppid = fields.get("ProcessId", "")
        sha256 = ""
    elif event_id == "1" and "sysmon" in provider.casefold():
        image = fields.get("Image", "")
        parent = fields.get("ParentImage", "")
        user = fields.get("User", "")
        command = fields.get("CommandLine", "")
        pid = fields.get("ProcessId", "")
        ppid = fields.get("ParentProcessId", "")
        sha256 = _sha256_from_hashes(fields.get("Hashes", ""))
    else:
        return []

    if not stamp or not image:
        return []

    return [
        TimelineEvent(
            event_id=new_id("TL"),
            case_id=item.case_id,
            timestamp_utc=parse_utc(stamp),
            source="evtx",
            host=computer or None,
            actor=user or None,
            action="process_start",
            target=image,
            evidence_refs=[evidence_ref(item, "evtx", record_locator)],
            details={
                "sha256": sha256,
                "pid": normalize_pid(pid),
                "ppid": normalize_pid(ppid),
                "parent_image": parent,
                "command_line": redact_text(clip(command)),
                "provider": provider,
                "event_id": event_id,
            },
        )
    ]


def _sha256_from_hashes(hashes: str) -> str:
    for part in hashes.split(","):
        name, separator, value = part.partition("=")
        if separator and name.strip().upper() == "SHA256":
            return value.strip()
    return ""


def _record_label(record: object, index: int) -> str:
    record_num = getattr(record, "record_num", None)
    if callable(record_num):
        try:
            return f"evtx:{record_num()}"
        except Exception:
            return f"evtx:{index}"
    return f"evtx:{index}"


def _local_name(tag: str) -> str:
    return tag.split("}")[-1]


def _first(node: ElementTree.Element, name: str) -> ElementTree.Element | None:
    for child in list(node):
        if _local_name(child.tag) == name:
            return child
    return None


def _text(node: ElementTree.Element | None) -> str | None:
    if node is None or node.text is None:
        return None
    return node.text


def _data_map(root: ElementTree.Element) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for element in root.iter():
        if _local_name(element.tag) != "Data":
            continue
        name = element.attrib.get("Name")
        if name and element.text:
            mapped[name] = element.text
    return mapped
