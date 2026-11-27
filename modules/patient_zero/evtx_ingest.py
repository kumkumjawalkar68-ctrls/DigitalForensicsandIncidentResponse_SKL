"""Cross-platform Windows EVTX ingestion for Patient Zero.

Uses the maintained ``python-evtx`` package (``Evtx.Evtx.Evtx``), verified to:

* open files with ``with Evtx(path) as log:``
* iterate ``log.records()``
* render each record with ``record.xml()``
* expose ``record.record_num()`` when available

Also accepts laboratory Event XML exports and synthetic JSON event bundles so
unit tests do not invent successful binary EVTX parses. Original evidence is
never modified.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4
from xml.etree import ElementTree

from common.evidence import open_evidence_readonly
from common.hashing import EvidenceSafetyError, sha256_file
from common.logging_config import get_logger
from common.timestamps import TimestampError, parse_timestamp

LOGGER = get_logger("modules.patient_zero.evtx_ingest")


@dataclass(frozen=True)
class RawWindowsEvent:
    """One Windows event extracted from EVTX or an XML/JSON lab export."""

    event_id: str
    provider: str
    computer: str
    timestamp_original: str
    timestamp_utc_iso: str | None
    timezone_status: str
    record_id: str
    channel: str
    fields: dict[str, str]
    source_path: str
    evidence_hash: str
    record_locator: str
    warnings: tuple[str, ...] = ()
    raw_xml: str = ""


@dataclass
class EvtxIngestResult:
    """Result of ingesting one evidence file or a directory of EVTX artefacts."""

    events: list[RawWindowsEvent] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


def discover_evtx_files(root: Path | str) -> list[Path]:
    """Recursively find ``.evtx`` files and Event XML / synthetic JSON exports."""

    base = Path(root)
    if base.is_symlink() or not base.is_dir():
        raise EvidenceSafetyError(f"Evidence root must be a real directory: {base}")
    found: list[Path] = []
    for path in sorted(base.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        suffix = path.suffix.lower()
        name = path.name.casefold()
        if suffix == ".evtx":
            found.append(path)
        elif suffix == ".xml" and ("event" in name or "sysmon" in name or "security" in name):
            found.append(path)
        elif name.endswith(".events.json") or name.endswith("sysmon_events.json"):
            found.append(path)
    return found


def ingest_evtx_path(path: Path | str, *, case_id: str = "") -> EvtxIngestResult:
    """Ingest one EVTX / Event XML / synthetic JSON file."""

    del case_id  # reserved for future case tagging on raw events
    target = Path(path)
    result = EvtxIngestResult()
    try:
        handle = open_evidence_readonly(target)
    except EvidenceSafetyError as exc:
        result.warnings.append(str(exc))
        return result

    result.sources.append(str(handle.path))
    suffix = target.suffix.lower()
    try:
        if suffix == ".evtx":
            result.events.extend(_parse_evtx_binary(handle.path, handle.sha256))
        elif suffix == ".xml":
            result.events.extend(_parse_event_xml_file(handle.path, handle.sha256))
        elif suffix == ".json":
            result.events.extend(_parse_events_json(handle.path, handle.sha256))
        else:
            result.warnings.append(f"Unsupported Windows event evidence type: {target.name}")
    except Exception as exc:  # noqa: BLE001 - keep analysing other evidence
        message = f"Failed to ingest {target}: {exc}"
        result.warnings.append(message)
        LOGGER.warning(message)
    return result


def ingest_evtx_directory(root: Path | str, *, case_id: str = "") -> EvtxIngestResult:
    """Discover and ingest all supported Windows event artefacts under ``root``."""

    combined = EvtxIngestResult()
    for path in discover_evtx_files(root):
        part = ingest_evtx_path(path, case_id=case_id)
        combined.events.extend(part.events)
        combined.warnings.extend(part.warnings)
        combined.sources.extend(part.sources)
    # Deduplicate exact same record locator + hash + event id + timestamp.
    combined.events = _dedupe_raw_events(combined.events)
    return combined


def parse_event_xml(
    xml: str,
    *,
    source_path: str,
    evidence_hash: str,
    record_locator: str,
) -> list[RawWindowsEvent]:
    """Parse one Windows Event XML document (as produced by ``record.xml()``)."""

    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise ValueError(f"Event XML at {record_locator} is not well formed: {exc}") from exc

    # Some exports wrap multiple Event nodes.
    events_nodes = [root] if _local(root.tag) == "Event" else [
        child for child in list(root) if _local(child.tag) == "Event"
    ]
    if not events_nodes and _local(root.tag) == "Events":
        events_nodes = [child for child in list(root) if _local(child.tag) == "Event"]

    parsed: list[RawWindowsEvent] = []
    for index, node in enumerate(events_nodes):
        locator = record_locator if len(events_nodes) == 1 else f"{record_locator}:{index}"
        item = _raw_from_event_node(
            node,
            source_path=source_path,
            evidence_hash=evidence_hash,
            record_locator=locator,
            raw_xml=ElementTree.tostring(node, encoding="unicode"),
        )
        if item is not None:
            parsed.append(item)
    return parsed


def _parse_evtx_binary(path: Path, sha256: str) -> list[RawWindowsEvent]:
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise RuntimeError("python-evtx is not installed.") from exc

    events: list[RawWindowsEvent] = []
    failures = 0
    try:
        with Evtx(str(path)) as log:
            for index, record in enumerate(log.records()):
                try:
                    xml = record.xml()
                    locator = _record_label(record, index)
                    events.extend(
                        parse_event_xml(
                            xml,
                            source_path=str(path.resolve()),
                            evidence_hash=sha256,
                            record_locator=locator,
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    failures += 1
                    LOGGER.warning("EVTX record parse failed file=%s index=%s err=%s", path.name, index, exc)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"Could not read EVTX file {path.name}: {exc}") from exc

    if failures and not events:
        raise RuntimeError(
            f"No usable events from {path.name} ({failures} record parse failures)."
        )
    if failures:
        LOGGER.warning("EVTX %s: skipped %s unreadable records", path.name, failures)
    return events


def _parse_event_xml_file(path: Path, sha256: str) -> list[RawWindowsEvent]:
    text = path.read_text(encoding="utf-8-sig")
    return parse_event_xml(
        text,
        source_path=str(path.resolve()),
        evidence_hash=sha256,
        record_locator=f"xml:{path.name}",
    )


def _parse_events_json(path: Path, sha256: str) -> list[RawWindowsEvent]:
    """Load synthetic/lab JSON event bundles (not binary EVTX)."""

    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(payload, dict) or not isinstance(payload.get("events"), list):
        raise ValueError(f"{path.name} must contain an events list.")
    note = str(payload.get("note") or "")
    events: list[RawWindowsEvent] = []
    for index, item in enumerate(payload["events"]):
        if not isinstance(item, dict):
            continue
        if "xml" in item:
            events.extend(
                parse_event_xml(
                    str(item["xml"]),
                    source_path=str(path.resolve()),
                    evidence_hash=sha256,
                    record_locator=f"json:{index}",
                )
            )
            continue
        warnings = []
        if note:
            warnings.append(note)
        warnings.append("Synthetic/lab JSON event (not a binary EVTX record).")
        stamp = str(item.get("timestamp_utc") or item.get("SystemTime") or "")
        ts = _safe_timestamp(stamp)
        fields = {
            str(key): str(value)
            for key, value in (item.get("fields") or {}).items()
        }
        events.append(
            RawWindowsEvent(
                event_id=str(item.get("event_id") or ""),
                provider=str(item.get("provider") or "Microsoft-Windows-Sysmon"),
                computer=str(item.get("computer") or ""),
                timestamp_original=stamp,
                timestamp_utc_iso=ts[0],
                timezone_status=ts[1],
                record_id=str(item.get("record_id") or index),
                channel=str(item.get("channel") or "Microsoft-Windows-Sysmon/Operational"),
                fields=fields,
                source_path=str(path.resolve()),
                evidence_hash=sha256,
                record_locator=f"json:{index}",
                warnings=tuple(warnings),
            )
        )
    return events


def _raw_from_event_node(
    node: ElementTree.Element,
    *,
    source_path: str,
    evidence_hash: str,
    record_locator: str,
    raw_xml: str,
) -> RawWindowsEvent | None:
    system = _first(node, "System")
    if system is None:
        return None
    event_id = (_text(_first(system, "EventID")) or "").strip()
    provider_node = _first(system, "Provider")
    provider = provider_node.attrib.get("Name", "") if provider_node is not None else ""
    created = _first(system, "TimeCreated")
    stamp = created.attrib.get("SystemTime", "") if created is not None else ""
    computer = (_text(_first(system, "Computer")) or "").strip()
    channel = (_text(_first(system, "Channel")) or "").strip()
    record_id = (_text(_first(system, "EventRecordID")) or "").strip() or record_locator
    fields = _data_map(node)
    warnings: list[str] = []
    if not stamp:
        warnings.append("Missing TimeCreated/SystemTime on event.")
    ts_iso, tz_status, ts_warnings = _safe_timestamp(stamp)
    warnings.extend(ts_warnings)
    if not event_id:
        warnings.append("Missing EventID.")
        return None
    return RawWindowsEvent(
        event_id=event_id,
        provider=provider,
        computer=computer,
        timestamp_original=stamp,
        timestamp_utc_iso=ts_iso,
        timezone_status=tz_status,
        record_id=str(record_id),
        channel=channel,
        fields=fields,
        source_path=source_path,
        evidence_hash=evidence_hash,
        record_locator=record_locator,
        warnings=tuple(warnings),
        raw_xml=raw_xml,
    )


def _safe_timestamp(value: str) -> tuple[str | None, str, list[str]]:
    if not value:
        return None, "unavailable", ["Timestamp unavailable."]
    try:
        result = parse_timestamp(value, require_timezone=False, assume_utc=False)
        if result.utc is None and result.timezone_status == "naive":
            # Windows EVTX SystemTime is UTC even when a parser strips the Z.
            result = parse_timestamp(value, assume_utc=True)
        return (
            result.utc.isoformat() if result.utc else None,
            result.timezone_status,
            list(result.warnings),
        )
    except TimestampError as exc:
        return None, "unavailable", [str(exc)]


def _dedupe_raw_events(events: list[RawWindowsEvent]) -> list[RawWindowsEvent]:
    seen: set[str] = set()
    unique: list[RawWindowsEvent] = []
    for event in events:
        key = "|".join(
            [
                event.evidence_hash,
                event.record_id,
                event.event_id,
                event.timestamp_original,
                event.fields.get("ProcessGuid", event.fields.get("ProcessId", "")),
            ]
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(event)
    return unique


def _record_label(record: object, index: int) -> str:
    record_num = getattr(record, "record_num", None)
    if callable(record_num):
        try:
            return f"evtx:{record_num()}"
        except Exception:
            return f"evtx:{index}"
    return f"evtx:{index}"


def _local(tag: str) -> str:
    return tag.split("}")[-1]


def _first(node: ElementTree.Element, name: str) -> ElementTree.Element | None:
    for child in list(node):
        if _local(child.tag) == name:
            return child
    return None


def _text(node: ElementTree.Element | None) -> str | None:
    if node is None or node.text is None:
        return None
    return node.text


def _data_map(root: ElementTree.Element) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for element in root.iter():
        if _local(element.tag) != "Data":
            continue
        name = element.attrib.get("Name")
        if name:
            mapped[name] = element.text or ""
    return mapped


def hash_evtx_unchanged(path: Path) -> str:
    """Hash an EVTX path for integrity checks in tests."""

    digest, _size = sha256_file(path)
    return digest
