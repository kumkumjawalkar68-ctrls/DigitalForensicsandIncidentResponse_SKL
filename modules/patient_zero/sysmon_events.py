"""Structured Sysmon / Security event normalisation.

Supported Sysmon Event IDs (configurable via ``DEFAULT_SYSMON_EVENT_IDS``):

1 Process Create, 3 Network Connect, 5 Process Terminate, 7 Image Load,
8 CreateRemoteThread, 10 ProcessAccess, 11 FileCreate, 12/13/14 Registry,
22 DNS Query.

Absence of an event type is never treated as proof that activity did not occur.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from common.timeline_schema import EvidenceRef, TimelineEvent
from common.timestamps import parse_timestamp
from modules.patient_zero.evtx_ingest import RawWindowsEvent

DEFAULT_SYSMON_EVENT_IDS = frozenset(
    {"1", "3", "5", "7", "8", "10", "11", "12", "13", "14", "22"}
)

SECURITY_PROCESS_CREATE_ID = "4688"

EVENT_TYPE_MAP = {
    "1": "process_create",
    "3": "network_connect",
    "5": "process_terminate",
    "7": "image_load",
    "8": "create_remote_thread",
    "10": "process_access",
    "11": "file_create",
    "12": "registry_event",
    "13": "registry_event",
    "14": "registry_event",
    "22": "dns_query",
    "4688": "process_create",
}


@dataclass
class StructuredEndpointEvent:
    """Normalised endpoint event used by process-tree / behaviour engines."""

    timeline_event: TimelineEvent
    sysmon_id: str
    process_guid: str = ""
    process_id: str = ""
    parent_process_guid: str = ""
    parent_process_id: str = ""
    image: str = ""
    parent_image: str = ""
    command_line: str = ""
    user: str = ""
    hashes: str = ""
    destination_ip: str = ""
    destination_port: str = ""
    query_name: str = ""
    target_filename: str = ""
    target_object: str = ""
    raw_fields: dict[str, str] = field(default_factory=dict)


def normalize_endpoint_events(
    raw_events: list[RawWindowsEvent],
    *,
    case_id: str = "",
    enabled_sysmon_ids: frozenset[str] = DEFAULT_SYSMON_EVENT_IDS,
) -> tuple[list[StructuredEndpointEvent], list[str]]:
    """Convert raw Windows events into structured endpoint events."""

    structured: list[StructuredEndpointEvent] = []
    warnings: list[str] = []
    for raw in raw_events:
        try:
            item = _normalize_one(
                raw,
                case_id=case_id,
                enabled_sysmon_ids=enabled_sysmon_ids,
            )
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"Skipped event {raw.record_locator}: {exc}")
            continue
        if item is None:
            continue
        structured.append(item)
    return structured, warnings


def _normalize_one(
    raw: RawWindowsEvent,
    *,
    case_id: str,
    enabled_sysmon_ids: frozenset[str],
) -> StructuredEndpointEvent | None:
    provider = raw.provider.casefold()
    is_sysmon = "sysmon" in provider
    is_security = "security" in provider.casefold() or raw.channel.casefold() == "security"

    if is_sysmon and raw.event_id not in enabled_sysmon_ids:
        return None
    if not is_sysmon and not (is_security and raw.event_id == SECURITY_PROCESS_CREATE_ID):
        # Keep extensibility: still allow synthetic provider "Microsoft-Windows-Sysmon".
        if raw.event_id not in enabled_sysmon_ids and raw.event_id != SECURITY_PROCESS_CREATE_ID:
            return None

    event_type = EVENT_TYPE_MAP.get(raw.event_id, f"windows_event_{raw.event_id}")
    fields = dict(raw.fields)
    warnings = list(raw.warnings)

    if raw.event_id == "1" or raw.event_id == "4688":
        image = fields.get("Image") or fields.get("NewProcessName") or ""
        parent_image = fields.get("ParentImage") or fields.get("ParentProcessName") or ""
        command = fields.get("CommandLine") or ""
        user = fields.get("User") or fields.get("SubjectUserName") or ""
        if raw.event_id == "4688":
            # Security 4688: NewProcessId is child; ProcessId is parent.
            pid = _pid(fields.get("NewProcessId"))
            ppid = _pid(fields.get("ProcessId"))
        else:
            pid = _pid(fields.get("ProcessId"))
            ppid = _pid(fields.get("ParentProcessId"))
        guid = fields.get("ProcessGuid") or ""
        parent_guid = fields.get("ParentProcessGuid") or ""
        hashes = fields.get("Hashes") or ""
        description = f"Process create: {image or 'unknown'}"
        target = image
        extra = {
            "process_guid": guid,
            "parent_process_guid": parent_guid,
            "pid": pid,
            "ppid": ppid,
            "parent_image": parent_image,
            "command_line": command,
            "hashes": hashes,
            "sha256": _sha256_from_hashes(hashes),
        }
    elif raw.event_id == "5":
        image = fields.get("Image") or ""
        pid = _pid(fields.get("ProcessId"))
        guid = fields.get("ProcessGuid") or ""
        description = f"Process terminate: {image or pid or 'unknown'}"
        target = image
        user = fields.get("User") or ""
        command = ""
        parent_image = ""
        parent_guid = ""
        ppid = ""
        hashes = ""
        extra = {"process_guid": guid, "pid": pid, "image": image}
    elif raw.event_id == "3":
        image = fields.get("Image") or ""
        pid = _pid(fields.get("ProcessId"))
        guid = fields.get("ProcessGuid") or ""
        dest_ip = fields.get("DestinationIp") or fields.get("DestinationHostname") or ""
        dest_port = fields.get("DestinationPort") or ""
        description = f"Network connect from {image or pid} to {dest_ip}:{dest_port}"
        target = f"{dest_ip}:{dest_port}" if dest_ip else image
        user = fields.get("User") or ""
        command = ""
        parent_image = ""
        parent_guid = ""
        ppid = ""
        hashes = ""
        extra = {
            "process_guid": guid,
            "pid": pid,
            "destination_ip": dest_ip,
            "destination_port": dest_port,
            "protocol": fields.get("Protocol") or "",
            "initiated": fields.get("Initiated") or "",
        }
    elif raw.event_id == "22":
        image = fields.get("Image") or ""
        pid = _pid(fields.get("ProcessId"))
        guid = fields.get("ProcessGuid") or ""
        query = fields.get("QueryName") or ""
        description = f"DNS query {query} from {image or pid}"
        target = query
        user = fields.get("User") or ""
        command = ""
        parent_image = ""
        parent_guid = ""
        ppid = ""
        hashes = ""
        extra = {
            "process_guid": guid,
            "pid": pid,
            "query_name": query,
            "query_results": fields.get("QueryResults") or "",
            "query_status": fields.get("QueryStatus") or "",
        }
    elif raw.event_id == "11":
        image = fields.get("Image") or ""
        pid = _pid(fields.get("ProcessId"))
        guid = fields.get("ProcessGuid") or ""
        created = fields.get("TargetFilename") or ""
        description = f"File create {created} by {image or pid}"
        target = created
        user = fields.get("User") or ""
        command = ""
        parent_image = ""
        parent_guid = ""
        ppid = ""
        hashes = ""
        extra = {"process_guid": guid, "pid": pid, "target_filename": created}
    elif raw.event_id in {"12", "13", "14"}:
        image = fields.get("Image") or ""
        pid = _pid(fields.get("ProcessId"))
        guid = fields.get("ProcessGuid") or ""
        obj = fields.get("TargetObject") or ""
        details = fields.get("Details") or fields.get("EventType") or ""
        description = f"Registry {raw.event_id} {obj}"
        target = obj
        user = fields.get("User") or ""
        command = ""
        parent_image = ""
        parent_guid = ""
        ppid = ""
        hashes = ""
        extra = {
            "process_guid": guid,
            "pid": pid,
            "target_object": obj,
            "details": details,
            "event_type_field": fields.get("EventType") or "",
        }
    elif raw.event_id in {"7", "8", "10"}:
        image = fields.get("Image") or fields.get("SourceImage") or ""
        pid = _pid(fields.get("ProcessId") or fields.get("SourceProcessId"))
        guid = fields.get("ProcessGuid") or fields.get("SourceProcessGuid") or ""
        description = f"Sysmon {raw.event_id}: {image or pid}"
        target = fields.get("ImageLoaded") or fields.get("TargetImage") or fields.get("TargetFilename") or image
        user = fields.get("User") or fields.get("SourceUser") or ""
        command = ""
        parent_image = fields.get("SourceImage") or ""
        parent_guid = fields.get("SourceProcessGuid") or ""
        ppid = _pid(fields.get("SourceProcessId")) if raw.event_id != "7" else ""
        hashes = fields.get("Hashes") or ""
        extra = {
            "process_guid": guid,
            "pid": pid,
            "target_image": fields.get("TargetImage") or "",
            "image_loaded": fields.get("ImageLoaded") or "",
            "granted_access": fields.get("GrantedAccess") or "",
            "start_address": fields.get("StartAddress") or "",
        }
    else:
        return None

    stamp = None
    if raw.timestamp_utc_iso:
        try:
            stamp = parse_timestamp(raw.timestamp_utc_iso).utc
        except Exception:
            stamp = None

    timeline = TimelineEvent(
        event_id=f"TL-{uuid4().hex[:12]}",
        case_id=case_id,
        timestamp_original=raw.timestamp_original,
        timestamp_utc=stamp,
        timestamp_precision="microsecond" if stamp else "unknown",
        timezone_status=raw.timezone_status,  # type: ignore[arg-type]
        source="sysmon" if is_sysmon or raw.event_id in enabled_sysmon_ids else "windows_security",
        artifact_type="windows_evtx",
        event_type=event_type,
        action=event_type,
        description=description,
        user=user or None,
        actor=user or None,
        hostname=raw.computer or None,
        host=raw.computer or None,
        target=target or None,
        source_path=raw.source_path,
        evidence_hash=raw.evidence_hash,
        confidence="high",
        warnings=warnings,
        tags=["endpoint", f"event_id:{raw.event_id}"],
        evidence_refs=[
            EvidenceRef(
                evidence_id=f"EV-{raw.evidence_hash[:12]}",
                source_path=raw.source_path,
                sha256=raw.evidence_hash,
                parser="patient_zero.sysmon_events",
                record_locator=raw.record_locator,
            )
        ],
        details={
            "event_id": raw.event_id,
            "provider": raw.provider,
            "record_id": raw.record_id,
            "channel": raw.channel,
            **extra,
            **{f"field:{key}": value for key, value in fields.items() if value},
        },
        artifact_metadata={
            "event_id": raw.event_id,
            "provider": raw.provider,
            "record_id": raw.record_id,
            **extra,
        },
    )

    return StructuredEndpointEvent(
        timeline_event=timeline,
        sysmon_id=raw.event_id,
        process_guid=extra.get("process_guid", ""),
        process_id=extra.get("pid", ""),
        parent_process_guid=extra.get("parent_process_guid", ""),
        parent_process_id=extra.get("ppid", ""),
        image=image,
        parent_image=parent_image,
        command_line=command,
        user=user,
        hashes=hashes,
        destination_ip=extra.get("destination_ip", ""),
        destination_port=extra.get("destination_port", ""),
        query_name=extra.get("query_name", ""),
        target_filename=extra.get("target_filename", ""),
        target_object=extra.get("target_object", ""),
        raw_fields=fields,
    )


def _pid(value: str | None) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        if text.lower().startswith("0x"):
            return str(int(text, 16))
        if text.isdigit():
            return str(int(text))
    except ValueError:
        return text
    return text


def _sha256_from_hashes(hashes: str) -> str:
    for part in hashes.split(","):
        name, sep, value = part.partition("=")
        if sep and name.strip().upper() == "SHA256":
            return value.strip()
    return ""
