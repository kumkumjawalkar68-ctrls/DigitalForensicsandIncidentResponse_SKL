"""Read a synthetic execution log. This is lab data, not a Windows binary."""

from __future__ import annotations

import json
from pathlib import Path

from pz.core.timestamps import parse_utc
from pz.core.values import clip, normalize_pid
from pz.errors import ParseError
from pz.models.schemas import EvidenceItem, TimelineEvent
from pz.parsers.common import evidence_ref
from pz.safety import redact_text


def parse_execution_json(path: Path, item: EvidenceItem) -> list[TimelineEvent]:
    if path.is_symlink():
        raise ParseError(f"Refusing to follow symlink: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path.name} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("records"), list):
        raise ParseError(f"{path.name} must be an object with a records list.")

    default_host = str(payload.get("host") or "")
    events: list[TimelineEvent] = []
    for index, record in enumerate(payload["records"]):
        if not isinstance(record, dict):
            raise ParseError(f"{path.name} record {index} is not an object.")
        try:
            events.append(_event_from_record(record, item, index, default_host))
        except (KeyError, TypeError, ValueError) as exc:
            raise ParseError(f"{path.name} record {index}: {exc}") from exc
    return events


def _event_from_record(
    record: dict[str, object],
    item: EvidenceItem,
    index: int,
    default_host: str,
) -> TimelineEvent:
    from pz.core.ids import new_id

    timestamp = record.get("timestamp")
    action = record.get("action")
    image = record.get("image")
    if not isinstance(timestamp, str) or not isinstance(action, str) or not isinstance(image, str):
        raise ValueError("timestamp, action, and image are required strings.")

    host = str(record.get("host") or default_host) or None
    user = str(record.get("user") or "") or None
    command = redact_text(clip(record.get("command_line")))
    details = {
        "sha256": str(record.get("sha256") or ""),
        "pid": normalize_pid(record.get("pid")),
        "ppid": normalize_pid(record.get("ppid")),
        "parent_image": str(record.get("parent_image") or ""),
        "command_line": command,
    }
    return TimelineEvent(
        event_id=new_id("TL"),
        case_id=item.case_id,
        timestamp_utc=parse_utc(timestamp),
        source="execution_json",
        host=host,
        actor=user,
        action=action,
        target=image,
        evidence_refs=[evidence_ref(item, "execution_json", f"record:{index}")],
        details=details,
    )
