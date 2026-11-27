"""Ingest heterogeneous evidence files into raw timeline events.

Supported inputs for this foundation release:

* Patient Zero browser / download / shortcut parsers
* Laboratory execution JSON used by the existing ``pz`` suite
  (``{"records": [...]}`` with timestamp/action/image)

EVTX and additional sources can be added later without changing the normalizer
or correlation interfaces.
"""

from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

from common.evidence import open_evidence_readonly
from common.timeline_schema import EvidenceRef, TimelineEvent
from common.timestamps import parse_utc
from modules.patient_zero.browser_parser import parse_browser_history
from modules.patient_zero.download_parser import parse_downloads
from modules.patient_zero.lnk_parser import parse_lnk


class IngestionError(ValueError):
    """Raised when an evidence file cannot be ingested safely."""


def ingest_path(path: Path | str, *, case_id: str = "") -> list[TimelineEvent]:
    """Dispatch a single evidence path to the appropriate read-only parser."""

    handle = open_evidence_readonly(path)
    name = handle.path.name.lower()
    suffix = handle.path.suffix.lower()

    if suffix == ".lnk":
        return parse_lnk(handle.path, case_id=case_id)
    if suffix == ".json":
        payload = json.loads(handle.path.read_text(encoding="utf-8-sig"))
        if isinstance(payload, dict) and "visits" in payload:
            return parse_browser_history(handle.path, case_id=case_id)
        if isinstance(payload, dict) and "downloads" in payload:
            return parse_downloads(handle.path, case_id=case_id)
        if isinstance(payload, dict) and "records" in payload:
            return _parse_execution_json(handle.path, payload, case_id=case_id)
        raise IngestionError(f"Unrecognized JSON evidence shape: {handle.path.name}")
    if "history" in name or suffix == "":
        # Chromium History databases often have no suffix.
        try:
            return parse_browser_history(handle.path, case_id=case_id)
        except Exception:
            return parse_downloads(handle.path, case_id=case_id)
    raise IngestionError(f"No ingestion parser for {handle.path.name}")


def ingest_many(paths: list[Path], *, case_id: str = "") -> list[TimelineEvent]:
    """Ingest many evidence files and concatenate their events."""

    events: list[TimelineEvent] = []
    for path in paths:
        events.extend(ingest_path(path, case_id=case_id))
    return events


def _parse_execution_json(
    path: Path,
    payload: dict[str, object],
    *,
    case_id: str,
) -> list[TimelineEvent]:
    records = payload.get("records")
    if not isinstance(records, list):
        raise IngestionError(f"{path.name} records must be a list.")
    default_host = str(payload.get("host") or "")
    handle = open_evidence_readonly(path)
    events: list[TimelineEvent] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise IngestionError(f"{path.name} record {index} is not an object.")
        timestamp = record.get("timestamp")
        action = record.get("action")
        image = record.get("image")
        if not isinstance(timestamp, str) or not isinstance(action, str) or not isinstance(image, str):
            raise IngestionError(f"{path.name} record {index} needs timestamp, action, image.")
        details = {
            key: str(record.get(key) or "")
            for key in (
                "sha256",
                "pid",
                "ppid",
                "parent_image",
                "command_line",
                "email_from",
                "email_subject",
                "url",
                "attachment_name",
                "stage",
            )
        }
        events.append(
            TimelineEvent(
                event_id=f"TL-{uuid4().hex[:12]}",
                case_id=case_id,
                timestamp_utc=parse_utc(timestamp),
                source="execution_json",
                host=str(record.get("host") or default_host) or None,
                actor=str(record.get("user") or "") or None,
                action=action,
                target=image,
                evidence_refs=[
                    EvidenceRef(
                        evidence_id=f"EV-{handle.sha256[:12]}",
                        source_path=str(handle.path),
                        sha256=handle.sha256,
                        parser="timeline_constructor.ingestion",
                        record_locator=f"record:{index}",
                    )
                ],
                details=details,
            )
        )
    return events
