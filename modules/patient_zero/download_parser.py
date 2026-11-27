"""Read-only download history parser for phishing / dropper reconstruction.

Supports laboratory JSON exports shaped as::

    {"downloads": [{"target_path": "...", "url": "...", "start_time_utc": "...",
                    "sha256": "...", "user": "..."}]}

Chromium ``History`` download tables may also be opened read-only. The
downloaded file path is recorded as text only and is never executed.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from uuid import uuid4

from common.evidence import EvidenceHandle, open_evidence_readonly
from common.timeline_schema import EvidenceRef, TimelineEvent
from common.timestamps import parse_utc


class DownloadParseError(ValueError):
    """Raised when a download history artifact cannot be parsed safely."""


def parse_downloads(path: Path | str, *, case_id: str = "") -> list[TimelineEvent]:
    """Parse download records into timeline events.

    Args:
        path: JSON export or Chromium History SQLite database.
        case_id: Optional case identifier stored on each event.

    Returns:
        Normalized ``file_downloaded`` timeline events.
    """

    handle = open_evidence_readonly(path)
    if handle.path.suffix.lower() == ".json":
        return _parse_json_downloads(handle, case_id=case_id)
    return _parse_chromium_downloads(handle, case_id=case_id)


def _ref(handle: EvidenceHandle, locator: str) -> EvidenceRef:
    return EvidenceRef(
        evidence_id=f"EV-{handle.sha256[:12]}",
        source_path=str(handle.path),
        sha256=handle.sha256,
        parser="patient_zero.download_parser",
        record_locator=locator,
    )


def _parse_json_downloads(handle: EvidenceHandle, *, case_id: str) -> list[TimelineEvent]:
    try:
        payload = json.loads(handle.path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise DownloadParseError(f"{handle.path.name} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("downloads"), list):
        raise DownloadParseError(f"{handle.path.name} must contain a downloads list.")

    events: list[TimelineEvent] = []
    for index, row in enumerate(payload["downloads"]):
        if not isinstance(row, dict):
            raise DownloadParseError(f"Download {index} is not an object.")
        target = str(row.get("target_path") or row.get("path") or "").strip()
        stamp = str(row.get("start_time_utc") or row.get("timestamp") or "").strip()
        if not target or not stamp:
            raise DownloadParseError(
                f"Download {index} requires target_path and start_time_utc."
            )
        events.append(
            TimelineEvent(
                event_id=f"TL-{uuid4().hex[:12]}",
                case_id=case_id,
                timestamp_utc=parse_utc(stamp),
                source="download_history",
                host=str(row.get("host") or "") or None,
                actor=str(row.get("user") or "") or None,
                action="file_downloaded",
                target=target,
                evidence_refs=[_ref(handle, f"download:{index}")],
                details={
                    "url": str(row.get("url") or ""),
                    "attachment_name": Path(target.replace("\\", "/")).name,
                    "sha256": str(row.get("sha256") or ""),
                    "mime_type": str(row.get("mime_type") or ""),
                },
            )
        )
    return events


def _parse_chromium_downloads(handle: EvidenceHandle, *, case_id: str) -> list[TimelineEvent]:
    uri = f"file:{handle.path}?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=30)
    except sqlite3.Error as exc:
        raise DownloadParseError(f"Could not open download history read-only: {exc}") from exc

    events: list[TimelineEvent] = []
    try:
        connection.row_factory = sqlite3.Row
        try:
            rows = connection.execute(
                """
                SELECT target_path, tab_url, start_time, mime_type
                FROM downloads
                ORDER BY start_time
                """
            ).fetchall()
        except sqlite3.Error as exc:
            raise DownloadParseError(
                f"{handle.path.name} has no supported downloads table: {exc}"
            ) from exc

        from common.timestamps import chromium_to_utc

        for index, row in enumerate(rows):
            target = str(row["target_path"] or "")
            raw_ticks = int(row["start_time"] or 0)
            stamp = chromium_to_utc(raw_ticks)
            events.append(
                TimelineEvent(
                    event_id=f"TL-{uuid4().hex[:12]}",
                    case_id=case_id,
                    timestamp_original=str(raw_ticks),
                    timestamp_utc=stamp,
                    timestamp_precision="microsecond",
                    timezone_status="known",
                    source="download_history",
                    artifact_type="chromium_downloads",
                    action="file_downloaded",
                    event_type="file_downloaded",
                    target=target,
                    source_path=str(handle.path),
                    evidence_hash=handle.sha256,
                    evidence_refs=[_ref(handle, f"download:{index}")],
                    details={
                        "url": str(row["tab_url"] or ""),
                        "attachment_name": Path(target.replace("\\", "/")).name,
                        "mime_type": str(row["mime_type"] or ""),
                        "sha256": "",
                    },
                )
            )
    finally:
        connection.close()
    return events
