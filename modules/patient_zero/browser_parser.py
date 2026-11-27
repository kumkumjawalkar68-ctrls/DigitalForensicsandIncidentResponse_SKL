"""Read-only browser history parser for initial-access reconstruction.

Supports laboratory JSON exports shaped as::

    {"visits": [{"url": "...", "title": "...", "visit_time_utc": "...", "user": "..."}]}

Chrome/Chromium SQLite ``History`` files may also be opened read-only when the
standard ``urls`` / ``visits`` tables are present. The browser binary is never
launched and downloaded payloads are never executed.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from uuid import uuid4

from common.evidence import EvidenceHandle, open_evidence_readonly
from common.timeline_schema import EvidenceRef, TimelineEvent
from common.timestamps import parse_utc


class BrowserParseError(ValueError):
    """Raised when a browser history artifact cannot be parsed safely."""


def parse_browser_history(path: Path | str, *, case_id: str = "") -> list[TimelineEvent]:
    """Parse browser visit records into timeline events.

    Args:
        path: JSON export or Chromium History SQLite database.
        case_id: Optional case identifier stored on each event.

    Returns:
        Normalized ``url_visited`` timeline events.
    """

    handle = open_evidence_readonly(path)
    suffix = handle.path.suffix.lower()
    if suffix == ".json":
        return _parse_json_visits(handle, case_id=case_id)
    return _parse_chromium_history(handle, case_id=case_id)


def _ref(handle: EvidenceHandle, locator: str) -> EvidenceRef:
    return EvidenceRef(
        evidence_id=f"EV-{handle.sha256[:12]}",
        source_path=str(handle.path),
        sha256=handle.sha256,
        parser="patient_zero.browser_parser",
        record_locator=locator,
    )


def _parse_json_visits(handle: EvidenceHandle, *, case_id: str) -> list[TimelineEvent]:
    try:
        payload = json.loads(handle.path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise BrowserParseError(f"{handle.path.name} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("visits"), list):
        raise BrowserParseError(f"{handle.path.name} must contain a visits list.")

    events: list[TimelineEvent] = []
    for index, row in enumerate(payload["visits"]):
        if not isinstance(row, dict):
            raise BrowserParseError(f"Visit {index} is not an object.")
        url = str(row.get("url") or "").strip()
        stamp = str(row.get("visit_time_utc") or "").strip()
        if not url or not stamp:
            raise BrowserParseError(f"Visit {index} requires url and visit_time_utc.")
        events.append(
            TimelineEvent(
                event_id=f"TL-{uuid4().hex[:12]}",
                case_id=case_id,
                timestamp_utc=parse_utc(stamp),
                source="browser_history",
                host=str(row.get("host") or "") or None,
                actor=str(row.get("user") or "") or None,
                action="url_visited",
                target=url,
                evidence_refs=[_ref(handle, f"visit:{index}")],
                details={
                    "title": str(row.get("title") or ""),
                    "url": url,
                    "transition": str(row.get("transition") or ""),
                },
            )
        )
    return events


def _parse_chromium_history(handle: EvidenceHandle, *, case_id: str) -> list[TimelineEvent]:
    """Read Chromium History using a URI that requests read-only mode."""

    uri = f"file:{handle.path}?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=30)
    except sqlite3.Error as exc:
        raise BrowserParseError(f"Could not open browser history read-only: {exc}") from exc

    events: list[TimelineEvent] = []
    try:
        connection.row_factory = sqlite3.Row
        try:
            rows = connection.execute(
                """
                SELECT urls.url AS url,
                       urls.title AS title,
                       visits.visit_time AS visit_time
                FROM visits
                JOIN urls ON visits.url = urls.id
                ORDER BY visits.visit_time
                """
            ).fetchall()
        except sqlite3.Error as exc:
            raise BrowserParseError(
                f"{handle.path.name} is not a supported Chromium History database: {exc}"
            ) from exc

        from common.timestamps import chromium_to_utc

        for index, row in enumerate(rows):
            stamp = chromium_to_utc(int(row["visit_time"]))
            url = str(row["url"] or "")
            events.append(
                TimelineEvent(
                    event_id=f"TL-{uuid4().hex[:12]}",
                    case_id=case_id,
                    timestamp_original=str(row["visit_time"]),
                    timestamp_utc=stamp,
                    timestamp_precision="microsecond",
                    timezone_status="known",
                    source="browser_history",
                    artifact_type="chromium_history",
                    action="url_visited",
                    event_type="url_visited",
                    target=url,
                    source_path=str(handle.path),
                    evidence_hash=handle.sha256,
                    evidence_refs=[_ref(handle, f"visit:{index}")],
                    details={"title": str(row["title"] or ""), "url": url},
                )
            )
    finally:
        connection.close()
    return events
