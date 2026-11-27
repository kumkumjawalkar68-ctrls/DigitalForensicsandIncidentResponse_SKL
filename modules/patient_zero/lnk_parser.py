"""Read-only Windows shortcut (.lnk) parser.

The shortcut binary is opened for reading with LnkParse3. The target path and
arguments are stored as text metadata only. The target program is never
launched.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from uuid import uuid4

from common.evidence import EvidenceHandle, open_evidence_readonly
from common.timeline_schema import EvidenceRef, TimelineEvent
from common.timestamps import ensure_utc, parse_utc


class LnkParseError(ValueError):
    """Raised when a shortcut artifact cannot be parsed safely."""


def parse_lnk(path: Path | str, *, case_id: str = "") -> list[TimelineEvent]:
    """Parse one ``.lnk`` file into a ``shortcut_opened`` timeline event.

    Args:
        path: Path to a Windows shortcut evidence file.
        case_id: Optional case identifier.

    Returns:
        A one-element list of timeline events.
    """

    handle = open_evidence_readonly(path)
    try:
        import LnkParse3
    except ImportError as exc:
        raise LnkParseError("LnkParse3 is not installed.") from exc

    try:
        with handle.path.open("rb") as binary:
            parsed = LnkParse3.lnk_file(binary)
            info = parsed.get_json() if hasattr(parsed, "get_json") else {}
    except Exception as exc:  # noqa: BLE001 - library raises varied types
        raise LnkParseError(f"Could not read shortcut {handle.path.name}: {exc}") from exc

    if not isinstance(info, dict):
        raise LnkParseError(f"Unexpected parser result for {handle.path.name}.")
    return events_from_lnk_info(info, handle, case_id=case_id)


def events_from_lnk_info(
    info: dict[str, object],
    handle: EvidenceHandle,
    *,
    case_id: str = "",
) -> list[TimelineEvent]:
    """Build timeline events from an already-parsed shortcut dictionary."""

    header = info.get("header") if isinstance(info.get("header"), dict) else {}
    stamp = _header_time(header if isinstance(header, dict) else {})
    if stamp is None:
        raise LnkParseError("Shortcut has no creation, access, or write time.")

    target = _target(info)
    arguments = ""
    string_data = info.get("string_data") if isinstance(info.get("string_data"), dict) else {}
    if isinstance(string_data, dict):
        arguments = str(string_data.get("command_line_arguments") or "")

    return [
        TimelineEvent(
            event_id=f"TL-{uuid4().hex[:12]}",
            case_id=case_id,
            timestamp_utc=_coerce_time(stamp),
            source="lnk",
            action="shortcut_opened",
            target=target or None,
            evidence_refs=[
                EvidenceRef(
                    evidence_id=f"EV-{handle.sha256[:12]}",
                    source_path=str(handle.path),
                    sha256=handle.sha256,
                    parser="patient_zero.lnk_parser",
                    record_locator="shortcut",
                )
            ],
            details={
                "command_line": arguments[:2000],
                "attachment_name": handle.path.name,
                "sha256": handle.sha256,
            },
        )
    ]


def _header_time(header: dict[str, object]) -> object | None:
    for key in ("accessed_time", "access_time", "creation_time", "modified_time", "write_time"):
        value = header.get(key)
        if value:
            return value
    return None


def _target(info: dict[str, object]) -> str:
    link_info = info.get("link_info") if isinstance(info.get("link_info"), dict) else {}
    string_data = info.get("string_data") if isinstance(info.get("string_data"), dict) else {}
    for candidate in (
        link_info.get("local_base_path") if isinstance(link_info, dict) else None,
        string_data.get("relative_path") if isinstance(string_data, dict) else None,
        info.get("target"),
    ):
        if candidate:
            return str(candidate)
    return ""


def _coerce_time(value: object) -> datetime:
    # Shortcut header times are Windows FILETIME-based and defined in UTC.
    # assume_utc=True records that assumption explicitly rather than inventing a zone.
    if isinstance(value, datetime):
        return ensure_utc(value, assume_utc=True)
    return parse_utc(str(value))
