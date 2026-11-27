"""Read Windows shortcut metadata. The shortcut target is never opened."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from pz.core.ids import new_id
from pz.core.timestamps import ensure_utc, parse_utc
from pz.core.values import clip
from pz.errors import ParseError
from pz.models.schemas import EvidenceItem, TimelineEvent
from pz.parsers.common import evidence_ref
from pz.safety import redact_text


def parse_lnk_file(path: Path, item: EvidenceItem) -> list[TimelineEvent]:
    """Parse one .lnk file in binary mode and stop there.

    The target path is stored as text. This function does not open that path.
    """

    if path.is_symlink():
        raise ParseError(f"Refusing to follow symlink: {path}")
    try:
        import LnkParse3
    except ImportError as exc:
        raise ParseError("LnkParse3 is not installed.") from exc

    try:
        with path.open("rb") as handle:
            parsed = LnkParse3.lnk_file(handle)
            info = parsed.get_json() if hasattr(parsed, "get_json") else {}
    except Exception as exc:
        raise ParseError(f"Could not read shortcut {path.name}: {exc}") from exc

    if not isinstance(info, dict):
        raise ParseError(f"Shortcut parser returned an unexpected result for {path.name}.")
    return events_from_lnk_info(info, item)


def events_from_lnk_info(info: dict[str, object], item: EvidenceItem) -> list[TimelineEvent]:
    """Build timeline events from an already-parsed shortcut dictionary."""

    header = info.get("header") if isinstance(info.get("header"), dict) else {}
    stamp = _header_time(header)
    if stamp is None:
        raise ParseError("Shortcut has no creation, access, or write time.")

    target = _target(info)
    arguments = ""
    string_data = info.get("string_data") if isinstance(info.get("string_data"), dict) else {}
    if isinstance(string_data, dict):
        arguments = str(string_data.get("command_line_arguments") or "")

    return [
        TimelineEvent(
            event_id=new_id("TL"),
            case_id=item.case_id,
            timestamp_utc=_coerce_time(stamp),
            source="lnk",
            host=None,
            actor=None,
            action="shortcut_opened",
            target=target or None,
            evidence_refs=[evidence_ref(item, "lnk", "shortcut")],
            details={
                "sha256": "",
                "pid": "",
                "ppid": "",
                "parent_image": "",
                "command_line": redact_text(clip(arguments)),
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
    if isinstance(value, datetime):
        return ensure_utc(value)
    return parse_utc(str(value))
