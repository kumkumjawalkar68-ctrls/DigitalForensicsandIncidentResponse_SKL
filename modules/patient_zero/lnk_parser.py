"""Windows Shortcut (LNK) parser for Patient Zero.

Uses LnkParse3 when installed (verified API: ``LnkParse3.lnk_file(fhandle=...)``
and ``.get_json()``). Runs on macOS/Kali against Windows-origin evidence.
The shortcut target is never launched. If LnkParse3 is unavailable, the module
records file hash and filesystem metadata and warns that internal structures
were not parsed.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from common.evidence import EvidenceHandle, open_evidence_readonly
from common.hashing import EvidenceSafetyError
from common.logging_config import get_logger
from common.timeline_schema import EvidenceRef, TimelineEvent
from common.timestamps import ensure_utc, parse_utc

LOGGER = get_logger("modules.patient_zero.lnk_parser")


class LnkParseError(ValueError):
    """Raised when a shortcut cannot be handled safely."""


def discover_lnk_files(root: Path | str) -> list[Path]:
    """Recursively find ``.lnk`` files under an evidence directory."""

    base = Path(root)
    if base.is_symlink() or not base.is_dir():
        raise EvidenceSafetyError(f"Evidence root must be a real directory: {base}")
    found: list[Path] = []
    for path in sorted(base.rglob("*.lnk")):
        if path.is_symlink() or not path.is_file():
            continue
        found.append(path)
    # Also match uppercase on case-sensitive filesystems.
    for path in sorted(base.rglob("*.LNK")):
        if path.is_symlink() or not path.is_file():
            continue
        if path not in found:
            found.append(path)
    return found


def parse_lnk(path: Path | str, *, case_id: str = "") -> list[TimelineEvent]:
    """Parse one ``.lnk`` file into timeline events (or a metadata-only fallback)."""

    handle = open_evidence_readonly(path)
    try:
        import LnkParse3
    except ImportError:
        LOGGER.warning(
            "LnkParse3 is not installed; recording hash/filesystem metadata only for %s",
            handle.path.name,
        )
        return [_metadata_only_event(handle, case_id=case_id, reason="LnkParse3 not installed")]

    try:
        import warnings

        with handle.path.open("rb") as binary, warnings.catch_warnings():
            warnings.simplefilter("ignore")
            parsed = LnkParse3.lnk_file(fhandle=binary)
            info = parsed.get_json()
    except Exception as exc:  # noqa: BLE001 - library raises varied types
        LOGGER.warning("LnkParse3 failed for %s: %s", handle.path.name, exc)
        return [
            _metadata_only_event(
                handle,
                case_id=case_id,
                reason=f"LnkParse3 could not parse internal structure: {exc}",
            )
        ]

    if not isinstance(info, dict):
        return [
            _metadata_only_event(
                handle,
                case_id=case_id,
                reason="LnkParse3 returned a non-dict result",
            )
        ]
    if not _looks_like_valid_lnk(info):
        return [
            _metadata_only_event(
                handle,
                case_id=case_id,
                reason=(
                    "File does not look like a valid Windows LNK "
                    "(missing Shell Link CLSID / header size 76); "
                    "recorded hash and filesystem metadata only."
                ),
            )
        ]
    return events_from_lnk_info(info, handle, case_id=case_id)


def parse_lnk_directory(root: Path | str, *, case_id: str = "") -> tuple[list[TimelineEvent], list[str]]:
    """Discover and parse all LNK files under ``root``."""

    events: list[TimelineEvent] = []
    warnings: list[str] = []
    for path in discover_lnk_files(root):
        try:
            parsed = parse_lnk(path, case_id=case_id)
            events.extend(parsed)
            for event in parsed:
                warnings.extend(event.warnings)
        except (LnkParseError, EvidenceSafetyError, OSError) as exc:
            message = f"LNK parse skipped for {path}: {exc}"
            warnings.append(message)
            LOGGER.warning(message)
    return events, warnings


def events_from_lnk_info(
    info: dict[str, Any],
    handle: EvidenceHandle,
    *,
    case_id: str = "",
) -> list[TimelineEvent]:
    """Build timeline events from a LnkParse3 ``get_json()`` dictionary."""

    header = info.get("header") if isinstance(info.get("header"), dict) else {}
    link_info = info.get("link_info") if isinstance(info.get("link_info"), dict) else {}
    string_data = info.get("string_data") if isinstance(info.get("string_data"), dict) else {}
    location_info = (
        link_info.get("location_info") if isinstance(link_info.get("location_info"), dict) else {}
    )

    creation = _coerce_optional_time(header.get("creation_time"))
    accessed = _coerce_optional_time(header.get("accessed_time"))
    modified = _coerce_optional_time(header.get("modified_time"))
    stamp = accessed or creation or modified
    warnings: list[str] = []
    timezone_status = "known"
    if stamp is None:
        # Fall back to filesystem mtime for ordering only, with an explicit warning.
        fs_mtime = datetime.fromtimestamp(handle.path.stat().st_mtime, tz=timezone.utc)
        stamp = fs_mtime
        timezone_status = "assumed"
        warnings.append(
            "Shortcut header times unavailable; used filesystem mtime as timestamp_utc "
            "(assumed UTC from local analyser clock conversion)."
        )

    target = _target_path(link_info, string_data, info)
    arguments = str(string_data.get("command_line_arguments") or "")
    working_dir = str(string_data.get("working_directory") or "")
    target_name = Path(target.replace("\\", "/")).name if target else handle.path.name

    metadata = {
        "target_path": target,
        "target_filename": target_name,
        "arguments": arguments[:2000],
        "working_directory": working_dir,
        "creation_time": creation.isoformat() if creation else "",
        "access_time": accessed.isoformat() if accessed else "",
        "modification_time": modified.isoformat() if modified else "",
        "volume_label": str(location_info.get("volume_label") or ""),
        "drive_type": str(location_info.get("drive_type") or ""),
        "drive_serial_number": str(location_info.get("drive_serial_number") or ""),
        "location": str(link_info.get("location") or ""),
        "network_share": _network_share(location_info),
        "lnk_sha256": handle.sha256,
        "parsed_with": "LnkParse3",
    }

    return [
        TimelineEvent(
            event_id=f"TL-{uuid4().hex[:12]}",
            case_id=case_id,
            timestamp_original=metadata["access_time"]
            or metadata["creation_time"]
            or metadata["modification_time"]
            or stamp.isoformat(),
            timestamp_utc=stamp,
            timestamp_precision="second",
            timezone_status=timezone_status,  # type: ignore[arg-type]
            source="lnk",
            artifact_type="windows_lnk",
            event_type="shortcut_opened",
            action="shortcut_opened",
            description=f"Windows shortcut references {target or target_name}",
            target=target or None,
            source_path=str(handle.path),
            evidence_hash=handle.sha256,
            evidence_refs=[
                EvidenceRef(
                    evidence_id=f"EV-{handle.sha256[:12]}",
                    source_path=str(handle.path),
                    sha256=handle.sha256,
                    parser="patient_zero.lnk_parser",
                    record_locator="shortcut",
                )
            ],
            confidence="high",
            warnings=warnings,
            tags=["lnk", "windows_artifact"],
            details={
                "command_line": arguments[:2000],
                "attachment_name": handle.path.name,
                "sha256": handle.sha256,
                **metadata,
            },
            artifact_metadata=metadata,
        )
    ]


def _metadata_only_event(
    handle: EvidenceHandle,
    *,
    case_id: str,
    reason: str,
) -> TimelineEvent:
    stat = handle.path.stat()
    mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
    return TimelineEvent(
        event_id=f"TL-{uuid4().hex[:12]}",
        case_id=case_id,
        timestamp_original=mtime.isoformat(),
        timestamp_utc=mtime,
        timestamp_precision="second",
        timezone_status="assumed",
        source="lnk",
        artifact_type="windows_lnk_unparsed",
        event_type="shortcut_metadata_only",
        action="shortcut_metadata_only",
        description=(
            f"LNK file {handle.path.name} recorded by hash/filesystem metadata only; "
            "internal structure not parsed."
        ),
        target=str(handle.path),
        source_path=str(handle.path),
        evidence_hash=handle.sha256,
        evidence_refs=[
            EvidenceRef(
                evidence_id=f"EV-{handle.sha256[:12]}",
                source_path=str(handle.path),
                sha256=handle.sha256,
                parser="patient_zero.lnk_parser",
                record_locator="metadata_only",
            )
        ],
        confidence="low",
        warnings=[
            reason,
            "Internal LNK structure was not parsed.",
            "Filesystem mtime used for ordering only.",
        ],
        tags=["lnk", "unparsed"],
        details={
            "sha256": handle.sha256,
            "size_bytes": str(handle.size_bytes),
            "mtime_utc": mtime.isoformat(),
            "mode": oct(stat.st_mode),
            "attachment_name": handle.path.name,
        },
        artifact_metadata={
            "sha256": handle.sha256,
            "size_bytes": str(handle.size_bytes),
            "parsed_with": "none",
        },
    )


def _target_path(link_info: dict[str, Any], string_data: dict[str, Any], info: dict[str, Any]) -> str:
    for candidate in (
        link_info.get("local_base_path_unicode"),
        link_info.get("local_base_path"),
        string_data.get("relative_path"),
        info.get("target"),
    ):
        if candidate:
            return str(candidate)
    return ""


def _network_share(location_info: dict[str, Any]) -> str:
    for key in (
        "common_network_relative_link",
        "net_name",
        "device_name",
        "network_share",
    ):
        value = location_info.get(key)
        if value:
            return str(value)
    return ""


def _looks_like_valid_lnk(info: dict[str, Any]) -> bool:
    """Validate LnkParse3 output against the Shell Link CLSID / header size."""

    header = info.get("header") if isinstance(info.get("header"), dict) else {}
    guid = str(header.get("guid") or "").casefold()
    if "00021401-0000-0000-c000-000000000046" in guid:
        return True
    header_size = header.get("header_size")
    try:
        if int(header_size) == 76:
            return True
    except (TypeError, ValueError):
        pass
    return False


def _coerce_optional_time(value: object) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        # LNK header times are FILETIME-based UTC when tzinfo is absent.
        return ensure_utc(value, assume_utc=True)
    try:
        return parse_utc(str(value))
    except Exception:
        try:
            return ensure_utc(datetime.fromisoformat(str(value)), assume_utc=True)
        except Exception:
            return None
