"""Chromium download history parser for Patient Zero.

Extracts download records and URL chains from Chrome/Edge History databases.
Downloaded payloads are never executed. Suspicious-download flags are
explainable heuristics for analyst review, not malware verdicts.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from uuid import uuid4

from common.evidence import open_evidence_readonly
from common.hashing import EvidenceSafetyError
from common.logging_config import get_logger
from common.timeline_schema import EvidenceRef, TimelineEvent
from common.timestamps import chromium_to_utc, parse_utc
from modules.patient_zero.browser_parser import _infer_browser, _infer_profile, discover_history_databases
from modules.patient_zero.sqlite_utils import open_chromium_sqlite, table_columns, table_exists

LOGGER = get_logger("modules.patient_zero.download_parser")

_SUSPICIOUS_EXTENSIONS = {
    ".exe",
    ".dll",
    ".scr",
    ".js",
    ".jse",
    ".vbs",
    ".vbe",
    ".ps1",
    ".bat",
    ".cmd",
    ".hta",
    ".lnk",
    ".iso",
    ".img",
    ".jar",
    ".msi",
}


class DownloadParseError(ValueError):
    """Raised when a download history artifact cannot be parsed safely."""


def parse_downloads(path: Path | str, *, case_id: str = "") -> list[TimelineEvent]:
    """Parse download records from JSON or a Chromium History SQLite database."""

    target = Path(path)
    if target.suffix.lower() == ".json":
        return _parse_json_downloads(target, case_id=case_id)
    return _parse_sqlite_downloads(target, case_id=case_id)


def parse_downloads_directory(
    root: Path | str,
    *,
    case_id: str = "",
) -> tuple[list[TimelineEvent], list[str]]:
    """Discover History DBs under ``root`` and extract download events."""

    events: list[TimelineEvent] = []
    warnings: list[str] = []
    candidates: list[Path] = []
    # Chromium History DBs may contain a downloads table.
    for path in discover_history_databases(root):
        if path.suffix.lower() == ".json":
            continue
        candidates.append(path)
    # Explicit laboratory downloads JSON exports only.
    base = Path(root)
    for path in sorted(base.rglob("*.json")):
        if path.is_symlink() or not path.is_file():
            continue
        if "download" in path.name.casefold():
            candidates.append(path)

    for path in candidates:
        try:
            parsed = parse_downloads(path, case_id=case_id)
            if parsed:
                events.extend(parsed)
        except (DownloadParseError, EvidenceSafetyError, OSError, sqlite3.Error) as exc:
            # History DBs without downloads tables are common; keep as warning.
            message = f"Download parse skipped for {path}: {exc}"
            warnings.append(message)
            LOGGER.warning(message)
    return events, warnings


def correlate_downloads_with_visits(
    downloads: list[TimelineEvent],
    visits: list[TimelineEvent],
) -> list[TimelineEvent]:
    """Annotate download events with matching visit URLs when evidence exists.

    Does not invent attribution. Adds metadata/tags only when a visit URL equals
    the download URL (case-insensitive).
    """

    visit_by_url = {
        (event.details.get("url") or event.target or "").casefold(): event
        for event in visits
        if (event.details.get("url") or event.target)
    }
    enriched: list[TimelineEvent] = []
    for download in downloads:
        url = (download.details.get("url") or "").casefold()
        visit = visit_by_url.get(url)
        if visit is None:
            enriched.append(download)
            continue
        metadata = dict(download.artifact_metadata)
        metadata["correlated_visit_event_id"] = visit.event_id
        metadata["correlated_visit_time_utc"] = (
            visit.timestamp_utc.isoformat() if visit.timestamp_utc else ""
        )
        details = dict(download.details)
        details.update(metadata)
        warnings = list(download.warnings)
        warnings.append(
            "Download URL matches a browser visit URL in the imported evidence; "
            "sequence requires analyst validation."
        )
        enriched.append(
            download.model_copy(
                update={
                    "artifact_metadata": metadata,
                    "details": details,
                    "warnings": warnings,
                    "tags": list(dict.fromkeys([*download.tags, "correlated_with_visit"])),
                }
            )
        )
    return enriched


def _ref(path: Path, sha256: str, locator: str) -> EvidenceRef:
    return EvidenceRef(
        evidence_id=f"EV-{sha256[:12]}",
        source_path=str(path),
        sha256=sha256,
        parser="patient_zero.download_parser",
        record_locator=locator,
    )


def _parse_json_downloads(path: Path, *, case_id: str) -> list[TimelineEvent]:
    handle = open_evidence_readonly(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise DownloadParseError(f"{path.name} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("downloads"), list):
        raise DownloadParseError(f"{path.name} must contain a downloads list.")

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
        url = str(row.get("url") or "")
        flags = _suspicion_flags(target, url, str(row.get("mime_type") or ""))
        utc = parse_utc(stamp)
        events.append(
            TimelineEvent(
                event_id=f"TL-{uuid4().hex[:12]}",
                case_id=case_id,
                timestamp_original=stamp,
                timestamp_utc=utc,
                timestamp_precision="second",
                timezone_status="known",
                source="download_history",
                artifact_type="downloads_json",
                event_type="file_downloaded",
                action="file_downloaded",
                description=f"File downloaded to {target}",
                user=str(row.get("user") or "") or None,
                actor=str(row.get("user") or "") or None,
                hostname=str(row.get("host") or "") or None,
                host=str(row.get("host") or "") or None,
                target=target,
                source_path=str(handle.path),
                evidence_hash=handle.sha256,
                evidence_refs=[_ref(handle.path, handle.sha256, f"download:{index}")],
                confidence="medium",
                warnings=flags,
                tags=["download", *([f"suspicious:{flag}" for flag in flags] if flags else [])],
                details={
                    "url": url,
                    "referrer": str(row.get("referrer") or ""),
                    "attachment_name": Path(target.replace("\\", "/")).name,
                    "original_filename": str(row.get("original_filename") or Path(target.replace("\\", "/")).name),
                    "sha256": str(row.get("sha256") or ""),
                    "mime_type": str(row.get("mime_type") or ""),
                    "received_bytes": str(row.get("received_bytes") or ""),
                    "total_bytes": str(row.get("total_bytes") or ""),
                    "state": str(row.get("state") or ""),
                    "end_time_utc": str(row.get("end_time_utc") or ""),
                },
                artifact_metadata={
                    "url": url,
                    "referrer": str(row.get("referrer") or ""),
                    "attachment_name": Path(target.replace("\\", "/")).name,
                    "mime_type": str(row.get("mime_type") or ""),
                },
            )
        )
    return events


def _parse_sqlite_downloads(path: Path, *, case_id: str) -> list[TimelineEvent]:
    profile = _infer_profile(path)
    browser = _infer_browser(path)
    events: list[TimelineEvent] = []

    try:
        with open_chromium_sqlite(path) as (connection, meta):
            if not table_exists(connection, "downloads"):
                raise DownloadParseError(f"{path.name} has no downloads table.")

            cols = table_columns(connection, "downloads")
            wanted = [
                "id",
                "guid",
                "current_path",
                "target_path",
                "start_time",
                "end_time",
                "received_bytes",
                "total_bytes",
                "state",
                "danger_type",
                "interrupt_reason",
                "hash",
                "opened",
                "referrer",
                "site_url",
                "tab_url",
                "tab_referrer_url",
                "last_modified",
                "mime_type",
                "original_mime_type",
            ]
            select = [name for name in wanted if name in cols]
            if "id" not in select:
                raise DownloadParseError(f"{path.name} downloads table lacks id.")
            if "start_time" not in select:
                raise DownloadParseError(f"{path.name} downloads table lacks start_time.")

            try:
                rows = connection.execute(
                    f"SELECT {', '.join(select)} FROM downloads ORDER BY start_time"
                ).fetchall()
            except sqlite3.Error as exc:
                raise DownloadParseError(f"Could not read downloads from {path.name}: {exc}") from exc

            url_chains = _load_url_chains(connection) if table_exists(connection, "downloads_url_chains") else {}

            if not rows:
                raise DownloadParseError(f"{path.name} downloads table is empty.")

            for row in rows:
                download_id = int(row["id"])
                target = str(row["target_path"] or row["current_path"] or "") if "target_path" in cols or "current_path" in cols else ""
                if not target and "current_path" in cols:
                    target = str(row["current_path"] or "")
                start_raw = int(row["start_time"] or 0)
                if not start_raw:
                    continue
                end_raw = int(row["end_time"] or 0) if "end_time" in cols and row["end_time"] is not None else 0
                url = ""
                if download_id in url_chains and url_chains[download_id]:
                    url = url_chains[download_id][-1]
                if not url and "tab_url" in cols:
                    url = str(row["tab_url"] or "")
                if not url and "site_url" in cols:
                    url = str(row["site_url"] or "")
                referrer = ""
                if "tab_referrer_url" in cols:
                    referrer = str(row["tab_referrer_url"] or "")
                if not referrer and "referrer" in cols:
                    referrer = str(row["referrer"] or "")
                mime_type = str(row["mime_type"] or "") if "mime_type" in cols else ""
                original_name = Path(target.replace("\\", "/")).name
                flags = _suspicion_flags(target, url, mime_type)
                warnings = list(meta.warnings) + flags
                if flags:
                    warnings.append(
                        "Suspicious-download heuristic matched; this is not a "
                        "determination that the file is malicious."
                    )

                events.append(
                    TimelineEvent(
                        event_id=f"TL-{uuid4().hex[:12]}",
                        case_id=case_id,
                        timestamp_original=str(start_raw),
                        timestamp_utc=chromium_to_utc(start_raw),
                        timestamp_precision="microsecond",
                        timezone_status="known",
                        source="download_history",
                        artifact_type="chromium_downloads",
                        event_type="file_downloaded",
                        action="file_downloaded",
                        description=f"{browser} download to {target}" if target else f"{browser} download",
                        target=target or None,
                        source_path=str(meta.original_path),
                        evidence_hash=meta.sha256,
                        evidence_refs=[_ref(meta.original_path, meta.sha256, f"downloads:{download_id}")],
                        confidence="medium",
                        warnings=warnings,
                        tags=["download", browser, *[f"suspicious:{item}" for item in flags]],
                        details={
                            "url": url,
                            "referrer": referrer,
                            "attachment_name": original_name,
                            "original_filename": original_name,
                            "mime_type": mime_type,
                            "received_bytes": str(row["received_bytes"]) if "received_bytes" in cols and row["received_bytes"] is not None else "",
                            "total_bytes": str(row["total_bytes"]) if "total_bytes" in cols and row["total_bytes"] is not None else "",
                            "state": str(row["state"]) if "state" in cols and row["state"] is not None else "",
                            "end_time_chromium": str(end_raw or ""),
                            "end_time_utc": chromium_to_utc(end_raw).isoformat() if end_raw else "",
                            "browser": browser,
                            "profile": profile,
                            "url_chain": " | ".join(url_chains.get(download_id, [])),
                            "danger_type": str(row["danger_type"]) if "danger_type" in cols and row["danger_type"] is not None else "",
                        },
                        artifact_metadata={
                            "url": url,
                            "referrer": referrer,
                            "attachment_name": original_name,
                            "mime_type": mime_type,
                            "browser": browser,
                            "profile": profile,
                        },
                    )
                )
    except EvidenceSafetyError:
        raise
    except DownloadParseError:
        raise
    except sqlite3.DatabaseError as exc:
        raise DownloadParseError(f"Corrupt or unsupported SQLite database {path.name}: {exc}") from exc
    except sqlite3.Error as exc:
        raise DownloadParseError(f"Could not open download history {path.name}: {exc}") from exc

    if not events:
        raise DownloadParseError(f"No download events extracted from {path.name}.")
    return events


def _load_url_chains(connection: sqlite3.Connection) -> dict[int, list[str]]:
    cols = table_columns(connection, "downloads_url_chains")
    if not {"id", "url"}.issubset(cols):
        return {}
    order_col = "chain_index" if "chain_index" in cols else None
    query = "SELECT id, url"
    if order_col:
        query += f", {order_col}"
    query += " FROM downloads_url_chains"
    if order_col:
        query += f" ORDER BY id, {order_col}"
    try:
        rows = connection.execute(query).fetchall()
    except sqlite3.Error:
        return {}
    chains: dict[int, list[str]] = {}
    for row in rows:
        chains.setdefault(int(row["id"]), []).append(str(row["url"] or ""))
    return chains


def _suspicion_flags(target_path: str, url: str, mime_type: str) -> list[str]:
    """Transparent heuristics for analyst review — not malware verdicts."""

    flags: list[str] = []
    name = Path(target_path.replace("\\", "/")).name.casefold()
    suffix = Path(name).suffix
    if suffix in _SUSPICIOUS_EXTENSIONS:
        flags.append(f"extension_{suffix.lstrip('.')}")
    if name.endswith(".exe") and "temp" in target_path.casefold():
        flags.append("executable_in_temp")
    if suffix == ".lnk":
        flags.append("shortcut_download")
    lowered_url = url.casefold()
    if lowered_url.startswith("http://"):
        flags.append("plaintext_http_download")
    if mime_type.casefold() in {"application/x-msdownload", "application/octet-stream"} and suffix in {
        ".exe",
        ".dll",
        ".scr",
    }:
        flags.append("executable_mime")
    # Deduplicate while preserving order.
    return list(dict.fromkeys(flags))
