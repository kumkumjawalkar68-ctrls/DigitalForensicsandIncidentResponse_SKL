"""Chromium browser History parser (Chrome / Edge) for Patient Zero.

Works on macOS and Kali against Windows-origin forensic exports. Original
SQLite files are hashed and opened read-only (or via a temporary working copy
when WAL/locks require it). Databases are never altered or executed.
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
from modules.patient_zero.sqlite_utils import (
    is_sqlite_file,
    open_chromium_sqlite,
    table_columns,
    table_exists,
)

LOGGER = get_logger("modules.patient_zero.browser_parser")

# Chromium core transition types (lower byte). Values are documented publicly.
_TRANSITION_NAMES = {
    0: "link",
    1: "typed",
    2: "auto_bookmark",
    3: "auto_subframe",
    4: "manual_subframe",
    5: "generated",
    6: "auto_toplevel",
    7: "form_submit",
    8: "reload",
    9: "keyword",
    10: "keyword_generated",
}

HISTORY_NAME_HINTS = ("history", "archived history", "history.db")


class BrowserParseError(ValueError):
    """Raised when a browser history artifact cannot be parsed safely."""


def discover_history_databases(root: Path | str) -> list[Path]:
    """Recursively find Chromium History SQLite databases under ``root``."""

    base = Path(root)
    if base.is_symlink() or not base.is_dir():
        raise EvidenceSafetyError(f"Evidence root must be a real directory: {base}")

    found: list[Path] = []
    for path in sorted(base.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        name = path.name.casefold()
        if name.endswith(("-wal", "-shm", "-journal")):
            continue
        if name in HISTORY_NAME_HINTS or name.endswith("history") or "history" in name:
            if is_sqlite_file(path) and _looks_like_history(path):
                found.append(path)
                continue
        if path.suffix.lower() == ".json" and name.endswith("visits.json"):
            found.append(path)
    return found


def parse_browser_history(path: Path | str, *, case_id: str = "") -> list[TimelineEvent]:
    """Parse one History DB or laboratory JSON export into timeline events."""

    target = Path(path)
    if target.suffix.lower() == ".json":
        return _parse_json_visits(target, case_id=case_id)
    return _parse_sqlite_history(target, case_id=case_id)


def parse_history_directory(root: Path | str, *, case_id: str = "") -> tuple[list[TimelineEvent], list[str]]:
    """Discover and parse all Chromium History DBs under an evidence directory."""

    events: list[TimelineEvent] = []
    warnings: list[str] = []
    for path in discover_history_databases(root):
        try:
            events.extend(parse_browser_history(path, case_id=case_id))
        except (BrowserParseError, EvidenceSafetyError, OSError, sqlite3.Error) as exc:
            message = f"Browser history parse skipped for {path}: {exc}"
            warnings.append(message)
            LOGGER.warning(message)
    return events, warnings


def _looks_like_history(path: Path) -> bool:
    try:
        with open_chromium_sqlite(path) as (connection, _meta):
            return table_exists(connection, "urls")
    except (OSError, sqlite3.Error, EvidenceSafetyError):
        return False


def _ref(path: Path, sha256: str, locator: str) -> EvidenceRef:
    return EvidenceRef(
        evidence_id=f"EV-{sha256[:12]}",
        source_path=str(path),
        sha256=sha256,
        parser="patient_zero.browser_parser",
        record_locator=locator,
    )


def _parse_json_visits(path: Path, *, case_id: str) -> list[TimelineEvent]:
    handle = open_evidence_readonly(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise BrowserParseError(f"{path.name} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("visits"), list):
        raise BrowserParseError(f"{path.name} must contain a visits list.")

    events: list[TimelineEvent] = []
    for index, row in enumerate(payload["visits"]):
        if not isinstance(row, dict):
            raise BrowserParseError(f"Visit {index} is not an object.")
        url = str(row.get("url") or "").strip()
        stamp = str(row.get("visit_time_utc") or "").strip()
        if not url or not stamp:
            raise BrowserParseError(f"Visit {index} requires url and visit_time_utc.")
        utc = parse_utc(stamp)
        events.append(
            TimelineEvent(
                event_id=f"TL-{uuid4().hex[:12]}",
                case_id=case_id,
                timestamp_original=stamp,
                timestamp_utc=utc,
                timestamp_precision="second",
                timezone_status="known",
                source="browser_history",
                artifact_type="browser_visits_json",
                event_type="url_visited",
                action="url_visited",
                description=f"Browser visit to {url}",
                user=str(row.get("user") or "") or None,
                hostname=str(row.get("host") or "") or None,
                host=str(row.get("host") or "") or None,
                actor=str(row.get("user") or "") or None,
                target=url,
                source_path=str(handle.path),
                evidence_hash=handle.sha256,
                evidence_refs=[_ref(handle.path, handle.sha256, f"visit:{index}")],
                details={
                    "title": str(row.get("title") or ""),
                    "url": url,
                    "transition": str(row.get("transition") or ""),
                    "visit_count": str(row.get("visit_count") or ""),
                    "typed_count": str(row.get("typed_count") or ""),
                },
                artifact_metadata={
                    "title": str(row.get("title") or ""),
                    "url": url,
                    "transition": str(row.get("transition") or ""),
                },
            )
        )
    return events


def _parse_sqlite_history(path: Path, *, case_id: str) -> list[TimelineEvent]:
    profile = _infer_profile(path)
    browser = _infer_browser(path)
    events: list[TimelineEvent] = []
    warnings: list[str] = []

    try:
        with open_chromium_sqlite(path) as (connection, meta):
            warnings.extend(meta.warnings)
            if not table_exists(connection, "urls"):
                raise BrowserParseError(f"{path.name} has no urls table.")

            url_cols = table_columns(connection, "urls")
            visit_cols = table_columns(connection, "visits") if table_exists(connection, "visits") else set()

            if "url" not in url_cols:
                raise BrowserParseError(f"{path.name} urls table is missing the url column.")

            select_url = ["id", "url"]
            for optional in ("title", "visit_count", "typed_count", "last_visit_time"):
                if optional in url_cols:
                    select_url.append(optional)

            try:
                url_rows = connection.execute(
                    f"SELECT {', '.join(select_url)} FROM urls"
                ).fetchall()
            except sqlite3.Error as exc:
                raise BrowserParseError(f"Could not read urls from {path.name}: {exc}") from exc

            urls_by_id: dict[int, sqlite3.Row] = {}
            for row in url_rows:
                urls_by_id[int(row["id"])] = row
                # Emit last-visit summary only when visits table is absent.
                if not visit_cols and row["url"] and "last_visit_time" in url_cols and row["last_visit_time"]:
                    events.append(
                        _url_event_from_row(
                            row,
                            case_id=case_id,
                            meta_path=meta.original_path,
                            sha256=meta.sha256,
                            locator=f"urls:{row['id']}",
                            profile=profile,
                            browser=browser,
                            transition="",
                            visit_time=int(row["last_visit_time"]),
                        )
                    )

            if visit_cols:
                select_visit = ["id", "url"]
                for optional in ("visit_time", "transition", "from_visit", "external_referrer_url"):
                    if optional in visit_cols:
                        select_visit.append(optional)
                try:
                    visit_rows = connection.execute(
                        f"SELECT {', '.join(select_visit)} FROM visits ORDER BY visit_time"
                        if "visit_time" in visit_cols
                        else f"SELECT {', '.join(select_visit)} FROM visits"
                    ).fetchall()
                except sqlite3.Error as exc:
                    raise BrowserParseError(f"Could not read visits from {path.name}: {exc}") from exc

                if not visit_rows:
                    warnings.append(f"{path.name}: visits table is empty.")

                for row in visit_rows:
                    url_id = int(row["url"])
                    url_row = urls_by_id.get(url_id)
                    if url_row is None:
                        continue
                    visit_time = int(row["visit_time"]) if "visit_time" in visit_cols and row["visit_time"] else 0
                    if not visit_time:
                        warnings.append(f"Visit id={row['id']} missing visit_time; skipped.")
                        continue
                    transition_raw = int(row["transition"]) if "transition" in visit_cols and row["transition"] is not None else None
                    transition = _transition_name(transition_raw)
                    events.append(
                        _url_event_from_row(
                            url_row,
                            case_id=case_id,
                            meta_path=meta.original_path,
                            sha256=meta.sha256,
                            locator=f"visits:{row['id']}",
                            profile=profile,
                            browser=browser,
                            transition=transition,
                            visit_time=visit_time,
                            visit_id=str(row["id"]),
                            from_visit=str(row["from_visit"]) if "from_visit" in visit_cols and row["from_visit"] is not None else "",
                            referrer=str(row["external_referrer_url"] or "") if "external_referrer_url" in visit_cols else "",
                            extra_warnings=warnings if meta.used_working_copy else [],
                        )
                    )
    except EvidenceSafetyError:
        raise
    except BrowserParseError:
        raise
    except sqlite3.DatabaseError as exc:
        raise BrowserParseError(f"Corrupt or unsupported SQLite database {path.name}: {exc}") from exc
    except sqlite3.Error as exc:
        raise BrowserParseError(f"Could not open browser history {path.name}: {exc}") from exc

    if not events:
        raise BrowserParseError(f"No browser visit events extracted from {path.name}.")
    return events


def _url_event_from_row(
    url_row: sqlite3.Row,
    *,
    case_id: str,
    meta_path: Path,
    sha256: str,
    locator: str,
    profile: str,
    browser: str,
    transition: str,
    visit_time: int,
    visit_id: str = "",
    from_visit: str = "",
    referrer: str = "",
    extra_warnings: list[str] | None = None,
) -> TimelineEvent:
    url = str(url_row["url"] or "")
    title = str(url_row["title"] or "") if "title" in url_row.keys() else ""
    visit_count = str(url_row["visit_count"]) if "visit_count" in url_row.keys() and url_row["visit_count"] is not None else ""
    typed_count = str(url_row["typed_count"]) if "typed_count" in url_row.keys() and url_row["typed_count"] is not None else ""
    utc = chromium_to_utc(visit_time)
    warnings = list(extra_warnings or [])
    return TimelineEvent(
        event_id=f"TL-{uuid4().hex[:12]}",
        case_id=case_id,
        timestamp_original=str(visit_time),
        timestamp_utc=utc,
        timestamp_precision="microsecond",
        timezone_status="known",
        source="browser_history",
        artifact_type="chromium_history",
        event_type="url_visited",
        action="url_visited",
        description=f"{browser} visit to {url}" if browser else f"Browser visit to {url}",
        target=url,
        source_path=str(meta_path),
        evidence_hash=sha256,
        evidence_refs=[_ref(meta_path, sha256, locator)],
        confidence="high",
        warnings=warnings,
        details={
            "title": title,
            "url": url,
            "visit_count": visit_count,
            "typed_count": typed_count,
            "transition": transition,
            "visit_id": visit_id,
            "from_visit": from_visit,
            "referrer": referrer,
            "browser": browser,
            "profile": profile,
        },
        artifact_metadata={
            "title": title,
            "url": url,
            "visit_count": visit_count,
            "typed_count": typed_count,
            "transition": transition,
            "browser": browser,
            "profile": profile,
        },
        tags=["browser", browser] if browser else ["browser"],
    )


def _transition_name(value: int | None) -> str:
    if value is None:
        return ""
    core = value & 0xFF
    return _TRANSITION_NAMES.get(core, f"unknown_{core}")


def _infer_profile(path: Path) -> str:
    parts = [part for part in path.parts]
    for index, part in enumerate(parts):
        if part.casefold() in {"default", "profile 1", "profile 2", "guest profile"}:
            return part
        if part.casefold().startswith("profile "):
            return part
    return path.parent.name


def _infer_browser(path: Path) -> str:
    joined = str(path).casefold()
    if "microsoft" in joined and "edge" in joined:
        return "edge"
    if "google" in joined and "chrome" in joined:
        return "chrome"
    if "chrome" in joined:
        return "chrome"
    if "edge" in joined:
        return "edge"
    if "chromium" in joined:
        return "chromium"
    return "chromium"
