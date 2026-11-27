"""SQLite case database. Evidence bytes stay in the original files."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from pz.core.hashing import sha256_file
from pz.core.ids import new_id
from pz.core.timestamps import dump_utc, parse_utc
from pz.errors import CaseExistsError, CaseNotFoundError, PzError, UnsupportedEvidenceError
from pz.logging_config import configure_case_logging, get_logger
from pz.models.schemas import (
    CaseBundle,
    CaseRecord,
    EvidenceItem,
    EvidenceKind,
    EvidenceRef,
    Finding,
    TimelineEvent,
)

LOGGER = get_logger("pz.store")

EVIDENCE_KINDS: tuple[EvidenceKind, ...] = ("execution_json", "evtx", "lnk")

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    offline_only INTEGER NOT NULL CHECK (offline_only = 1)
);
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    original_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    kind TEXT NOT NULL,
    collected_at_utc TEXT NOT NULL,
    notes TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);
CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    module TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    timestamp_utc TEXT,
    evidence_refs_json TEXT NOT NULL,
    attributes_json TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);
CREATE TABLE IF NOT EXISTS timeline_events (
    event_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    source TEXT NOT NULL,
    host TEXT,
    actor TEXT,
    action TEXT NOT NULL,
    target TEXT,
    evidence_refs_json TEXT NOT NULL,
    details_json TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);
"""


def detect_kind(path: Path) -> EvidenceKind:
    suffix = path.suffix.lower()
    if suffix == ".evtx":
        return "evtx"
    if suffix == ".lnk":
        return "lnk"
    if suffix == ".json":
        return "execution_json"
    raise UnsupportedEvidenceError(
        "Could not tell what this file is. Pass --kind execution_json, evtx, or lnk."
    )


@contextmanager
def connect(case_dir: Path) -> Iterator[sqlite3.Connection]:
    database = case_dir / "case.db"
    if not database.exists():
        raise CaseNotFoundError(
            f"No case database in {case_dir}. Create one with: pz case init --name NAME --out {case_dir}"
        )
    connection = sqlite3.connect(database, timeout=30)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(SCHEMA)
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init_case(case_dir: Path, name: str, description: str = "") -> CaseRecord:
    cleaned = name.strip()
    if not cleaned:
        raise PzError("Case name cannot be empty.")
    case_dir.mkdir(parents=True, exist_ok=True)
    database = case_dir / "case.db"
    if database.exists():
        raise CaseExistsError(f"Case already exists at {case_dir}")

    (case_dir / "logs").mkdir(exist_ok=True)
    (case_dir / "reports").mkdir(exist_ok=True)
    record = CaseRecord(
        case_id=new_id("CASE"),
        name=cleaned,
        description=description.strip(),
        created_at_utc=datetime.now(timezone.utc),
        offline_only=True,
    )
    connection = sqlite3.connect(database, timeout=30)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(SCHEMA)
        connection.execute(
            """
            INSERT INTO cases (case_id, name, description, created_at_utc, offline_only)
            VALUES (?, ?, ?, ?, 1)
            """,
            (record.case_id, record.name, record.description, dump_utc(record.created_at_utc)),
        )
        connection.commit()
    finally:
        connection.close()

    _write_case_json(case_dir, record)
    logger = configure_case_logging(case_dir)
    logger.info("case created", extra={"case_id": record.case_id})
    return record


def load_case(case_dir: Path) -> CaseRecord:
    configure_case_logging(case_dir)
    with connect(case_dir) as connection:
        row = connection.execute("SELECT * FROM cases").fetchone()
    if row is None:
        raise CaseNotFoundError(f"Case database in {case_dir} has no case row.")
    record = CaseRecord(
        case_id=row["case_id"],
        name=row["name"],
        description=row["description"],
        created_at_utc=parse_utc(row["created_at_utc"]),
        offline_only=True,
    )
    _assert_case_json(case_dir, record)
    return record


def add_evidence(
    case_dir: Path,
    path: Path,
    kind: EvidenceKind | None = None,
    notes: str = "",
) -> EvidenceItem:
    case = load_case(case_dir)
    if path.is_symlink():
        from pz.errors import EvidenceSafetyError

        raise EvidenceSafetyError(f"Refusing to follow symlink: {path}")
    if not path.is_file():
        from pz.errors import EvidenceSafetyError

        raise EvidenceSafetyError(
            f"Evidence must be a regular file. It will not be executed: {path}"
        )

    chosen = kind or detect_kind(path)
    if chosen not in EVIDENCE_KINDS:
        raise UnsupportedEvidenceError(
            "Kind must be execution_json, evtx, or lnk. The file was not opened for execution."
        )
    digest, size = sha256_file(path)
    item = EvidenceItem(
        evidence_id=new_id("EV"),
        case_id=case.case_id,
        original_path=str(path.resolve()),
        sha256=digest,
        size_bytes=size,
        kind=chosen,
        collected_at_utc=datetime.now(timezone.utc),
        notes=notes.strip(),
    )
    with connect(case_dir) as connection:
        connection.execute(
            """
            INSERT INTO evidence (
                evidence_id, case_id, original_path, sha256, size_bytes, kind,
                collected_at_utc, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                item.evidence_id,
                item.case_id,
                item.original_path,
                item.sha256,
                item.size_bytes,
                item.kind,
                dump_utc(item.collected_at_utc),
                item.notes,
            ),
        )
    LOGGER.info(
        "registered evidence id=%s kind=%s bytes=%s",
        item.evidence_id,
        item.kind,
        item.size_bytes,
        extra={"case_id": case.case_id},
    )
    return item


def list_evidence(case_dir: Path) -> list[EvidenceItem]:
    load_case(case_dir)
    with connect(case_dir) as connection:
        rows = connection.execute(
            "SELECT * FROM evidence ORDER BY collected_at_utc, evidence_id"
        ).fetchall()
    return [_evidence_from_row(row) for row in rows]


def replace_timeline(case_dir: Path, events: list[TimelineEvent]) -> None:
    case = load_case(case_dir)
    with connect(case_dir) as connection:
        connection.execute("DELETE FROM timeline_events WHERE case_id = ?", (case.case_id,))
        for event in events:
            connection.execute(
                """
                INSERT INTO timeline_events (
                    event_id, case_id, timestamp_utc, source, host, actor, action, target,
                    evidence_refs_json, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    case.case_id,
                    dump_utc(event.timestamp_utc),
                    event.source,
                    event.host,
                    event.actor,
                    event.action,
                    event.target,
                    _dump_refs(event.evidence_refs),
                    json.dumps(event.details, ensure_ascii=True),
                ),
            )
    LOGGER.info("stored timeline events=%s", len(events), extra={"case_id": case.case_id})


def list_timeline(case_dir: Path) -> list[TimelineEvent]:
    case = load_case(case_dir)
    with connect(case_dir) as connection:
        rows = connection.execute(
            """
            SELECT * FROM timeline_events
            WHERE case_id = ?
            ORDER BY timestamp_utc, action, target
            """,
            (case.case_id,),
        ).fetchall()
    return [_event_from_row(row) for row in rows]


def replace_findings(case_dir: Path, module: str, findings: list[Finding]) -> None:
    case = load_case(case_dir)
    with connect(case_dir) as connection:
        connection.execute(
            "DELETE FROM findings WHERE case_id = ? AND module = ?",
            (case.case_id, module),
        )
        for finding in findings:
            connection.execute(
                """
                INSERT INTO findings (
                    finding_id, case_id, module, title, severity, summary, timestamp_utc,
                    evidence_refs_json, attributes_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding.finding_id,
                    case.case_id,
                    module,
                    finding.title,
                    finding.severity,
                    finding.summary,
                    dump_utc(finding.timestamp_utc) if finding.timestamp_utc else None,
                    _dump_refs(finding.evidence_refs),
                    json.dumps(finding.attributes, ensure_ascii=True),
                ),
            )
    LOGGER.info(
        "stored findings module=%s count=%s",
        module,
        len(findings),
        extra={"case_id": case.case_id},
    )


def list_findings(case_dir: Path) -> list[Finding]:
    case = load_case(case_dir)
    with connect(case_dir) as connection:
        rows = connection.execute(
            """
            SELECT * FROM findings
            WHERE case_id = ?
            ORDER BY timestamp_utc, finding_id
            """,
            (case.case_id,),
        ).fetchall()
    return [_finding_from_row(row) for row in rows]


def load_bundle(case_dir: Path) -> CaseBundle:
    return CaseBundle(
        case=load_case(case_dir),
        evidence=list_evidence(case_dir),
        findings=list_findings(case_dir),
        events=list_timeline(case_dir),
    )


def _write_case_json(case_dir: Path, record: CaseRecord) -> None:
    payload = record.model_dump(mode="json")
    (case_dir / "case.json").write_text(
        json.dumps(payload, indent=2) + "\n",
        encoding="utf-8",
    )


def _assert_case_json(case_dir: Path, record: CaseRecord) -> None:
    path = case_dir / "case.json"
    if not path.exists():
        _write_case_json(case_dir, record)
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("case_id") != record.case_id:
        raise PzError("case.json does not match case.db. Refusing to mix two cases.")
    if data.get("offline_only") is not True:
        raise PzError("case.json must keep offline_only set to true.")


def _dump_refs(refs: list[EvidenceRef]) -> str:
    return json.dumps([ref.model_dump(mode="json") for ref in refs], ensure_ascii=True)


def _load_refs(payload: str) -> list[EvidenceRef]:
    return [EvidenceRef.model_validate(item) for item in json.loads(payload)]


def _evidence_from_row(row: sqlite3.Row) -> EvidenceItem:
    return EvidenceItem(
        evidence_id=row["evidence_id"],
        case_id=row["case_id"],
        original_path=row["original_path"],
        sha256=row["sha256"],
        size_bytes=row["size_bytes"],
        kind=row["kind"],
        collected_at_utc=parse_utc(row["collected_at_utc"]),
        notes=row["notes"],
    )


def _event_from_row(row: sqlite3.Row) -> TimelineEvent:
    return TimelineEvent(
        event_id=row["event_id"],
        case_id=row["case_id"],
        timestamp_utc=parse_utc(row["timestamp_utc"]),
        source=row["source"],
        host=row["host"],
        actor=row["actor"],
        action=row["action"],
        target=row["target"],
        evidence_refs=_load_refs(row["evidence_refs_json"]),
        details={key: str(value) for key, value in json.loads(row["details_json"]).items()},
    )


def _finding_from_row(row: sqlite3.Row) -> Finding:
    return Finding(
        finding_id=row["finding_id"],
        case_id=row["case_id"],
        module=row["module"],
        title=row["title"],
        severity=row["severity"],
        summary=row["summary"],
        timestamp_utc=parse_utc(row["timestamp_utc"]) if row["timestamp_utc"] else None,
        evidence_refs=_load_refs(row["evidence_refs_json"]),
        attributes={
            key: str(value) for key, value in json.loads(row["attributes_json"]).items()
        },
    )
