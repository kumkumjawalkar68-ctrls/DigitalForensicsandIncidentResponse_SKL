"""Read-only Chromium SQLite helpers with optional working copies.

Original History databases (and WAL/SHM sidecars) are hashed first and never
modified. When SQLite cannot open the live file (WAL / lock), a temporary
working copy of the database plus sidecars is used instead.
"""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Iterator

from common.hashing import EvidenceSafetyError, sha256_file
from common.logging_config import get_logger

LOGGER = get_logger("modules.patient_zero.sqlite")


@dataclass(frozen=True)
class SqliteEvidence:
    """Provenance for an opened Chromium SQLite database."""

    original_path: Path
    open_path: Path
    sha256: str
    size_bytes: int
    used_working_copy: bool
    warnings: tuple[str, ...] = ()


def is_sqlite_file(path: Path) -> bool:
    """Return True when the file starts with the SQLite header magic."""

    try:
        if path.is_symlink() or not path.is_file():
            return False
        with path.open("rb") as handle:
            return handle.read(16).startswith(b"SQLite format 3")
    except OSError:
        return False


@contextmanager
def open_chromium_sqlite(path: Path | str) -> Iterator[tuple[sqlite3.Connection, SqliteEvidence]]:
    """Open a Chromium SQLite DB without altering the original file.

    Yields:
        ``(connection, evidence_meta)``

    Raises:
        EvidenceSafetyError: Unsafe path.
        sqlite3.Error: When neither the original nor a working copy can be read.
    """

    original = Path(path)
    if original.is_symlink():
        raise EvidenceSafetyError(f"Refusing to follow symlink: {original}")
    if not original.is_file():
        raise EvidenceSafetyError(f"Not a regular file: {original}")

    digest, size = sha256_file(original)
    warnings: list[str] = []
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    open_path = original
    used_copy = False

    try:
        connection = _connect_readonly(original)
    except sqlite3.Error as first_error:
        warnings.append(
            f"Direct read-only open failed ({first_error}); "
            "creating a temporary working copy of the DB and WAL/SHM sidecars."
        )
        tmp_dir = tempfile.TemporaryDirectory(prefix="pz_sqlite_")
        open_path = _copy_with_sidecars(original, Path(tmp_dir.name))
        used_copy = True
        try:
            connection = sqlite3.connect(str(open_path), timeout=30)
        except sqlite3.Error:
            if tmp_dir is not None:
                tmp_dir.cleanup()
            raise

    connection.row_factory = sqlite3.Row
    meta = SqliteEvidence(
        original_path=original.resolve(),
        open_path=open_path.resolve(),
        sha256=digest,
        size_bytes=size,
        used_working_copy=used_copy,
        warnings=tuple(warnings),
    )
    LOGGER.info(
        "opened sqlite original=%s copy=%s",
        meta.original_path,
        meta.used_working_copy,
    )
    try:
        yield connection, meta
    finally:
        connection.close()
        if tmp_dir is not None:
            tmp_dir.cleanup()


def table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
    """Return column names for a table, or an empty set if missing."""

    try:
        rows = connection.execute(f"PRAGMA table_info({table})").fetchall()
    except sqlite3.Error:
        return set()
    return {str(row["name"] if isinstance(row, sqlite3.Row) else row[1]) for row in rows}


def table_exists(connection: sqlite3.Connection, table: str) -> bool:
    try:
        row = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
            (table,),
        ).fetchone()
    except sqlite3.Error:
        return False
    return row is not None


def _connect_readonly(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=30)


def _copy_with_sidecars(original: Path, destination_dir: Path) -> Path:
    """Copy DB plus ``-wal`` / ``-shm`` sidecars into ``destination_dir``."""

    dest = destination_dir / original.name
    shutil.copy2(original, dest)
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(original) + suffix)
        if sidecar.is_file() and not sidecar.is_symlink():
            shutil.copy2(sidecar, destination_dir / sidecar.name)
    return dest
