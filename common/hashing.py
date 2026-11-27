"""SHA-256 integrity helpers for forensic evidence.

Primary integrity algorithm is SHA-256 only. MD5 and SHA-1 are not used.
Files and directories are opened for reading only; originals are never modified.
Nothing is executed.
"""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Literal


class EvidenceSafetyError(ValueError):
    """Raised when a path cannot be hashed under read-only evidence rules."""


ManifestFormat = Literal["json", "csv"]


@dataclass(frozen=True)
class HashRecord:
    """One hashed evidence path and its SHA-256 digest."""

    path: str
    sha256: str
    size_bytes: int
    relative_path: str = ""
    hashed_at_utc: str = ""


@dataclass(frozen=True)
class IntegrityCheckResult:
    """Outcome of comparing a live file against a stored hash record."""

    path: str
    status: Literal["ok", "changed", "missing", "unsafe", "error"]
    stored_sha256: str
    current_sha256: str | None
    detail: str


def sha256_file(path: Path | str) -> tuple[str, int]:
    """Return ``(hex_digest, size_bytes)`` for a regular file.

    Args:
        path: Absolute or relative path to an evidence file.

    Returns:
        Lowercase SHA-256 hex digest and byte length.

    Raises:
        EvidenceSafetyError: If the path is a symlink or not a regular file.
    """

    target = _require_regular_file(Path(path))
    digest = hashlib.sha256()
    size = 0
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def hash_path(path: Path | str, *, relative_to: Path | None = None) -> HashRecord:
    """Hash one evidence file and return a :class:`HashRecord`."""

    target = Path(path)
    digest, size = sha256_file(target)
    resolved = str(target.resolve())
    relative = ""
    if relative_to is not None:
        try:
            relative = str(target.resolve().relative_to(relative_to.resolve()))
        except ValueError:
            relative = target.name
    return HashRecord(
        path=resolved,
        sha256=digest,
        size_bytes=size,
        relative_path=relative,
        hashed_at_utc=datetime.now(timezone.utc).isoformat(),
    )


def hash_directory(
    root: Path | str,
    *,
    recursive: bool = True,
    follow_symlinks: bool = False,
) -> list[HashRecord]:
    """Hash every regular file under ``root`` using SHA-256.

    Symlinks are skipped (never followed) so hashing cannot be redirected.
    Inaccessible files are skipped and do not abort the whole walk.

    Args:
        root: Evidence directory to hash.
        recursive: When False, only hash files directly in ``root``.
        follow_symlinks: Must remain False for forensic safety.

    Returns:
        Sorted list of hash records.
    """

    if follow_symlinks:
        raise EvidenceSafetyError("Refusing to follow symlinks while hashing evidence.")

    base = Path(root)
    if not base.is_dir() or base.is_symlink():
        raise EvidenceSafetyError(
            f"Hash root must be a real directory (not a symlink): {base}"
        )

    records: list[HashRecord] = []
    paths = sorted(base.rglob("*") if recursive else base.iterdir())
    for path in paths:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            records.append(hash_path(path, relative_to=base))
        except (OSError, EvidenceSafetyError):
            continue
    return records


def write_hash_manifest(
    records: Iterable[HashRecord],
    output_path: Path | str,
    *,
    fmt: ManifestFormat = "json",
) -> Path:
    """Write a SHA-256 hash manifest as JSON or CSV.

    Args:
        records: Hash records to serialize.
        output_path: Destination path (parent directories are created).
        fmt: ``json`` or ``csv``.

    Returns:
        The path written.
    """

    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    rows = [asdict(record) for record in records]
    if fmt == "json":
        payload = {
            "algorithm": "SHA-256",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "record_count": len(rows),
            "records": rows,
        }
        destination.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return destination

    with destination.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["path", "relative_path", "sha256", "size_bytes", "hashed_at_utc"],
        )
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    return destination


def load_hash_manifest(path: Path | str) -> list[HashRecord]:
    """Load a previously written JSON or CSV SHA-256 manifest."""

    source = Path(path)
    if not source.is_file() or source.is_symlink():
        raise EvidenceSafetyError(f"Manifest must be a regular file: {source}")

    if source.suffix.lower() == ".csv":
        with source.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            return [
                HashRecord(
                    path=row["path"],
                    sha256=row["sha256"],
                    size_bytes=int(row["size_bytes"]),
                    relative_path=row.get("relative_path", ""),
                    hashed_at_utc=row.get("hashed_at_utc", ""),
                )
                for row in reader
            ]

    payload: dict[str, Any] = json.loads(source.read_text(encoding="utf-8"))
    algorithm = str(payload.get("algorithm", "SHA-256")).upper()
    if algorithm not in {"SHA-256", "SHA256"}:
        raise EvidenceSafetyError(
            f"Refusing manifest that does not use SHA-256 as primary algorithm: {algorithm}"
        )
    records = payload.get("records", [])
    if not isinstance(records, list):
        raise EvidenceSafetyError("Manifest records must be a list.")
    return [
        HashRecord(
            path=str(item["path"]),
            sha256=str(item["sha256"]),
            size_bytes=int(item["size_bytes"]),
            relative_path=str(item.get("relative_path") or ""),
            hashed_at_utc=str(item.get("hashed_at_utc") or ""),
        )
        for item in records
    ]


def verify_against_manifest(records: Iterable[HashRecord]) -> list[IntegrityCheckResult]:
    """Re-hash each recorded path and report ok / changed / missing results.

    Original evidence is not modified. Only read access is used.
    """

    results: list[IntegrityCheckResult] = []
    for record in records:
        path = Path(record.path)
        try:
            current, _size = sha256_file(path)
        except EvidenceSafetyError as exc:
            status: Literal["missing", "unsafe", "error"]
            if not path.exists():
                status = "missing"
            elif path.is_symlink():
                status = "unsafe"
            else:
                status = "error"
            results.append(
                IntegrityCheckResult(
                    path=record.path,
                    status=status,
                    stored_sha256=record.sha256,
                    current_sha256=None,
                    detail=str(exc),
                )
            )
            continue
        except OSError as exc:
            results.append(
                IntegrityCheckResult(
                    path=record.path,
                    status="missing",
                    stored_sha256=record.sha256,
                    current_sha256=None,
                    detail=f"Could not read evidence file: {exc}",
                )
            )
            continue

        if current.casefold() != record.sha256.casefold():
            results.append(
                IntegrityCheckResult(
                    path=record.path,
                    status="changed",
                    stored_sha256=record.sha256,
                    current_sha256=current,
                    detail="SHA-256 no longer matches the stored manifest value.",
                )
            )
        else:
            results.append(
                IntegrityCheckResult(
                    path=record.path,
                    status="ok",
                    stored_sha256=record.sha256,
                    current_sha256=current,
                    detail="Hash matches the stored manifest.",
                )
            )
    return results


def _require_regular_file(path: Path) -> Path:
    if path.is_symlink():
        raise EvidenceSafetyError(f"Refusing to follow symlink: {path}")
    if not path.is_file():
        raise EvidenceSafetyError(
            f"Evidence must be a regular file and will not be executed: {path}"
        )
    return path
