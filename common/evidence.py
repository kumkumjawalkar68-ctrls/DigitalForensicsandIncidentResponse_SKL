"""Read-only evidence acquisition and manifest helpers.

Original evidence is never modified. Discovery and metadata collection open
paths for reading only. Symlinks are refused so acquisition cannot be
redirected outside the investigator-selected tree. Suspicious files are never
executed.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from uuid import uuid4

from common.hashing import EvidenceSafetyError, sha256_file
from common.logging_config import get_logger

LOGGER = get_logger("common.evidence")

# Extensions commonly accepted as forensic lab / export inputs in this toolkit.
DEFAULT_SUPPORTED_SUFFIXES = frozenset(
    {
        ".json",
        ".evtx",
        ".lnk",
        ".csv",
        ".txt",
        ".log",
        ".xml",
        ".db",
        ".sqlite",
        ".sqlite3",
    }
)  # includes Windows EVTX exports for offline Sysmon analysis


@dataclass(frozen=True)
class EvidenceHandle:
    """A verified, read-only reference to an evidence file on disk."""

    path: Path
    sha256: str
    size_bytes: int
    read_only: bool = True


@dataclass(frozen=True)
class EvidenceItem:
    """Metadata collected for one acquired evidence file."""

    evidence_id: str
    original_path: str
    size_bytes: int
    sha256: str
    suffix: str
    collected_at_utc: str
    readable: bool = True
    supported: bool = True
    error: str = ""
    read_only: bool = True
    notes: str = ""


@dataclass
class EvidenceManifest:
    """Collection of evidence metadata for a case acquisition pass."""

    case_id: str
    root_path: str
    generated_at_utc: str
    items: list[EvidenceItem] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok_count(self) -> int:
        return sum(1 for item in self.items if item.readable and not item.error)

    @property
    def error_count(self) -> int:
        return len(self.errors) + sum(1 for item in self.items if item.error)


def open_evidence_readonly(path: Path | str) -> EvidenceHandle:
    """Validate and hash an evidence file without executing it.

    Args:
        path: Path supplied by the investigator.

    Returns:
        An :class:`EvidenceHandle` with SHA-256 and size.

    Raises:
        EvidenceSafetyError: If the path is unsafe for forensic reading.
    """

    target = Path(path)
    if target.is_symlink():
        raise EvidenceSafetyError(f"Refusing to follow symlink: {target}")
    if not target.is_file():
        raise EvidenceSafetyError(
            f"Evidence must be a regular file and will not be executed: {target}"
        )
    digest, size = sha256_file(target)
    return EvidenceHandle(path=target.resolve(), sha256=digest, size_bytes=size)


def discover_evidence_files(
    root: Path | str,
    *,
    recursive: bool = True,
    supported_suffixes: Iterable[str] | None = DEFAULT_SUPPORTED_SUFFIXES,
    include_extensionless: bool = True,
) -> list[Path]:
    """Recursively discover candidate evidence files under ``root``.

    Symlinks and non-files are skipped. Discovery does not modify anything.

    Args:
        root: Directory to scan.
        recursive: Walk subdirectories when True.
        supported_suffixes: Allowed suffixes (case-insensitive). ``None`` keeps all.
        include_extensionless: Include files with no suffix (e.g. Chromium History).

    Returns:
        Sorted list of file paths.
    """

    base = Path(root)
    if base.is_symlink() or not base.is_dir():
        raise EvidenceSafetyError(
            f"Evidence root must be a real directory (not a symlink): {base}"
        )

    allowed = None
    if supported_suffixes is not None:
        allowed = {suffix.lower() if suffix.startswith(".") else f".{suffix.lower()}"
                   for suffix in supported_suffixes}

    found: list[Path] = []
    candidates = base.rglob("*") if recursive else base.iterdir()
    for path in candidates:
        if path.is_symlink() or not path.is_file():
            continue
        suffix = path.suffix.lower()
        if allowed is not None:
            if suffix:
                if suffix not in allowed:
                    continue
            elif not include_extensionless:
                continue
        found.append(path)
    return sorted(found)


def collect_evidence_metadata(
    path: Path | str,
    *,
    evidence_id: str | None = None,
    supported_suffixes: Iterable[str] | None = DEFAULT_SUPPORTED_SUFFIXES,
) -> EvidenceItem:
    """Collect identifier, size, path, and SHA-256 for one evidence file.

    Inaccessible files return an :class:`EvidenceItem` with ``readable=False``
    and an error message instead of raising, so acquisition can continue.
    """

    target = Path(path)
    collected = datetime.now(timezone.utc).isoformat()
    item_id = evidence_id or f"EV-{uuid4().hex[:12]}"
    suffix = target.suffix.lower()
    supported = True
    if supported_suffixes is not None:
        allowed = {
            value.lower() if value.startswith(".") else f".{value.lower()}"
            for value in supported_suffixes
        }
        # Extensionless files (e.g. Chromium History) stay candidates.
        supported = True if not suffix else suffix in allowed

    try:
        if target.is_symlink():
            raise EvidenceSafetyError(f"Refusing to follow symlink: {target}")
        if not target.is_file():
            raise EvidenceSafetyError(f"Not a regular file: {target}")
        digest, size = sha256_file(target)
        return EvidenceItem(
            evidence_id=item_id,
            original_path=str(target.resolve()),
            size_bytes=size,
            sha256=digest,
            suffix=suffix,
            collected_at_utc=collected,
            readable=True,
            supported=supported,
            error="" if supported else f"Unsupported evidence suffix: {suffix or '[none]'}",
        )
    except (OSError, EvidenceSafetyError) as exc:
        LOGGER.warning("evidence inaccessible path=%s", target)
        return EvidenceItem(
            evidence_id=item_id,
            original_path=str(target),
            size_bytes=0,
            sha256="",
            suffix=suffix,
            collected_at_utc=collected,
            readable=False,
            supported=supported,
            error=str(exc),
        )


def build_evidence_manifest(
    root: Path | str,
    *,
    case_id: str = "",
    recursive: bool = True,
    supported_suffixes: Iterable[str] | None = DEFAULT_SUPPORTED_SUFFIXES,
) -> EvidenceManifest:
    """Discover files under ``root`` and build a read-only evidence manifest.

    Unsupported or inaccessible files are recorded with errors. Original files
    are not copied or altered.
    """

    base = Path(root)
    generated = datetime.now(timezone.utc).isoformat()
    errors: list[str] = []
    items: list[EvidenceItem] = []

    try:
        paths = discover_evidence_files(
            base,
            recursive=recursive,
            supported_suffixes=None,  # collect all files; mark unsupported below
            include_extensionless=True,
        )
    except EvidenceSafetyError as exc:
        return EvidenceManifest(
            case_id=case_id,
            root_path=str(base),
            generated_at_utc=generated,
            items=[],
            errors=[str(exc)],
        )

    for path in paths:
        item = collect_evidence_metadata(
            path,
            supported_suffixes=supported_suffixes,
        )
        items.append(item)
        if item.error:
            errors.append(f"{item.original_path}: {item.error}")
            LOGGER.warning("evidence issue id=%s error=%s", item.evidence_id, item.error)

    LOGGER.info(
        "evidence manifest root=%s items=%s errors=%s",
        base,
        len(items),
        len(errors),
    )
    return EvidenceManifest(
        case_id=case_id,
        root_path=str(base.resolve()) if base.exists() else str(base),
        generated_at_utc=generated,
        items=items,
        errors=errors,
    )


def write_evidence_manifest(
    manifest: EvidenceManifest,
    output_path: Path | str,
) -> Path:
    """Write an evidence manifest JSON file. Does not modify source evidence."""

    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "case_id": manifest.case_id,
        "root_path": manifest.root_path,
        "generated_at_utc": manifest.generated_at_utc,
        "item_count": len(manifest.items),
        "error_count": manifest.error_count,
        "read_only": True,
        "items": [asdict(item) for item in manifest.items],
        "errors": list(manifest.errors),
    }
    destination.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return destination
