"""Evidence path guards shared by read-only parsers.

Suspicious files are never launched. Callers receive a path handle that is
safe to open for reading after integrity hashing.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from common.hashing import EvidenceSafetyError, sha256_file


@dataclass(frozen=True)
class EvidenceHandle:
    """A verified, read-only reference to an evidence file on disk."""

    path: Path
    sha256: str
    size_bytes: int
    read_only: bool = True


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
