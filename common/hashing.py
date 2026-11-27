"""Read-only hashing helpers for forensic evidence files.

Files are opened in binary read mode only. Symlinks are refused so a link
cannot redirect hashing outside the investigator-selected evidence set.
Nothing is executed.
"""

from __future__ import annotations

import hashlib
from pathlib import Path


class EvidenceSafetyError(ValueError):
    """Raised when a path cannot be hashed under read-only evidence rules."""


def sha256_file(path: Path | str) -> tuple[str, int]:
    """Return ``(hex_digest, size_bytes)`` for a regular file.

    Args:
        path: Absolute or relative path to an evidence file.

    Returns:
        A tuple of the lowercase SHA-256 hex digest and the byte length.

    Raises:
        EvidenceSafetyError: If the path is a symlink or not a regular file.
    """

    target = Path(path)
    if target.is_symlink():
        raise EvidenceSafetyError(f"Refusing to follow symlink: {target}")
    if not target.is_file():
        raise EvidenceSafetyError(
            f"Evidence must be a regular file and will not be executed: {target}"
        )

    digest = hashlib.sha256()
    size = 0
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size
