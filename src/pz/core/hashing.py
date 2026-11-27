"""Hash evidence files. The file is opened for reading and never launched."""

from __future__ import annotations

import hashlib
from pathlib import Path

from pz.errors import EvidenceSafetyError


def sha256_file(path: Path) -> tuple[str, int]:
    """Return (hex digest, size) for a regular file.

    Symlinks are refused so a link cannot redirect the read outside the
    evidence set the investigator pointed at.
    """

    if path.is_symlink():
        raise EvidenceSafetyError(f"Refusing to follow symlink: {path}")
    if not path.is_file():
        raise EvidenceSafetyError(
            f"Evidence must be a regular file. It will not be executed: {path}"
        )

    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size
