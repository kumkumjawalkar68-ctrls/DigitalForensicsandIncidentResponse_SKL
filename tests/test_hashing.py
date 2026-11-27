"""Tests for common hashing guards."""

from __future__ import annotations

from pathlib import Path

import pytest

from common.hashing import EvidenceSafetyError, sha256_file


def test_sha256_file_hashes_regular_file(tmp_path: Path) -> None:
    path = tmp_path / "note.txt"
    path.write_text("dfir", encoding="utf-8")
    digest, size = sha256_file(path)
    assert size == 4
    assert len(digest) == 64
    assert digest == sha256_file(path)[0]


def test_sha256_file_refuses_symlink(tmp_path: Path) -> None:
    target = tmp_path / "real.txt"
    target.write_text("x", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(EvidenceSafetyError):
        sha256_file(link)
