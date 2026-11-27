"""Tests for SHA-256 hashing, manifests, and integrity verification."""

from __future__ import annotations

from pathlib import Path

import pytest

from common.hashing import (
    EvidenceSafetyError,
    hash_directory,
    load_hash_manifest,
    sha256_file,
    verify_against_manifest,
    write_hash_manifest,
)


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


def test_directory_hash_manifest_and_verify(tmp_path: Path) -> None:
    root = tmp_path / "ev"
    root.mkdir()
    sample = root / "sample.json"
    sample.write_text('{"a":1}\n', encoding="utf-8")

    records = hash_directory(root)
    assert len(records) == 1
    assert records[0].sha256

    manifest_path = write_hash_manifest(records, tmp_path / "hashes.json", fmt="json")
    loaded = load_hash_manifest(manifest_path)
    assert verify_against_manifest(loaded)[0].status == "ok"

    sample.write_text('{"a":2}\n', encoding="utf-8")
    changed = verify_against_manifest(loaded)
    assert changed[0].status == "changed"

    csv_path = write_hash_manifest(records, tmp_path / "hashes.csv", fmt="csv")
    assert csv_path.read_text(encoding="utf-8").splitlines()[0].startswith("path,")
