"""Tests for read-only evidence discovery and manifests."""

from __future__ import annotations

from pathlib import Path

from common.evidence import (
    build_evidence_manifest,
    discover_evidence_files,
    write_evidence_manifest,
)


def test_discover_and_manifest(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "a.json").write_text('{"ok": true}\n', encoding="utf-8")
    (root / "nested").mkdir()
    (root / "nested" / "b.txt").write_text("note", encoding="utf-8")
    (root / "skip.bin").write_bytes(b"\x00\x01")

    found = discover_evidence_files(root)
    names = {path.name for path in found}
    assert "a.json" in names
    assert "b.txt" in names
    assert "skip.bin" not in names

    manifest = build_evidence_manifest(root, case_id="CASE-1")
    assert manifest.ok_count >= 2
    assert all(item.read_only for item in manifest.items)
    assert all(item.original_path for item in manifest.items)
    assert all(item.evidence_id.startswith("EV-") for item in manifest.items)

    out = write_evidence_manifest(manifest, tmp_path / "manifest.json")
    assert out.is_file()
    # Original evidence untouched.
    assert (root / "a.json").read_text(encoding="utf-8") == '{"ok": true}\n'
