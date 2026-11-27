"""Shared DFIR foundation used by every forensic module.

These helpers are intentionally independent of the ``pz`` CLI package under
``src/`` so modules can import a stable common layer without redesigning the
existing application shell. Original evidence is treated as read-only.
"""

from common.evidence import (
    EvidenceHandle,
    EvidenceItem,
    EvidenceManifest,
    build_evidence_manifest,
    discover_evidence_files,
    open_evidence_readonly,
    write_evidence_manifest,
)
from common.hashing import (
    HashRecord,
    hash_directory,
    sha256_file,
    verify_against_manifest,
    write_hash_manifest,
)
from common.timeline_schema import EvidenceRef, Finding, ForensicEvent, TimelineEvent, make_event
from common.timestamps import (
    chromium_to_utc,
    ensure_utc,
    filetime_to_utc,
    parse_timestamp,
    parse_utc,
)

__all__ = [
    "EvidenceHandle",
    "EvidenceItem",
    "EvidenceManifest",
    "EvidenceRef",
    "Finding",
    "ForensicEvent",
    "HashRecord",
    "TimelineEvent",
    "build_evidence_manifest",
    "chromium_to_utc",
    "discover_evidence_files",
    "ensure_utc",
    "filetime_to_utc",
    "hash_directory",
    "make_event",
    "open_evidence_readonly",
    "parse_timestamp",
    "parse_utc",
    "sha256_file",
    "verify_against_manifest",
    "write_evidence_manifest",
    "write_hash_manifest",
]
