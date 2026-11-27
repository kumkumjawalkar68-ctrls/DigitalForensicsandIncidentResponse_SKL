"""Shared DFIR foundation used by every forensic module.

These helpers are intentionally independent of the ``pz`` CLI package under
``src/`` so modules can import a stable common layer without redesigning the
existing application shell.
"""

from common.evidence import EvidenceHandle, open_evidence_readonly
from common.hashing import sha256_file
from common.timeline_schema import EvidenceRef, Finding, TimelineEvent
from common.timestamps import ensure_utc, parse_utc

__all__ = [
    "EvidenceHandle",
    "EvidenceRef",
    "Finding",
    "TimelineEvent",
    "ensure_utc",
    "open_evidence_readonly",
    "parse_utc",
    "sha256_file",
]
