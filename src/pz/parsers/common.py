"""Shared parser helpers. Parsers read bytes. They do not launch files."""

from __future__ import annotations

from pz.models.schemas import EvidenceItem, EvidenceRef


def evidence_ref(item: EvidenceItem, parser: str, locator: str) -> EvidenceRef:
    return EvidenceRef(
        evidence_id=item.evidence_id,
        source_path=item.original_path,
        sha256=item.sha256,
        parser=parser,
        record_locator=locator,
    )
