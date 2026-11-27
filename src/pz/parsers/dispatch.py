"""Choose a read-only parser from the evidence kind."""

from __future__ import annotations

from pathlib import Path

from pz.errors import UnsupportedEvidenceError
from pz.models.schemas import EvidenceItem, TimelineEvent
from pz.parsers.evtx_parser import parse_evtx_file
from pz.parsers.execution_json import parse_execution_json
from pz.parsers.lnk_parser import parse_lnk_file


def parse_evidence(item: EvidenceItem) -> list[TimelineEvent]:
    path = Path(item.original_path)
    if item.kind == "execution_json":
        return parse_execution_json(path, item)
    if item.kind == "evtx":
        return parse_evtx_file(path, item)
    if item.kind == "lnk":
        return parse_lnk_file(path, item)
    raise UnsupportedEvidenceError(f"No parser for kind {item.kind}.")
