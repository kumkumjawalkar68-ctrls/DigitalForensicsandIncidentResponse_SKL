"""Reserved: RAM to STIX — memory forensics and IOC extraction.

Not implemented in this development task. The module keeps a stable name and
refusal path so it can be integrated later without redesigning the CLI or case
store. This version does not acquire memory, parse dumps, or emit STIX.
"""

from __future__ import annotations

from pz.modules.base import assert_reserved
from pz.modules.registry import get_module


def describe() -> str:
    return get_module("ram_to_stix").summary


def refuse() -> None:
    assert_reserved(get_module("ram_to_stix"))
