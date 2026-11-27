"""Plugin contract for DFIR modules.

Every investigation module registers a ModuleSpec. Implemented modules expose
callable entry points today. Reserved modules (RAM to STIX, USB Auditor) keep
the same shape so they can be filled in later without changing the CLI or case
store.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

ModuleStatus = Literal["implemented", "reserved"]


@dataclass(frozen=True)
class ModuleSpec:
    """Stable metadata for one forensic capability."""

    name: str
    status: ModuleStatus
    summary: str
    cli_group: str
    implements: tuple[str, ...] = ()


def assert_reserved(spec: ModuleSpec) -> None:
    """Refuse to run a reserved module. Used by stubs until they are built."""

    from pz.errors import ModuleNotReady

    if spec.status == "reserved":
        raise ModuleNotReady(
            f"{spec.name} is reserved and not implemented yet. {spec.summary}"
        )
