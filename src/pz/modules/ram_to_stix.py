"""Reserved module. Memory images are not acquired or parsed in this version."""

from __future__ import annotations

from pz.errors import ModuleNotReady


def describe() -> str:
    return (
        "ram_to_stix is reserved for a future offline module. "
        "This version does not acquire memory, parse memory images, or write STIX."
    )


def refuse() -> None:
    raise ModuleNotReady(describe())
