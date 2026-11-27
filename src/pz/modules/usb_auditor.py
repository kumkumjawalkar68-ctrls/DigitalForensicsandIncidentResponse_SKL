"""Reserved module. Live USB devices are not read in this version."""

from __future__ import annotations

from pz.errors import ModuleNotReady


def describe() -> str:
    return (
        "usb_auditor is reserved for a future read-only module. "
        "This version does not query live USB devices or copy files from them."
    )


def refuse() -> None:
    raise ModuleNotReady(describe())
