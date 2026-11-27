"""Module status shared by the CLI."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModuleSpec:
    name: str
    status: str
    summary: str


MODULES: tuple[ModuleSpec, ...] = (
    ModuleSpec(
        "patient_zero",
        "implemented",
        "Find the earliest observed process start for an indicator.",
    ),
    ModuleSpec(
        "execution_timeline",
        "implemented",
        "Normalize read-only artifacts into a UTC timeline.",
    ),
    ModuleSpec(
        "evidence_integrity",
        "implemented",
        "Re-hash registered evidence and flag missing or changed files.",
    ),
    ModuleSpec(
        "ram_to_stix",
        "reserved",
        "Future offline mapping from a memory image to STIX. Not implemented.",
    ),
    ModuleSpec(
        "usb_auditor",
        "reserved",
        "Future read-only USB artifact review. Not implemented.",
    ),
    ModuleSpec(
        "report",
        "implemented",
        "Write an offline narrative from the case database.",
    ),
)
