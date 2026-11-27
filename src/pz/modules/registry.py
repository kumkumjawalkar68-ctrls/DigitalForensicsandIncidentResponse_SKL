"""Central registry of forensic modules.

Add future modules here only. Case storage, report generation, and the CLI
discover capabilities through this list so later work does not redesign the
application shell.
"""

from __future__ import annotations

from pz.modules.base import ModuleSpec

MODULES: tuple[ModuleSpec, ...] = (
    ModuleSpec(
        name="patient_zero",
        status="implemented",
        summary=(
            "Phishing and initial-access reconstruction from a UTC timeline. "
            "Reads imported evidence only; never launches attachments or targets."
        ),
        cli_group="patient-zero",
        implements=("analyze", "reconstruct"),
    ),
    ModuleSpec(
        name="timeline_constructor",
        status="implemented",
        summary=(
            "Forensic event correlation and timeline reconstruction across "
            "registered evidence files."
        ),
        cli_group="timeline",
        implements=("build", "show", "correlate"),
    ),
    ModuleSpec(
        name="evidence_integrity",
        status="implemented",
        summary="Re-hash registered evidence and flag missing or changed files.",
        cli_group="evidence",
        implements=("verify",),
    ),
    ModuleSpec(
        name="ram_to_stix",
        status="reserved",
        summary=(
            "Future: memory forensics and IOC extraction to STIX. "
            "Not implemented. Does not acquire or parse memory in this version."
        ),
        cli_group="ram-to-stix",
        implements=(),
    ),
    ModuleSpec(
        name="usb_auditor",
        status="reserved",
        summary=(
            "Future: USB device activity and potential data-exfiltration review. "
            "Not implemented. Does not query live USB devices in this version."
        ),
        cli_group="usb-auditor",
        implements=(),
    ),
    ModuleSpec(
        name="report",
        status="implemented",
        summary="Offline narrative report from the local case database.",
        cli_group="report",
        implements=("generate",),
    ),
)


def get_module(name: str) -> ModuleSpec:
    for spec in MODULES:
        if spec.name == name:
            return spec
    raise KeyError(f"Unknown module: {name}")
