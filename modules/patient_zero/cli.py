"""Typer CLI for the Patient Zero module.

Examples::

    python -m modules.patient_zero --help

    python -m modules.patient_zero \\
      --evidence-dir sample-evidence/case01/patient_zero \\
      --output-dir reports/case01/patient_zero \\
      --case-id CASE01
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console

from common.hashing import EvidenceSafetyError
from modules.patient_zero.main import run_patient_zero

console = Console()
app = typer.Typer(
    add_completion=False,
    help=(
        "Patient Zero: phishing / initial-access reconstruction and offline Windows "
        "endpoint behaviour analysis from browser history, downloads, LNK files, and "
        "exported Sysmon/Security EVTX (or lab XML/JSON). Evidence is read-only and "
        "never executed. Runs on macOS and Kali against Windows-origin forensic evidence."
    ),
)


@app.callback(invoke_without_command=True)
def main(
    evidence_dir: Annotated[
        Optional[Path],
        typer.Option("--evidence-dir", help="Directory of Windows-origin forensic evidence."),
    ] = None,
    output_dir: Annotated[
        Optional[Path],
        typer.Option("--output-dir", help="Directory for reports (created if missing)."),
    ] = None,
    case_id: Annotated[
        str,
        typer.Option("--case-id", help="Case identifier stored on events and findings."),
    ] = "",
    lookback_hours: Annotated[
        int,
        typer.Option("--lookback-hours", help="Correlation lookback window in hours."),
    ] = 24,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Enable DEBUG logging under the output directory."),
    ] = False,
    # Compatibility options for focused file inputs:
    indicator: Annotated[
        Optional[str],
        typer.Option("--indicator", help="Optional indicator for a focused chain hunt."),
    ] = None,
    browser_history: Annotated[
        Optional[Path],
        typer.Option("--browser-history", help="Single History DB or visits JSON."),
    ] = None,
    downloads: Annotated[
        Optional[Path],
        typer.Option("--downloads", help="Single History DB or downloads JSON."),
    ] = None,
    shortcut: Annotated[
        Optional[list[Path]],
        typer.Option("--shortcut", help="Windows .lnk evidence file. Repeatable."),
    ] = None,
    report: Annotated[
        Optional[Path],
        typer.Option("--report", help="Optional single markdown path (legacy mode)."),
    ] = None,
) -> None:
    """Reconstruct potential initial-access sequences from imported artefacts."""

    if evidence_dir is None and not browser_history and not downloads and not shortcut:
        console.print(
            "Provide --evidence-dir, or at least one of "
            "--browser-history / --downloads / --shortcut."
        )
        raise typer.Exit(code=1)
    if evidence_dir is not None and output_dir is None:
        console.print("--output-dir is required when --evidence-dir is set.")
        raise typer.Exit(code=1)

    try:
        result = run_patient_zero(
            evidence_dir=evidence_dir,
            output_dir=output_dir,
            case_id=case_id,
            lookback_hours=lookback_hours,
            verbose=verbose,
            indicator=indicator,
            browser_history=browser_history,
            downloads=downloads,
            shortcuts=shortcut or [],
            report_path=report,
        )
    except EvidenceSafetyError as exc:
        console.print(f"Evidence error: {exc}")
        raise typer.Exit(code=1) from exc
    except (LookupError, ValueError, OSError) as exc:
        console.print(f"Patient Zero failed: {exc}")
        raise typer.Exit(code=2) from exc

    console.print(f"Events: {len(result.events)}")
    console.print(f"Findings: {len(result.findings)}")
    console.print(f"Correlation hits: {len(result.hits)}")
    if result.warnings:
        console.print(f"Warnings: {len(result.warnings)}")
        if verbose:
            for warning in result.warnings[:20]:
                console.print(f"- {warning}")
    for name, path in result.output_files.items():
        console.print(f"{name}: {path}")
    if result.report_path and "summary.md" not in result.output_files:
        console.print(f"Report: {result.report_path}")
    console.print("Read only: yes")
    console.print(
        "Interpretation: potential initial-access sequences require analyst validation."
    )


if __name__ == "__main__":
    app()
