"""Typer CLI for the Patient Zero module."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console

from modules.patient_zero.main import run_patient_zero

console = Console()
app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help=(
        "Patient Zero: phishing and initial-access reconstruction. "
        "Evidence is read-only and never executed."
    ),
)


@app.command("reconstruct")
def reconstruct(
    indicator: Annotated[str, typer.Option("--indicator", help="URL, file name, or path fragment.")],
    browser_history: Annotated[
        Optional[Path],
        typer.Option("--browser-history", help="Browser history JSON or Chromium History DB."),
    ] = None,
    downloads: Annotated[
        Optional[Path],
        typer.Option("--downloads", help="Downloads JSON or Chromium History DB."),
    ] = None,
    shortcut: Annotated[
        Optional[list[Path]],
        typer.Option("--shortcut", help="Windows .lnk evidence file. Repeatable."),
    ] = None,
    lookback_hours: Annotated[int, typer.Option("--lookback-hours")] = 24,
    report: Annotated[
        Optional[Path],
        typer.Option("--report", help="Optional local markdown report path."),
    ] = None,
) -> None:
    """Parse artifacts and reconstruct an initial-access chain."""

    if not browser_history and not downloads and not shortcut:
        console.print("Provide at least one of --browser-history, --downloads, or --shortcut.")
        raise typer.Exit(code=1)
    try:
        result = run_patient_zero(
            indicator=indicator,
            browser_history=browser_history,
            downloads=downloads,
            shortcuts=shortcut or [],
            lookback_hours=lookback_hours,
            report_path=report,
        )
    except (LookupError, ValueError) as exc:
        console.print(str(exc))
        raise typer.Exit(code=2) from exc

    for finding in result.findings:
        console.print(f"{finding.severity}: {finding.title}")
        console.print(finding.summary)
    console.print(f"Events: {len(result.events)}")
    if result.report_path:
        console.print(f"Report: {result.report_path}")
    console.print("Read only: yes")
