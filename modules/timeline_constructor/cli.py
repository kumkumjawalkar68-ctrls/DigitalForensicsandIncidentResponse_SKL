"""Typer CLI for the Timeline Constructor module."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.table import Table

from modules.timeline_constructor.main import build_timeline

console = Console()
app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help=(
        "Timeline Constructor: forensic event correlation and reconstruction. "
        "Evidence is read-only and never executed."
    ),
)


@app.command("build")
def build(
    evidence: Annotated[
        list[Path],
        typer.Argument(help="One or more evidence files to ingest read-only."),
    ],
    report: Annotated[
        Optional[Path],
        typer.Option("--report", help="Optional local markdown report path."),
    ] = None,
    source_timezone: Annotated[
        Optional[str],
        typer.Option(
            "--source-timezone",
            help=(
                "IANA timezone for timezone-naive source timestamps "
                "(example: Asia/Kolkata). Not applied when timestamps already include a zone."
            ),
        ),
    ] = None,
) -> None:
    """Ingest evidence, normalize a UTC timeline, and correlate events."""

    result = build_timeline(
        evidence,
        report_path=report,
        source_timezone=source_timezone,
    )
    table = Table(title="UTC timeline")
    table.add_column("Time (UTC)")
    table.add_column("Action")
    table.add_column("Target")
    table.add_column("Source")
    for event in result.events:
        table.add_row(
            event.timestamp_utc.isoformat(),
            event.action,
            event.target or "",
            event.source,
        )
    console.print(table)
    console.print(f"Events: {len(result.events)}")
    console.print(f"Links: {len(result.links)}")
    for link in result.links:
        console.print(f"{link.kind}: {link.summary}")
    if result.report_path:
        console.print(f"Report: {result.report_path}")
    console.print("Read only: yes")
