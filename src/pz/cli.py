"""Command line for the Windows Incident Investigation Suite."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.table import Table

from pz import __version__
from pz.core.store import (
    EVIDENCE_KINDS,
    add_evidence,
    init_case,
    list_evidence,
    list_findings,
    list_timeline,
    load_case,
)
from pz.errors import CloudUploadBlocked, ModuleNotReady, NoMatchError, PzError
from pz.models.schemas import EvidenceKind
from pz.modules.evidence_integrity import verify_evidence
from pz.modules.execution_timeline import build_timeline, correlate_timeline, filter_events
from pz.modules.patient_zero import analyze_patient_zero, reconstruct_initial_access
from pz.modules.ram_to_stix import refuse as refuse_ram
from pz.modules.registry import MODULES
from pz.modules.usb_auditor import refuse as refuse_usb
from pz.reports.generator import generate_report
from pz.safety import assert_cloud_allowed

console = Console()
app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help=(
        "Windows Incident Investigation Suite. "
        "Read-only and offline. Evidence files are parsed and never launched."
    ),
)
case_app = typer.Typer(no_args_is_help=True, help="Create and inspect a local case.")
evidence_app = typer.Typer(no_args_is_help=True, help="Register evidence without opening it as a program.")
timeline_app = typer.Typer(
    no_args_is_help=True,
    help="Timeline Constructor: correlate and reconstruct UTC forensic events.",
)
patient_app = typer.Typer(
    no_args_is_help=True,
    help="Patient Zero: phishing and initial-access reconstruction.",
)
report_app = typer.Typer(no_args_is_help=True, help="Write a local report. Upload stays off.")
app.add_typer(case_app, name="case")
app.add_typer(evidence_app, name="evidence")
app.add_typer(timeline_app, name="timeline")
app.add_typer(patient_app, name="patient-zero")
app.add_typer(report_app, name="report")


def _guard(action):
    try:
        return action()
    except ModuleNotReady as exc:
        console.print(str(exc))
        raise typer.Exit(code=4) from exc
    except CloudUploadBlocked as exc:
        console.print(str(exc))
        raise typer.Exit(code=3) from exc
    except NoMatchError as exc:
        console.print(str(exc))
        raise typer.Exit(code=2) from exc
    except PzError as exc:
        console.print(str(exc))
        raise typer.Exit(code=1) from exc


@app.command("version")
def version() -> None:
    """Print the installed version."""

    console.print(__version__)


@app.command("modules")
def modules() -> None:
    """List modules and whether they are implemented."""

    for spec in MODULES:
        console.print(f"{spec.name}: {spec.status} — {spec.summary}")


@app.command("ram-to-stix")
def ram_to_stix_command() -> None:
    """Reserved. Does not acquire or parse memory."""

    _guard(refuse_ram)


@app.command("usb-auditor")
def usb_auditor_command() -> None:
    """Reserved. Does not query live USB devices."""

    _guard(refuse_usb)


@case_app.command("init")
def case_init(
    name: Annotated[str, typer.Option("--name", help="Short case name.")],
    out: Annotated[Path, typer.Option("--out", help="Directory for the new case.")],
    description: Annotated[str, typer.Option("--description", help="What this case is about.")] = "",
) -> None:
    """Create a local case database. Nothing is uploaded."""

    def action() -> None:
        record = init_case(out, name, description)
        console.print(f"Case: {record.name} ({record.case_id})")
        console.print(f"Directory: {out}")
        console.print("Offline only: yes")

    _guard(action)


@case_app.command("show")
def case_show(
    case_dir: Annotated[Path, typer.Argument(help="Case directory.")],
) -> None:
    """Show counts for a case. Does not read new evidence."""

    def action() -> None:
        record = load_case(case_dir)
        console.print(f"Case: {record.name} ({record.case_id})")
        console.print("Offline only: yes")
        console.print(f"Evidence: {len(list_evidence(case_dir))}")
        console.print(f"Timeline events: {len(list_timeline(case_dir))}")
        console.print(f"Findings: {len(list_findings(case_dir))}")

    _guard(action)


@evidence_app.command("add")
def evidence_add(
    case_dir: Annotated[Path, typer.Argument(help="Case directory.")],
    path: Annotated[Path, typer.Argument(help="Evidence file to hash and register.")],
    kind: Annotated[
        Optional[str],
        typer.Option("--kind", help="execution_json, evtx, or lnk. Guessed from the suffix if omitted."),
    ] = None,
    notes: Annotated[str, typer.Option("--notes", help="Investigator note stored with the record.")] = "",
) -> None:
    """Hash a file and record its path. The file is not launched."""

    def action() -> None:
        chosen: EvidenceKind | None = None
        if kind is not None:
            if kind not in EVIDENCE_KINDS:
                raise PzError("Kind must be execution_json, evtx, or lnk.")
            chosen = kind  # type: ignore[assignment]
        item = add_evidence(case_dir, path, chosen, notes)
        console.print(f"Evidence: {item.evidence_id}")
        console.print(f"Kind: {item.kind}")
        console.print(f"SHA-256: {item.sha256}")
        console.print(f"Bytes: {item.size_bytes}")
        console.print("Read only: yes")

    _guard(action)


@evidence_app.command("verify")
def evidence_verify(
    case_dir: Annotated[Path, typer.Argument(help="Case directory.")],
) -> None:
    """Re-hash registered files and report missing or changed evidence."""

    def action() -> None:
        report = verify_evidence(case_dir)
        if not report.checks:
            console.print("No evidence registered yet.")
            return
        for check in report.checks:
            console.print(
                f"{check.status}: {check.evidence.evidence_id} "
                f"({check.evidence.kind}) {check.evidence.original_path}"
            )
            if check.status != "ok":
                console.print(f"  {check.detail}")
        console.print(f"Checked: {len(report.checks)}")
        console.print(f"Ok: {report.ok_count}")
        console.print(f"Problems: {report.problem_count}")
        console.print("Read only: yes")
        if not report.all_ok:
            raise typer.Exit(code=2)

    _guard(action)


@timeline_app.command("build")
def timeline_build(
    case_dir: Annotated[Path, typer.Argument(help="Case directory.")],
) -> None:
    """Parse registered evidence into a UTC timeline."""

    def action() -> None:
        result = build_timeline(case_dir)
        for error in result.errors:
            console.print(f"Parse error: {error}")
        console.print(f"Timeline events: {len(result.events)}")
        if result.events:
            console.print(f"First (UTC): {result.events[0].timestamp_utc.isoformat()}")
            console.print(f"Last (UTC): {result.events[-1].timestamp_utc.isoformat()}")
        if result.errors and not result.events:
            raise typer.Exit(code=1)

    _guard(action)


@timeline_app.command("show")
def timeline_show(
    case_dir: Annotated[Path, typer.Argument(help="Case directory.")],
    action_filter: Annotated[
        Optional[str],
        typer.Option("--action", help="Only show this action, for example process_start."),
    ] = None,
    host: Annotated[Optional[str], typer.Option("--host", help="Only show this host.")] = None,
    actor: Annotated[Optional[str], typer.Option("--actor", help="Only show this user.")] = None,
    contains: Annotated[
        Optional[str],
        typer.Option("--contains", help="Match target, URL, attachment, or command text."),
    ] = None,
) -> None:
    """Print the stored timeline as a table. Does not re-parse evidence."""

    def action() -> None:
        events = filter_events(
            list_timeline(case_dir),
            action=action_filter,
            host=host,
            actor=actor,
            contains=contains,
        )
        table = Table(title="UTC timeline")
        table.add_column("Time (UTC)")
        table.add_column("Action")
        table.add_column("Host")
        table.add_column("Actor")
        table.add_column("Target")
        table.add_column("Source")
        for event in events:
            table.add_row(
                event.timestamp_utc.isoformat(),
                event.action,
                event.host or "",
                event.actor or "",
                event.target or "",
                event.source,
            )
        console.print(table)
        console.print(f"Events shown: {len(events)}")

    _guard(action)


@timeline_app.command("correlate")
def timeline_correlate(
    case_dir: Annotated[Path, typer.Argument(help="Case directory.")],
) -> None:
    """Link parent/child processes and shared hashes on the stored timeline."""

    def action() -> None:
        result = correlate_timeline(case_dir)
        if not result.links:
            console.print("No correlation links found.")
            return
        for link in result.links:
            console.print(f"{link.kind}: {link.summary}")
        console.print(f"Links: {len(result.links)}")

    _guard(action)


@patient_app.command("analyze")
def patient_zero_analyze(
    case_dir: Annotated[Path, typer.Argument(help="Case directory.")],
    indicator: Annotated[
        str,
        typer.Option("--indicator", help="File name, full path, or SHA-256 of the process image."),
    ],
) -> None:
    """Report the earliest imported process start for an indicator."""

    def action() -> None:
        findings = analyze_patient_zero(case_dir, indicator)
        for finding in findings:
            console.print(f"{finding.severity}: {finding.title}")
            console.print(finding.summary)

    _guard(action)


@patient_app.command("reconstruct")
def patient_zero_reconstruct(
    case_dir: Annotated[Path, typer.Argument(help="Case directory.")],
    indicator: Annotated[
        str,
        typer.Option("--indicator", help="File name, full path, or SHA-256 of the process image."),
    ],
    lookback_hours: Annotated[
        int,
        typer.Option("--lookback-hours", help="Hours before execution to search for delivery stages."),
    ] = 24,
) -> None:
    """Rebuild phishing / delivery stages leading to the earliest matching execution."""

    def action() -> None:
        findings = reconstruct_initial_access(
            case_dir,
            indicator,
            lookback_hours=lookback_hours,
        )
        for finding in findings:
            console.print(f"{finding.severity}: {finding.title}")
            console.print(finding.summary)

    _guard(action)


@report_app.command("generate")
def report_generate(
    case_dir: Annotated[Path, typer.Argument(help="Case directory.")],
    output: Annotated[
        Optional[Path],
        typer.Option("--output", help="Markdown path. Defaults to the case reports directory."),
    ] = None,
) -> None:
    """Write an offline markdown report on this machine."""

    def action() -> None:
        path = generate_report(case_dir, output)
        console.print(f"Report: {path}")
        console.print("Offline only: yes")

    _guard(action)


@report_app.command("upload")
def report_upload(
    case_dir: Annotated[Path, typer.Argument(help="Case directory. It is not read for transfer.")],
    enable_cloud: Annotated[
        bool,
        typer.Option("--enable-cloud", help="Explicit request. This version still refuses network transfer."),
    ] = False,
) -> None:
    """Refuse cloud upload. Case data stays on this machine."""

    def action() -> None:
        load_case(case_dir)
        assert_cloud_allowed(enable_cloud=enable_cloud)

    _guard(action)
