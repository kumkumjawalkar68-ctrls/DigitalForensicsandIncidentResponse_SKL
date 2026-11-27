"""Patient Zero — phishing and initial-access reconstruction.

Reconstructs the earliest observed delivery and execution path from an imported
UTC timeline. Attachments, URLs, and shortcut targets are treated as text
metadata only. Nothing named in the evidence is launched.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from pz.core.ids import new_id
from pz.core.store import list_timeline, replace_findings
from pz.core.values import base_name
from pz.errors import NoMatchError
from pz.logging_config import get_logger
from pz.models.schemas import EvidenceRef, Finding, TimelineEvent

LOGGER = get_logger("pz.patient_zero")

MODULE_NAME = "patient_zero"

# Lab / forensic actions that describe delivery before process execution.
DELIVERY_ACTIONS = frozenset(
    {
        "email_received",
        "url_clicked",
        "attachment_saved",
        "attachment_opened",
        "shortcut_opened",
    }
)


@dataclass(frozen=True)
class AccessStage:
    """One step in an initial-access chain."""

    role: str
    event: TimelineEvent


@dataclass(frozen=True)
class InitialAccessChain:
    indicator: str
    stages: list[AccessStage]

    @property
    def earliest(self) -> TimelineEvent:
        return self.stages[0].event

    @property
    def execution(self) -> TimelineEvent | None:
        for stage in self.stages:
            if stage.role == "execution":
                return stage.event
        return None


def analyze_patient_zero(case_dir: Path, indicator: str) -> list[Finding]:
    """Store patient-zero findings for one indicator (earliest process start)."""

    events = list_timeline(case_dir)
    if not events:
        replace_findings(case_dir, MODULE_NAME, [])
        raise NoMatchError(
            "The timeline is empty. Run `pz timeline build` after adding evidence."
        )
    try:
        findings = identify_patient_zero(events, indicator, events[0].case_id)
    except NoMatchError:
        replace_findings(case_dir, MODULE_NAME, [])
        raise
    replace_findings(case_dir, MODULE_NAME, findings)
    LOGGER.info(
        "patient_zero analyze findings=%s",
        len(findings),
        extra={"case_id": events[0].case_id},
    )
    return findings


def reconstruct_initial_access(
    case_dir: Path,
    indicator: str,
    *,
    lookback_hours: int = 24,
) -> list[Finding]:
    """Rebuild phishing / delivery stages leading to the earliest matching execution.

    lookback_hours limits how far before the first process start delivery events
    are considered on the same host and user. Evidence files are not opened as
    programs.
    """

    events = list_timeline(case_dir)
    if not events:
        replace_findings(case_dir, MODULE_NAME, [])
        raise NoMatchError(
            "The timeline is empty. Run `pz timeline build` after adding evidence."
        )
    try:
        chain = build_initial_access_chain(
            events,
            indicator,
            lookback=timedelta(hours=max(lookback_hours, 1)),
        )
        findings = findings_from_chain(chain, events[0].case_id)
    except NoMatchError:
        replace_findings(case_dir, MODULE_NAME, [])
        raise
    replace_findings(case_dir, MODULE_NAME, findings)
    LOGGER.info(
        "patient_zero reconstruct stages=%s",
        len(chain.stages),
        extra={"case_id": events[0].case_id},
    )
    return findings


def matching_process_starts(events: list[TimelineEvent], indicator: str) -> list[TimelineEvent]:
    """Process starts whose file name, path, or SHA-256 equals the indicator."""

    needle = indicator.strip()
    if not needle:
        return []
    digest = _is_sha256(needle)
    matched: list[TimelineEvent] = []
    for event in events:
        if event.action != "process_start":
            continue
        if digest:
            if event.details.get("sha256", "").casefold() == needle.casefold():
                matched.append(event)
            continue
        target = event.target or ""
        names = {target.casefold(), base_name(target).casefold()}
        if needle.casefold() in names:
            matched.append(event)
    matched.sort(key=lambda event: (event.timestamp_utc, event.event_id))
    return matched


def find_parent(event: TimelineEvent, events: list[TimelineEvent]) -> TimelineEvent | None:
    """Closest earlier process start on the same host whose pid equals this ppid."""

    ppid = event.details.get("ppid", "")
    if not ppid:
        return None
    candidates = [
        other
        for other in events
        if other.action == "process_start"
        and other.host == event.host
        and other.details.get("pid") == ppid
        and other.timestamp_utc <= event.timestamp_utc
        and other.event_id != event.event_id
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda other: (other.timestamp_utc, other.event_id))


def walk_process_ancestry(
    event: TimelineEvent,
    events: list[TimelineEvent],
    *,
    limit: int = 16,
) -> list[TimelineEvent]:
    """Walk parent process starts from child toward older ancestors."""

    chain = [event]
    current = event
    seen = {event.event_id}
    for _ in range(limit):
        parent = find_parent(current, events)
        if parent is None or parent.event_id in seen:
            break
        chain.append(parent)
        seen.add(parent.event_id)
        current = parent
    chain.reverse()
    return chain


def preceding_delivery_events(
    execution: TimelineEvent,
    events: list[TimelineEvent],
    lookback: timedelta,
) -> list[TimelineEvent]:
    """Delivery-stage events on the same host/user before execution."""

    window_start = execution.timestamp_utc - lookback
    selected: list[TimelineEvent] = []
    for event in events:
        if event.action not in DELIVERY_ACTIONS:
            continue
        if event.timestamp_utc < window_start or event.timestamp_utc > execution.timestamp_utc:
            continue
        if execution.host and event.host and event.host != execution.host:
            continue
        if execution.actor and event.actor and event.actor.casefold() != execution.actor.casefold():
            continue
        selected.append(event)
    selected.sort(key=lambda event: (event.timestamp_utc, event.event_id))
    return selected


def build_initial_access_chain(
    events: list[TimelineEvent],
    indicator: str,
    *,
    lookback: timedelta,
) -> InitialAccessChain:
    matched = matching_process_starts(events, indicator)
    if not matched:
        raise NoMatchError(
            f"No process start in the timeline matches {indicator!r}. "
            "Check the indicator, or build the timeline after adding evidence."
        )
    execution = matched[0]
    delivery = preceding_delivery_events(execution, events, lookback)
    ancestry = walk_process_ancestry(execution, events)

    stages: list[AccessStage] = []
    for event in delivery:
        stages.append(AccessStage(role=_delivery_role(event), event=event))
    for event in ancestry:
        role = "execution" if event.event_id == execution.event_id else "parent_process"
        # Avoid duplicating an ancestry node already listed as delivery.
        if any(stage.event.event_id == event.event_id for stage in stages):
            continue
        stages.append(AccessStage(role=role, event=event))

    if not any(stage.role == "execution" for stage in stages):
        stages.append(AccessStage(role="execution", event=execution))

    stages.sort(key=lambda stage: (stage.event.timestamp_utc, stage.event.event_id))
    return InitialAccessChain(indicator=indicator, stages=stages)


def identify_patient_zero(
    events: list[TimelineEvent],
    indicator: str,
    case_id: str,
) -> list[Finding]:
    """Earliest observed process start for an indicator.

    This reports what the imported artifacts show. It does not decide that a
    file is malicious, and it does not open the program that was named.
    """

    matched = matching_process_starts(events, indicator)
    if not matched:
        raise NoMatchError(
            f"No process start in the timeline matches {indicator!r}. "
            "Check the indicator, or build the timeline after adding evidence."
        )

    earliest = matched[0]
    parent = find_parent(earliest, events)
    parent_image = earliest.details.get("parent_image") or (parent.target if parent else "")
    findings = [
        Finding(
            finding_id=new_id("FD"),
            case_id=case_id,
            module=MODULE_NAME,
            title="Earliest observed process start",
            severity="high",
            summary=(
                f"The earliest imported process start matching {indicator} is "
                f"{earliest.target or 'unknown'} at {earliest.timestamp_utc.isoformat()}."
            ),
            timestamp_utc=earliest.timestamp_utc,
            evidence_refs=list(earliest.evidence_refs),
            attributes=_attributes(earliest, indicator, len(matched), parent_image),
        )
    ]
    if parent_image or parent is not None:
        parent_refs: list[EvidenceRef] = list(earliest.evidence_refs)
        if parent is not None:
            parent_refs.extend(parent.evidence_refs)
        findings.append(
            Finding(
                finding_id=new_id("FD"),
                case_id=case_id,
                module=MODULE_NAME,
                title="Parent context for earliest execution",
                severity="medium",
                summary=(
                    f"The earliest matching process was observed with parent "
                    f"{parent_image or 'unknown'}."
                ),
                timestamp_utc=parent.timestamp_utc if parent else earliest.timestamp_utc,
                evidence_refs=parent_refs,
                attributes={
                    "indicator": indicator,
                    "parent_image": parent_image,
                    "parent_pid": parent.details.get("pid", "") if parent else "",
                    "child_image": earliest.target or "",
                    "child_pid": earliest.details.get("pid", ""),
                },
            )
        )
    return findings


def findings_from_chain(chain: InitialAccessChain, case_id: str) -> list[Finding]:
    findings: list[Finding] = []
    stage_lines = []
    all_refs: list[EvidenceRef] = []
    for index, stage in enumerate(chain.stages, start=1):
        event = stage.event
        label = _stage_label(stage)
        stage_lines.append(
            f"{index}. [{stage.role}] {event.timestamp_utc.isoformat()} "
            f"{event.action} {event.target or ''}".strip()
        )
        all_refs.extend(event.evidence_refs)
        findings.append(
            Finding(
                finding_id=new_id("FD"),
                case_id=case_id,
                module=MODULE_NAME,
                title=f"Initial-access stage: {label}",
                severity="high" if stage.role in {"execution", "email_received"} else "medium",
                summary=_stage_summary(stage),
                timestamp_utc=event.timestamp_utc,
                evidence_refs=list(event.evidence_refs),
                attributes={
                    "indicator": chain.indicator,
                    "role": stage.role,
                    "action": event.action,
                    "target": event.target or "",
                    "host": event.host or "",
                    "user": event.actor or "",
                    "email_from": event.details.get("email_from", ""),
                    "email_subject": event.details.get("email_subject", ""),
                    "url": event.details.get("url", ""),
                    "attachment_name": event.details.get("attachment_name", ""),
                    "parent_image": event.details.get("parent_image", ""),
                    "pid": event.details.get("pid", ""),
                    "ppid": event.details.get("ppid", ""),
                    "sha256": event.details.get("sha256", ""),
                    "stage_index": str(index),
                },
            )
        )

    findings.insert(
        0,
        Finding(
            finding_id=new_id("FD"),
            case_id=case_id,
            module=MODULE_NAME,
            title="Initial-access chain reconstructed",
            severity="high",
            summary=(
                f"Reconstructed {len(chain.stages)} stage(s) leading to "
                f"{chain.indicator}. Evidence files were not executed. "
                + " | ".join(stage_lines)
            ),
            timestamp_utc=chain.earliest.timestamp_utc,
            evidence_refs=all_refs,
            attributes={
                "indicator": chain.indicator,
                "stage_count": str(len(chain.stages)),
                "first_action": chain.stages[0].event.action if chain.stages else "",
                "execution_image": (chain.execution.target if chain.execution else "") or "",
            },
        ),
    )
    return findings


def _delivery_role(event: TimelineEvent) -> str:
    if event.details.get("stage"):
        return str(event.details["stage"])
    return event.action


def _stage_label(stage: AccessStage) -> str:
    mapping = {
        "email_received": "phishing email received",
        "url_clicked": "url clicked",
        "attachment_saved": "attachment saved",
        "attachment_opened": "attachment opened",
        "shortcut_opened": "shortcut opened",
        "parent_process": "parent process",
        "execution": "patient-zero execution",
    }
    return mapping.get(stage.role, stage.role.replace("_", " "))


def _stage_summary(stage: AccessStage) -> str:
    event = stage.event
    extras = []
    if event.details.get("email_from"):
        extras.append(f"from {event.details['email_from']}")
    if event.details.get("email_subject"):
        extras.append(f"subject {event.details['email_subject']!r}")
    if event.details.get("url"):
        extras.append(f"url {event.details['url']}")
    if event.details.get("attachment_name"):
        extras.append(f"attachment {event.details['attachment_name']}")
    extra_text = f" ({', '.join(extras)})" if extras else ""
    return (
        f"{_stage_label(stage).capitalize()} at {event.timestamp_utc.isoformat()}: "
        f"{event.action} {event.target or 'unknown'}{extra_text}."
    )


def _attributes(
    event: TimelineEvent,
    indicator: str,
    match_count: int,
    parent_image: str,
) -> dict[str, str]:
    return {
        "indicator": indicator,
        "image": event.target or "",
        "sha256": event.details.get("sha256", ""),
        "pid": event.details.get("pid", ""),
        "ppid": event.details.get("ppid", ""),
        "parent_image": parent_image,
        "host": event.host or "",
        "user": event.actor or "",
        "command_line": event.details.get("command_line", ""),
        "match_count": str(match_count),
    }


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and all(character in "0123456789abcdefABCDEF" for character in value)
