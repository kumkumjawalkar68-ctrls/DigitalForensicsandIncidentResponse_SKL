"""Endpoint behaviour correlation and explainable detection rules.

Rules produce analyst-review findings. Matching a pattern is not a malware
verdict. Process GUID is preferred over PID when linking activity.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from common.timeline_schema import Finding, TimelineEvent
from modules.patient_zero.process_tree import ProcessTreeResult
from modules.patient_zero.sysmon_events import StructuredEndpointEvent

SCRIPT_INTERPRETERS = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
}

USER_WRITABLE_MARKERS = (
    "\\users\\",
    "\\appdata\\",
    "\\temp\\",
    "\\downloads\\",
    "\\public\\",
    "/users/",
    "/tmp/",
)


@dataclass
class BehaviourFinding:
    """One explainable behavioural observation."""

    rule: str
    title: str
    explanation: str
    confidence: str
    process_key: str
    event_ids: list[str] = field(default_factory=list)
    source_paths: list[str] = field(default_factory=list)
    evidence_class: str = "directly_observed"  # or correlated / hypothesis


@dataclass
class BehaviourAnalysis:
    endpoint_events: list[StructuredEndpointEvent]
    timeline: list[TimelineEvent]
    process_timelines: dict[str, list[TimelineEvent]]
    findings: list[BehaviourFinding]
    finding_models: list[Finding]
    warnings: list[str] = field(default_factory=list)


def analyse_behaviour(
    endpoint_events: list[StructuredEndpointEvent],
    tree: ProcessTreeResult,
    *,
    case_id: str = "",
) -> BehaviourAnalysis:
    """Correlate endpoint activity per process and apply review rules."""

    process_timelines: dict[str, list[TimelineEvent]] = {key: [] for key in tree.nodes}
    orphan_events: list[TimelineEvent] = []
    warnings: list[str] = list(tree.warnings)

    for event in endpoint_events:
        key = _link_to_process(event, tree)
        tl = event.timeline_event
        if key is None:
            orphan_events.append(tl)
            continue
        process_timelines.setdefault(key, []).append(tl)

    if orphan_events:
        warnings.append(
            f"{len(orphan_events)} endpoint event(s) could not be linked to a "
            "reconstructed process (missing ProcessGuid/PID create context)."
        )

    for key in process_timelines:
        process_timelines[key].sort(
            key=lambda item: item.timestamp_utc or datetime.min.replace(tzinfo=timezone.utc)
        )

    findings = []
    findings.extend(_rule_unexpected_children(tree))
    findings.extend(_rule_script_interpreters(tree))
    findings.extend(_rule_user_writable_execution(tree))
    findings.extend(_rule_file_create_then_execute(endpoint_events, tree))
    findings.extend(_rule_registry_activity(endpoint_events, tree))
    findings.extend(_rule_network_from_suspicious(endpoint_events, tree))
    findings.extend(_rule_process_access_remote_thread(endpoint_events, tree))

    models = [
        Finding(
            finding_id=f"FD-{uuid4().hex[:12]}",
            case_id=case_id,
            module="patient_zero.behaviour",
            title=item.title,
            severity="medium" if item.confidence != "low" else "low",
            summary=(
                f"{item.explanation} "
                f"(rule={item.rule}, confidence={item.confidence}, "
                f"evidence_class={item.evidence_class}). "
                "This is not a determination that the activity is malicious."
            ),
            attributes={
                "rule": item.rule,
                "confidence": item.confidence,
                "process_key": item.process_key,
                "event_ids": ",".join(item.event_ids),
                "source_paths": " | ".join(item.source_paths),
                "evidence_class": item.evidence_class,
            },
        )
        for item in findings
    ]

    timeline = [event.timeline_event for event in endpoint_events]
    timeline.sort(
        key=lambda item: item.timestamp_utc or datetime.min.replace(tzinfo=timezone.utc)
    )
    return BehaviourAnalysis(
        endpoint_events=endpoint_events,
        timeline=timeline,
        process_timelines=process_timelines,
        findings=findings,
        finding_models=models,
        warnings=warnings,
    )


def correlate_with_initial_access(
    download_events: list[TimelineEvent],
    tree: ProcessTreeResult,
    *,
    lookback: timedelta = timedelta(hours=24),
    case_id: str = "",
) -> list[Finding]:
    """Correlate downloads with later process image paths when evidence supports it."""

    findings: list[Finding] = []
    for download in download_events:
        if download.action != "file_downloaded" or download.timestamp_utc is None:
            continue
        download_path = (download.target or "").casefold()
        download_name = Path((download.target or "").replace("\\", "/")).name.casefold()
        if not download_path and not download_name:
            continue
        for node in tree.nodes.values():
            image = node.image.casefold()
            if not image:
                continue
            matched = image == download_path or Path(image.replace("\\", "/")).name == download_name
            if not matched:
                continue
            if node.created_utc is None:
                continue
            if not (download.timestamp_utc <= node.created_utc <= download.timestamp_utc + lookback):
                continue
            findings.append(
                Finding(
                    finding_id=f"FD-{uuid4().hex[:12]}",
                    case_id=case_id,
                    module="patient_zero.behaviour",
                    title="Correlated download and process image path",
                    severity="medium",
                    summary=(
                        "A downloaded file path/name matches a later process image path "
                        "within the lookback window. Correlated evidence requiring analyst "
                        "validation — this does not by itself prove the download caused execution."
                    ),
                    timestamp_utc=node.created_utc,
                    attributes={
                        "evidence_class": "correlated",
                        "download_event_id": download.event_id,
                        "download_path": download.target or "",
                        "process_image": node.image,
                        "process_key": node.key,
                        "process_created_utc": node.created_utc.isoformat(),
                        "source_paths": " | ".join(
                            dict.fromkeys([download.source_path, *node.source_paths])
                        ),
                    },
                )
            )
    return findings


def _link_to_process(
    event: StructuredEndpointEvent,
    tree: ProcessTreeResult,
) -> str | None:
    if event.process_guid:
        key = f"guid:{event.process_guid.casefold()}"
        if key in tree.nodes:
            return key
    stamp = event.timeline_event.timestamp_utc
    if not event.process_id or stamp is None:
        return None
    candidates = [
        node
        for node in tree.nodes.values()
        if node.process_id == event.process_id
        and node.created_utc is not None
        and node.created_utc <= stamp
        and (node.terminated_utc is None or node.terminated_utc >= stamp)
    ]
    if len(candidates) == 1:
        return candidates[0].key
    return None


def _rule_unexpected_children(tree: ProcessTreeResult) -> list[BehaviourFinding]:
    findings: list[BehaviourFinding] = []
    for node in tree.nodes.values():
        if not node.children:
            continue
        parent_name = node.process_name.casefold()
        for child_key in node.children:
            child = tree.nodes[child_key]
            child_name = child.process_name.casefold()
            if parent_name in {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"} and child_name in SCRIPT_INTERPRETERS | {
                "cmd.exe",
                "powershell.exe",
            }:
                findings.append(
                    BehaviourFinding(
                        rule="office_spawns_script_interpreter",
                        title="Office process spawned a script interpreter",
                        explanation=(
                            f"{node.image} spawned {child.image}. Unusual child process "
                            "pattern for analyst review."
                        ),
                        confidence="medium",
                        process_key=node.key,
                        event_ids=list(dict.fromkeys(node.source_event_ids + child.source_event_ids)),
                        source_paths=list(dict.fromkeys(node.source_paths + child.source_paths)),
                        evidence_class="directly_observed",
                    )
                )
            if child_name and child_name == parent_name and child.image.casefold() != node.image.casefold():
                findings.append(
                    BehaviourFinding(
                        rule="same_name_different_path_child",
                        title="Child process reuses parent name from another path",
                        explanation=(
                            f"Parent {node.image} spawned same-named child {child.image}."
                        ),
                        confidence="low",
                        process_key=child.key,
                        event_ids=child.source_event_ids,
                        source_paths=child.source_paths,
                    )
                )
    return findings


def _rule_script_interpreters(tree: ProcessTreeResult) -> list[BehaviourFinding]:
    findings: list[BehaviourFinding] = []
    for node in tree.nodes.values():
        if node.process_name.casefold() not in SCRIPT_INTERPRETERS:
            continue
        parent = tree.nodes.get(node.parent_key or "")
        parent_name = parent.process_name.casefold() if parent else ""
        if parent_name in {"explorer.exe", "userinit.exe", "services.exe", ""}:
            continue
        findings.append(
            BehaviourFinding(
                rule="script_interpreter_unusual_parent",
                title="Script interpreter launched by unusual parent",
                explanation=(
                    f"{node.image} was launched by {node.parent_image or 'unresolved parent'}. "
                    "Review whether this parent/child pair is expected."
                ),
                confidence="medium",
                process_key=node.key,
                event_ids=node.source_event_ids,
                source_paths=node.source_paths,
            )
        )
    return findings


def _rule_user_writable_execution(tree: ProcessTreeResult) -> list[BehaviourFinding]:
    findings: list[BehaviourFinding] = []
    for node in tree.nodes.values():
        image = node.image.casefold()
        if any(marker in image for marker in USER_WRITABLE_MARKERS) and image.endswith(".exe"):
            findings.append(
                BehaviourFinding(
                    rule="execution_from_user_writable_path",
                    title="Process executed from a user-writable location",
                    explanation=(
                        f"{node.image} appears to execute from a user-writable path "
                        f"with command line: {node.command_line or '[none recorded]'}."
                    ),
                    confidence="medium",
                    process_key=node.key,
                    event_ids=node.source_event_ids,
                    source_paths=node.source_paths,
                )
            )
    return findings


def _rule_file_create_then_execute(
    endpoint_events: list[StructuredEndpointEvent],
    tree: ProcessTreeResult,
) -> list[BehaviourFinding]:
    findings: list[BehaviourFinding] = []
    creates = [event for event in endpoint_events if event.sysmon_id == "11"]
    for create in creates:
        created_path = (create.target_filename or "").casefold()
        created_at = create.timeline_event.timestamp_utc
        if not created_path or created_at is None:
            continue
        for node in tree.nodes.values():
            if node.image.casefold() != created_path:
                continue
            if node.created_utc is None:
                continue
            if created_at <= node.created_utc <= created_at + timedelta(hours=1):
                findings.append(
                    BehaviourFinding(
                        rule="file_create_then_execute",
                        title="Executable created shortly before process execution",
                        explanation=(
                            f"File create for {create.target_filename} precedes execution of "
                            f"{node.image}. Correlated observation for analyst review."
                        ),
                        confidence="medium",
                        process_key=node.key,
                        event_ids=[create.timeline_event.event_id, *node.source_event_ids],
                        source_paths=list(
                            dict.fromkeys(
                                [create.timeline_event.source_path, *node.source_paths]
                            )
                        ),
                        evidence_class="correlated",
                    )
                )
    return findings


def _rule_registry_activity(
    endpoint_events: list[StructuredEndpointEvent],
    tree: ProcessTreeResult,
) -> list[BehaviourFinding]:
    findings: list[BehaviourFinding] = []
    for event in endpoint_events:
        if event.sysmon_id not in {"12", "13", "14"}:
            continue
        obj = (event.target_object or "").casefold()
        interesting = any(
            marker in obj
            for marker in (
                r"\currentversion\run",
                r"\services\\",
                r"\winlogon\\",
                r"\image file execution options\\",
            )
        )
        if not interesting:
            continue
        key = _link_to_process(event, tree) or ""
        findings.append(
            BehaviourFinding(
                rule="interesting_registry_modification",
                title="Registry modification that may warrant investigation",
                explanation=(
                    f"Registry event on {event.target_object} by "
                    f"{event.image or 'unknown process'}."
                ),
                confidence="medium",
                process_key=key,
                event_ids=[event.timeline_event.event_id],
                source_paths=[event.timeline_event.source_path],
            )
        )
    return findings


def _rule_network_from_suspicious(
    endpoint_events: list[StructuredEndpointEvent],
    tree: ProcessTreeResult,
) -> list[BehaviourFinding]:
    findings: list[BehaviourFinding] = []
    suspicious_keys = {
        node.key
        for node in tree.nodes.values()
        if any(marker in node.image.casefold() for marker in USER_WRITABLE_MARKERS)
    }
    for event in endpoint_events:
        if event.sysmon_id not in {"3", "22"}:
            continue
        key = _link_to_process(event, tree)
        if key is None or key not in suspicious_keys:
            continue
        findings.append(
            BehaviourFinding(
                rule="network_from_user_writable_process",
                title="Network/DNS activity from process in user-writable path",
                explanation=(
                    f"{event.timeline_event.description}. Linked via "
                    f"{'ProcessGuid' if event.process_guid else 'PID+time'}."
                ),
                confidence="medium",
                process_key=key,
                event_ids=[event.timeline_event.event_id],
                source_paths=[event.timeline_event.source_path],
                evidence_class="correlated",
            )
        )
    return findings


def _rule_process_access_remote_thread(
    endpoint_events: list[StructuredEndpointEvent],
    tree: ProcessTreeResult,
) -> list[BehaviourFinding]:
    findings: list[BehaviourFinding] = []
    for event in endpoint_events:
        if event.sysmon_id not in {"8", "10"}:
            continue
        key = _link_to_process(event, tree) or ""
        findings.append(
            BehaviourFinding(
                rule="process_access_or_remote_thread",
                title="Process access / remote thread event for analyst review",
                explanation=event.timeline_event.description,
                confidence="low",
                process_key=key,
                event_ids=[event.timeline_event.event_id],
                source_paths=[event.timeline_event.source_path],
            )
        )
    return findings
