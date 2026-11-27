"""Process tree reconstruction from Sysmon / Security process events.

Identifier preference:

1. Sysmon ProcessGuid / ParentProcessGuid
2. PID + process creation time
3. Parent PID with temporal context (marked unresolved when ambiguous)

Windows PID reuse is handled by never keying solely on PID.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from modules.patient_zero.sysmon_events import StructuredEndpointEvent


@dataclass
class ProcessNode:
    """One reconstructed process."""

    key: str
    process_guid: str
    process_id: str
    image: str
    process_name: str
    command_line: str
    parent_process_guid: str
    parent_process_id: str
    parent_image: str
    parent_key: str | None
    parent_resolved: bool
    created_utc: datetime | None
    terminated_utc: datetime | None
    user: str
    hashes: str
    source_event_ids: list[str] = field(default_factory=list)
    source_paths: list[str] = field(default_factory=list)
    children: list[str] = field(default_factory=list)
    unresolved_reason: str = ""


@dataclass
class ProcessTreeResult:
    """Inventory and tree edges for reporting."""

    nodes: dict[str, ProcessNode]
    roots: list[str]
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "roots": self.roots,
            "warnings": self.warnings,
            "processes": {
                key: {
                    "process_guid": node.process_guid,
                    "process_id": node.process_id,
                    "image": node.image,
                    "process_name": node.process_name,
                    "command_line": node.command_line,
                    "parent_process_guid": node.parent_process_guid,
                    "parent_process_id": node.parent_process_id,
                    "parent_image": node.parent_image,
                    "parent_key": node.parent_key,
                    "parent_resolved": node.parent_resolved,
                    "created_utc": node.created_utc.isoformat() if node.created_utc else None,
                    "terminated_utc": (
                        node.terminated_utc.isoformat() if node.terminated_utc else None
                    ),
                    "user": node.user,
                    "hashes": node.hashes,
                    "source_event_ids": node.source_event_ids,
                    "source_paths": node.source_paths,
                    "children": node.children,
                    "unresolved_reason": node.unresolved_reason,
                }
                for key, node in self.nodes.items()
            },
        }


def reconstruct_process_tree(
    endpoint_events: list[StructuredEndpointEvent],
) -> ProcessTreeResult:
    """Build a process inventory and parent/child edges from endpoint events."""

    creates = [event for event in endpoint_events if event.sysmon_id in {"1", "4688"}]
    terminates = [event for event in endpoint_events if event.sysmon_id == "5"]
    warnings: list[str] = []
    nodes: dict[str, ProcessNode] = {}

    for event in creates:
        key = _process_key(event)
        created = event.timeline_event.timestamp_utc
        node = nodes.get(key)
        if node is None:
            nodes[key] = ProcessNode(
                key=key,
                process_guid=event.process_guid,
                process_id=event.process_id,
                image=event.image,
                process_name=_name(event.image),
                command_line=event.command_line,
                parent_process_guid=event.parent_process_guid,
                parent_process_id=event.parent_process_id,
                parent_image=event.parent_image,
                parent_key=None,
                parent_resolved=False,
                created_utc=created,
                terminated_utc=None,
                user=event.user,
                hashes=event.hashes,
                source_event_ids=[event.timeline_event.event_id],
                source_paths=[event.timeline_event.source_path],
            )
        else:
            node.source_event_ids.append(event.timeline_event.event_id)
            if event.timeline_event.source_path not in node.source_paths:
                node.source_paths.append(event.timeline_event.source_path)
            if not node.command_line and event.command_line:
                node.command_line = event.command_line
            if node.created_utc is None:
                node.created_utc = created

    # Attach terminations by GUID first, then PID + temporal window.
    for event in terminates:
        matched = _match_existing(nodes, event)
        if matched is None:
            warnings.append(
                f"Termination event {event.timeline_event.event_id} could not be "
                "linked to a process create (PID reuse or missing create event)."
            )
            continue
        stamp = event.timeline_event.timestamp_utc
        if stamp and (matched.terminated_utc is None or stamp > matched.terminated_utc):
            matched.terminated_utc = stamp
        matched.source_event_ids.append(event.timeline_event.event_id)

    # Resolve parents.
    for node in nodes.values():
        parent_key, resolved, reason = _resolve_parent(node, nodes)
        node.parent_key = parent_key
        node.parent_resolved = resolved
        node.unresolved_reason = reason
        if parent_key and parent_key in nodes and node.key not in nodes[parent_key].children:
            nodes[parent_key].children.append(node.key)

    roots = [key for key, node in nodes.items() if not node.parent_key]
    return ProcessTreeResult(nodes=nodes, roots=roots, warnings=warnings)


def render_tree_lines(tree: ProcessTreeResult) -> list[str]:
    """Render ASCII process trees for markdown reports."""

    lines: list[str] = []
    for root in sorted(tree.roots, key=lambda key: tree.nodes[key].created_utc or datetime.min.replace(tzinfo=timezone.utc)):
        lines.extend(_render_node(tree, root, prefix=""))
    return lines


def _render_node(tree: ProcessTreeResult, key: str, *, prefix: str) -> list[str]:
    node = tree.nodes[key]
    stamp = node.created_utc.isoformat() if node.created_utc else "n/a"
    label = f"{node.process_name or node.image or 'unknown'} pid={node.process_id or '?'} @ {stamp}"
    if not node.parent_resolved and node.parent_process_id:
        label += f" [parent unresolved: {node.unresolved_reason}]"
    lines = [f"{prefix}{label}"]
    for child in node.children:
        lines.extend(_render_node(tree, child, prefix=prefix + "  "))
    return lines


def _process_key(event: StructuredEndpointEvent) -> str:
    if event.process_guid:
        return f"guid:{event.process_guid.casefold()}"
    created = (
        event.timeline_event.timestamp_utc.isoformat()
        if event.timeline_event.timestamp_utc
        else event.timeline_event.timestamp_original
    )
    if event.process_id and created:
        return f"pidtime:{event.process_id}:{created}:{_name(event.image)}"
    if event.process_id:
        return f"pid_only:{event.process_id}:{event.timeline_event.event_id}"
    return f"event:{event.timeline_event.event_id}"


def _match_existing(
    nodes: dict[str, ProcessNode],
    event: StructuredEndpointEvent,
) -> ProcessNode | None:
    if event.process_guid:
        key = f"guid:{event.process_guid.casefold()}"
        if key in nodes:
            return nodes[key]
    stamp = event.timeline_event.timestamp_utc
    candidates = [
        node
        for node in nodes.values()
        if node.process_id == event.process_id and event.process_id
    ]
    if not candidates:
        return None
    if stamp is None:
        return None
    # Prefer processes created before termination and not already terminated earlier.
    viable = [
        node
        for node in candidates
        if node.created_utc is not None and node.created_utc <= stamp
    ]
    if not viable:
        return None
    return max(viable, key=lambda node: node.created_utc or datetime.min.replace(tzinfo=timezone.utc))


def _resolve_parent(
    node: ProcessNode,
    nodes: dict[str, ProcessNode],
) -> tuple[str | None, bool, str]:
    if node.parent_process_guid:
        key = f"guid:{node.parent_process_guid.casefold()}"
        if key in nodes:
            return key, True, ""
        return None, False, "parent ProcessGuid not present in process-create evidence"

    if not node.parent_process_id:
        return None, False, "no parent process identifiers available"

    candidates = [
        other
        for other in nodes.values()
        if other.process_id == node.parent_process_id and other.key != node.key
    ]
    if not candidates:
        return None, False, "parent PID not found among process-create events"

    if node.created_utc is None:
        return None, False, "child creation time missing; refusing PID-only parent link"

    viable = [
        other
        for other in candidates
        if other.created_utc is not None
        and other.created_utc <= node.created_utc
        and (other.terminated_utc is None or other.terminated_utc >= node.created_utc)
    ]
    if len(viable) == 1:
        return viable[0].key, True, ""
    if not viable:
        return None, False, "no temporally valid parent for parent PID (possible PID reuse)"
    # Multiple viable parents — do not fabricate.
    return None, False, "ambiguous parent PID candidates (possible PID reuse)"


def _name(image: str) -> str:
    if not image:
        return ""
    return Path(image.replace("\\", "/")).name
