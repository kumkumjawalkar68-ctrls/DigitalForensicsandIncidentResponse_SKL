"""Correlate browser, download, and shortcut events into an access chain.

Correlation is temporal and path/URL based. It does not execute any artifact
named in the evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from common.timeline_schema import Finding, TimelineEvent


DELIVERY_ACTIONS = frozenset(
    {
        "url_visited",
        "url_clicked",
        "file_downloaded",
        "attachment_saved",
        "shortcut_opened",
        "email_received",
        "process_start",
    }
)


@dataclass(frozen=True)
class AccessStage:
    """One ordered step in a reconstructed initial-access path."""

    role: str
    event: TimelineEvent


@dataclass(frozen=True)
class AccessChain:
    """Ordered delivery and execution stages for one indicator."""

    indicator: str
    stages: list[AccessStage]


def _base_name(path: str) -> str:
    return Path(path.replace("\\", "/")).name.casefold()


def reconstruct_access_chain(
    events: list[TimelineEvent],
    indicator: str,
    *,
    lookback: timedelta = timedelta(hours=24),
) -> AccessChain:
    """Build a phishing / initial-access chain ending at the indicator.

    The indicator may match a process image, download path, shortcut name,
    attachment name, or URL fragment. Matching is case-insensitive on the
    basename or full target string.
    """

    needle = indicator.strip()
    if not needle:
        raise ValueError("Indicator cannot be empty.")

    ordered = sorted(events, key=lambda event: (event.timestamp_utc, event.event_id))
    anchors = [event for event in ordered if _matches(event, needle)]
    if not anchors:
        raise LookupError(f"No timeline event matches indicator {indicator!r}.")

    # Prefer execution, then download/shortcut artifacts, then earliest other match.
    priority = {
        "process_start": 0,
        "file_downloaded": 1,
        "shortcut_opened": 1,
        "attachment_saved": 2,
    }
    anchor = sorted(
        anchors,
        key=lambda event: (
            priority.get(event.action, 3),
            event.timestamp_utc,
            event.event_id,
        ),
    )[0]
    window_start = anchor.timestamp_utc - lookback

    preceding = [
        event
        for event in ordered
        if event.action in DELIVERY_ACTIONS
        and window_start <= event.timestamp_utc <= anchor.timestamp_utc
        and _same_context(anchor, event)
    ]

    stages: list[AccessStage] = []
    seen: set[str] = set()
    for event in preceding:
        if event.event_id in seen:
            continue
        seen.add(event.event_id)
        stages.append(AccessStage(role=_role_for(event, anchor), event=event))
    if anchor.event_id not in seen:
        stages.append(AccessStage(role="execution" if anchor.action == "process_start" else "anchor", event=anchor))

    return AccessChain(indicator=needle, stages=stages)


def findings_from_chain(chain: AccessChain, *, module: str = "patient_zero") -> list[Finding]:
    """Convert an access chain into reportable findings."""

    from uuid import uuid4

    findings: list[Finding] = []
    lines: list[str] = []
    refs = []
    for index, stage in enumerate(chain.stages, start=1):
        event = stage.event
        lines.append(
            f"{index}. [{stage.role}] {event.timestamp_utc.isoformat()} "
            f"{event.action} {event.target or ''}".strip()
        )
        refs.extend(event.evidence_refs)
        findings.append(
            Finding(
                finding_id=f"FD-{uuid4().hex[:12]}",
                module=module,
                title=f"Initial-access stage: {stage.role}",
                severity="high" if stage.role in {"execution", "file_downloaded"} else "medium",
                summary=(
                    f"{stage.role} at {event.timestamp_utc.isoformat()}: "
                    f"{event.action} {event.target or 'unknown'}."
                ),
                timestamp_utc=event.timestamp_utc,
                evidence_refs=list(event.evidence_refs),
                attributes={
                    "indicator": chain.indicator,
                    "role": stage.role,
                    "action": event.action,
                    "target": event.target or "",
                    "stage_index": str(index),
                },
            )
        )

    findings.insert(
        0,
        Finding(
            finding_id=f"FD-{uuid4().hex[:12]}",
            module=module,
            title="Initial-access chain reconstructed",
            severity="high",
            summary=(
                f"Reconstructed {len(chain.stages)} stage(s) for {chain.indicator}. "
                "Evidence targets were not executed. " + " | ".join(lines)
            ),
            timestamp_utc=chain.stages[0].event.timestamp_utc if chain.stages else None,
            evidence_refs=refs,
            attributes={
                "indicator": chain.indicator,
                "stage_count": str(len(chain.stages)),
            },
        ),
    )
    return findings


def _matches(event: TimelineEvent, needle: str) -> bool:
    text = needle.casefold()
    candidates = [
        event.target or "",
        _base_name(event.target or ""),
        event.details.get("attachment_name", ""),
        event.details.get("url", ""),
        event.details.get("sha256", ""),
    ]
    return any(text == value.casefold() or text in value.casefold() for value in candidates if value)


def _same_context(anchor: TimelineEvent, other: TimelineEvent) -> bool:
    if anchor.host and other.host and anchor.host != other.host:
        return False
    if anchor.actor and other.actor and anchor.actor.casefold() != other.actor.casefold():
        return False
    return True


def _role_for(event: TimelineEvent, anchor: TimelineEvent) -> str:
    if event.event_id == anchor.event_id:
        return "execution" if event.action == "process_start" else "anchor"
    mapping = {
        "url_visited": "url_visited",
        "url_clicked": "url_clicked",
        "file_downloaded": "file_downloaded",
        "attachment_saved": "attachment_saved",
        "shortcut_opened": "shortcut_opened",
        "email_received": "email_received",
        "process_start": "parent_process",
    }
    return mapping.get(event.action, event.action)
