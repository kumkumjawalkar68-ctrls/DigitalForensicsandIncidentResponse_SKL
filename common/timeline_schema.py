"""Shared normalised forensic event schema for every DFIR module.

Modules should emit :class:`ForensicEvent` (or :class:`TimelineEvent`, which
extends it with compatibility fields). Do not fabricate timestamps, users,
hostnames, or attribution: leave fields empty/None and add a warning instead.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Severity = Literal["info", "low", "medium", "high", "critical"]
TimezoneStatus = Literal["known", "assumed", "naive", "unavailable", "not_applicable"]
Confidence = Literal["low", "medium", "high"]


class EvidenceRef(BaseModel):
    """Pointer back to the artifact a conclusion came from."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    source_path: str
    sha256: str
    parser: str
    record_locator: str | None = None


class ForensicEvent(BaseModel):
    """Canonical forensic event shared by Patient Zero, Timeline Constructor,
    and future modules (RAM to STIX, USB Auditor).
    """

    model_config = ConfigDict(extra="forbid")

    event_id: str
    case_id: str = ""
    timestamp_original: str = ""
    timestamp_utc: datetime | None = None
    timestamp_precision: str = "unknown"
    timezone_status: TimezoneStatus = "unavailable"
    source: str
    artifact_type: str = ""
    event_type: str = ""
    description: str = ""
    user: str | None = None
    hostname: str | None = None
    source_path: str = ""
    evidence_hash: str = ""
    artifact_metadata: dict[str, str] = Field(default_factory=dict)
    confidence: Confidence = "medium"
    tags: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class TimelineEvent(ForensicEvent):
    """Timeline event with compatibility fields used by existing modules.

    Prefer populating the canonical ForensicEvent fields. Legacy fields
    (``action``, ``host``, ``actor``, ``target``, ``details``,
    ``evidence_refs``) remain supported and are synchronised when possible.
    """

    action: str = ""
    host: str | None = None
    actor: str | None = None
    target: str | None = None
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    details: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _compat_aliases(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        payload = dict(data)

        if not payload.get("event_type") and payload.get("action"):
            payload["event_type"] = payload["action"]
        if not payload.get("action") and payload.get("event_type"):
            payload["action"] = payload["event_type"]

        if payload.get("hostname") is None and payload.get("host") is not None:
            payload["hostname"] = payload["host"]
        if payload.get("host") is None and payload.get("hostname") is not None:
            payload["host"] = payload["hostname"]

        if payload.get("user") is None and payload.get("actor") is not None:
            payload["user"] = payload["actor"]
        if payload.get("actor") is None and payload.get("user") is not None:
            payload["actor"] = payload["user"]

        if not payload.get("description") and payload.get("target"):
            action = payload.get("event_type") or payload.get("action") or "event"
            payload["description"] = f"{action} {payload['target']}".strip()

        details = payload.get("details") or {}
        if isinstance(details, dict) and not payload.get("artifact_metadata"):
            payload["artifact_metadata"] = {str(k): str(v) for k, v in details.items()}

        refs = payload.get("evidence_refs") or []
        if refs and not payload.get("source_path"):
            first = refs[0]
            if isinstance(first, EvidenceRef):
                payload["source_path"] = first.source_path
                payload["evidence_hash"] = payload.get("evidence_hash") or first.sha256
            elif isinstance(first, dict):
                payload["source_path"] = str(first.get("source_path") or "")
                payload["evidence_hash"] = payload.get("evidence_hash") or str(
                    first.get("sha256") or ""
                )

        stamp = payload.get("timestamp_utc")
        if stamp is not None and not payload.get("timestamp_original"):
            if isinstance(stamp, datetime):
                payload["timestamp_original"] = stamp.isoformat()
            else:
                payload["timestamp_original"] = str(stamp)
            payload.setdefault("timezone_status", "known")
            payload.setdefault("timestamp_precision", "second")

        if not payload.get("artifact_type") and payload.get("source"):
            payload["artifact_type"] = str(payload["source"])

        return payload


class Finding(BaseModel):
    """A module conclusion tied to evidence references."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    case_id: str = ""
    module: str
    title: str
    severity: Severity
    summary: str
    timestamp_utc: datetime | None = None
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    attributes: dict[str, str] = Field(default_factory=dict)


def make_event(
    *,
    event_id: str,
    source: str,
    event_type: str,
    timestamp_original: str,
    timestamp_utc: datetime | None = None,
    timezone_status: TimezoneStatus = "unavailable",
    timestamp_precision: str = "unknown",
    case_id: str = "",
    artifact_type: str = "",
    description: str = "",
    user: str | None = None,
    hostname: str | None = None,
    source_path: str = "",
    evidence_hash: str = "",
    artifact_metadata: dict[str, str] | None = None,
    confidence: Confidence = "medium",
    tags: list[str] | None = None,
    warnings: list[str] | None = None,
    evidence_refs: list[EvidenceRef] | None = None,
    target: str | None = None,
) -> TimelineEvent:
    """Construct a timeline event with explicit provenance fields.

    Callers must not invent ``user``, ``hostname``, or ``timestamp_utc``.
    Pass warnings when values are missing or assumed.
    """

    return TimelineEvent(
        event_id=event_id,
        case_id=case_id,
        timestamp_original=timestamp_original,
        timestamp_utc=timestamp_utc,
        timestamp_precision=timestamp_precision,
        timezone_status=timezone_status,
        source=source,
        artifact_type=artifact_type or source,
        event_type=event_type,
        action=event_type,
        description=description,
        user=user,
        actor=user,
        hostname=hostname,
        host=hostname,
        source_path=source_path,
        evidence_hash=evidence_hash,
        artifact_metadata=dict(artifact_metadata or {}),
        details=dict(artifact_metadata or {}),
        confidence=confidence,
        tags=list(tags or []),
        warnings=list(warnings or []),
        evidence_refs=list(evidence_refs or []),
        target=target,
    )
