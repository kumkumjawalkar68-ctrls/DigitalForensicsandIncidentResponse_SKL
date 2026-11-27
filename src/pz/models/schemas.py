"""Pydantic schemas shared by every module."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

EvidenceKind = Literal["execution_json", "evtx", "lnk"]
Severity = Literal["info", "low", "medium", "high", "critical"]
TimelineSource = Literal["execution_json", "evtx", "lnk"]


class EvidenceRef(BaseModel):
    """Pointer back to the artifact a conclusion came from."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    source_path: str
    sha256: str
    parser: str
    record_locator: str | None = None


class CaseRecord(BaseModel):
    """One investigation. offline_only is fixed for this version."""

    model_config = ConfigDict(extra="forbid")

    case_id: str
    name: str
    description: str = ""
    created_at_utc: datetime
    offline_only: Literal[True] = True


class EvidenceItem(BaseModel):
    """A file the investigator registered. read_only is always true."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    case_id: str
    original_path: str
    sha256: str
    size_bytes: int
    kind: EvidenceKind
    collected_at_utc: datetime
    notes: str = ""
    read_only: Literal[True] = True


class TimelineEvent(BaseModel):
    """One normalized moment on the execution timeline."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    case_id: str
    timestamp_utc: datetime
    source: TimelineSource
    host: str | None = None
    actor: str | None = None
    action: str
    target: str | None = None
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    details: dict[str, str] = Field(default_factory=dict)


class Finding(BaseModel):
    """A conclusion produced by a module, tied to evidence refs."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    case_id: str
    module: str
    title: str
    severity: Severity
    summary: str
    timestamp_utc: datetime | None = None
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    attributes: dict[str, str] = Field(default_factory=dict)


class CaseBundle(BaseModel):
    """Everything the offline report needs, loaded from the case database."""

    model_config = ConfigDict(extra="forbid")

    case: CaseRecord
    evidence: list[EvidenceItem]
    findings: list[Finding]
    events: list[TimelineEvent]
