"""Shared timeline and finding schemas for every DFIR module."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["info", "low", "medium", "high", "critical"]


class EvidenceRef(BaseModel):
    """Pointer back to the artifact a conclusion came from."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    source_path: str
    sha256: str
    parser: str
    record_locator: str | None = None


class TimelineEvent(BaseModel):
    """One normalized forensic moment on a shared UTC timeline."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    case_id: str = ""
    timestamp_utc: datetime
    source: str
    host: str | None = None
    actor: str | None = None
    action: str
    target: str | None = None
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    details: dict[str, str] = Field(default_factory=dict)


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
