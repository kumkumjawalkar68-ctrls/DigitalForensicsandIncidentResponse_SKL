"""Re-check registered evidence hashes without opening files as programs.

This is a defensive integrity check for the case database. It reads each
registered path, computes SHA-256 again, and compares that digest to the
value stored when the evidence was first added. Nothing is executed,
uploaded, or remediated.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pz.core.hashing import sha256_file
from pz.core.ids import new_id
from pz.core.store import list_evidence, load_case, replace_findings
from pz.errors import EvidenceSafetyError
from pz.logging_config import get_logger
from pz.models.schemas import EvidenceItem, EvidenceRef, Finding

LOGGER = get_logger("pz.evidence_integrity")

MODULE_NAME = "evidence_integrity"


@dataclass(frozen=True)
class IntegrityCheck:
    """One evidence item after a fresh read-only hash attempt."""

    evidence: EvidenceItem
    status: str
    current_sha256: str | None
    current_size_bytes: int | None
    detail: str


@dataclass(frozen=True)
class IntegrityReport:
    """Summary of a verify pass over every registered evidence item."""

    case_id: str
    checks: list[IntegrityCheck]
    findings: list[Finding]

    @property
    def ok_count(self) -> int:
        return sum(1 for check in self.checks if check.status == "ok")

    @property
    def problem_count(self) -> int:
        return len(self.checks) - self.ok_count

    @property
    def all_ok(self) -> bool:
        return self.problem_count == 0


def verify_evidence(case_dir: Path) -> IntegrityReport:
    """Re-hash every registered file and store integrity findings.

    Status values:
    - ok: file still present and SHA-256 matches the case record
    - missing: path is gone or is no longer a regular file
    - changed: file exists but the digest or size no longer matches
    - unsafe: path is a symlink or otherwise refused by the safety rules
    """

    case = load_case(case_dir)
    checks = [check_one(item) for item in list_evidence(case_dir)]
    findings = findings_from_checks(case.case_id, checks)
    replace_findings(case_dir, MODULE_NAME, findings)
    LOGGER.info(
        "evidence integrity ok=%s problems=%s",
        sum(1 for check in checks if check.status == "ok"),
        sum(1 for check in checks if check.status != "ok"),
        extra={"case_id": case.case_id},
    )
    return IntegrityReport(case_id=case.case_id, checks=checks, findings=findings)


def check_one(item: EvidenceItem) -> IntegrityCheck:
    """Read-only integrity check for a single evidence record."""

    path = Path(item.original_path)
    try:
        digest, size = sha256_file(path)
    except EvidenceSafetyError as exc:
        status = "missing" if not path.exists() else "unsafe"
        return IntegrityCheck(
            evidence=item,
            status=status,
            current_sha256=None,
            current_size_bytes=None,
            detail=str(exc),
        )
    except OSError as exc:
        return IntegrityCheck(
            evidence=item,
            status="missing",
            current_sha256=None,
            current_size_bytes=None,
            detail=f"Could not read evidence file: {exc}",
        )

    if digest.casefold() != item.sha256.casefold() or size != item.size_bytes:
        return IntegrityCheck(
            evidence=item,
            status="changed",
            current_sha256=digest,
            current_size_bytes=size,
            detail=(
                "Stored SHA-256 or size no longer matches the file on disk. "
                "The case record was not modified."
            ),
        )
    return IntegrityCheck(
        evidence=item,
        status="ok",
        current_sha256=digest,
        current_size_bytes=size,
        detail="Hash and size match the case record.",
    )


def findings_from_checks(case_id: str, checks: list[IntegrityCheck]) -> list[Finding]:
    """Turn problem checks into findings. Clean runs clear stale findings."""

    findings: list[Finding] = []
    for check in checks:
        if check.status == "ok":
            continue
        severity = "high" if check.status in {"changed", "unsafe"} else "medium"
        title = {
            "missing": "Registered evidence file is missing",
            "changed": "Registered evidence hash mismatch",
            "unsafe": "Registered evidence path refused by safety rules",
        }.get(check.status, "Evidence integrity problem")
        findings.append(
            Finding(
                finding_id=new_id("FD"),
                case_id=case_id,
                module=MODULE_NAME,
                title=title,
                severity=severity,  # type: ignore[arg-type]
                summary=(
                    f"{check.evidence.evidence_id} ({check.evidence.kind}) at "
                    f"{check.evidence.original_path}: {check.detail}"
                ),
                evidence_refs=[
                    EvidenceRef(
                        evidence_id=check.evidence.evidence_id,
                        source_path=check.evidence.original_path,
                        sha256=check.evidence.sha256,
                        parser="evidence_integrity",
                        record_locator=check.status,
                    )
                ],
                attributes={
                    "status": check.status,
                    "stored_sha256": check.evidence.sha256,
                    "current_sha256": check.current_sha256 or "",
                    "stored_size_bytes": str(check.evidence.size_bytes),
                    "current_size_bytes": (
                        "" if check.current_size_bytes is None else str(check.current_size_bytes)
                    ),
                    "kind": check.evidence.kind,
                },
            )
        )
    return findings
