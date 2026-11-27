"""Patient Zero — phishing and initial-access reconstruction.

Parsers read browser, download, and shortcut artifacts in read-only mode.
Downloaded or linked targets are never executed.
"""

from modules.patient_zero.correlation import reconstruct_access_chain
from modules.patient_zero.main import run_patient_zero

__all__ = ["reconstruct_access_chain", "run_patient_zero"]
