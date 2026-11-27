"""Patient Zero — phishing and initial-access reconstruction.

Parsers read browser, download, and shortcut artefacts in read-only mode on
macOS or Kali. Downloaded or linked targets are never executed.
"""

from modules.patient_zero.correlation import correlate_initial_access, reconstruct_access_chain
from modules.patient_zero.main import run_patient_zero, run_patient_zero_directory
from modules.patient_zero.process_tree import reconstruct_process_tree

__all__ = [
    "correlate_initial_access",
    "reconstruct_access_chain",
    "reconstruct_process_tree",
    "run_patient_zero",
    "run_patient_zero_directory",
]
