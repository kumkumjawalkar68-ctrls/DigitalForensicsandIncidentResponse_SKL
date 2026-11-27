"""Reserved module: RAM to STIX — memory forensics and IOC extraction.

Not implemented in this development task. The package exists so the module can
be integrated later without redesigning the shared architecture.
"""

STATUS = "reserved"
SUMMARY = (
    "Future offline mapping from a memory image to STIX. "
    "This package does not acquire memory or parse dumps yet."
)

__all__ = ["STATUS", "SUMMARY"]
