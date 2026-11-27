"""Operational errors. These are expected outcomes, not crashes."""


class PzError(Exception):
    """Base class for errors the CLI can explain."""


class CaseExistsError(PzError):
    """A case database is already present in the chosen directory."""


class CaseNotFoundError(PzError):
    """The directory is not a pz case."""


class EvidenceSafetyError(PzError):
    """The path cannot be read under the read-only evidence rules."""


class ParseError(PzError):
    """An evidence file could not be parsed."""


class TimestampError(PzError):
    """A timestamp could not be normalized to UTC."""


class UnsupportedEvidenceError(PzError):
    """The evidence kind is not one of the parsers in this version."""


class NoMatchError(PzError):
    """A hunt ran, and nothing in the timeline matched."""


class CloudUploadBlocked(PzError):
    """Case data stays on this machine."""


class ModuleNotReady(PzError):
    """The module is reserved and has no implementation yet."""
