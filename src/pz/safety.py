"""Defensive guards shared by parsers and the report pipeline.

Redaction here is a narrow screen for obvious secret switches in command
lines that are already inside investigator-supplied logs. It is not credential
collection, and it is not a guarantee that every secret is gone.
"""

from __future__ import annotations

import re

REDACTION = "[REDACTED]"

_NAMED_SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b(\s*[:=]\s*|\s+)\S+"
)
_SWITCH_SECRET = re.compile(r"(?i)([-/]p\s*[:=]\s*)\S+")


def redact_text(value: str) -> str:
    """Replace obvious password-like assignments with a fixed marker."""

    text = _NAMED_SECRET.sub(
        lambda match: f"{match.group(1)}{match.group(2)}{REDACTION}",
        value,
    )
    return _SWITCH_SECRET.sub(
        lambda match: f"{match.group(1)}{REDACTION}",
        text,
    )


def assert_cloud_allowed(*, enable_cloud: bool) -> None:
    """Refuse every network transfer.

    The flag exists so a future command can be explicit. This version has no
    cloud provider, so both the default and the explicit request stop here.
    """

    from pz.errors import CloudUploadBlocked

    if not enable_cloud:
        raise CloudUploadBlocked(
            "Offline-first: cloud upload is disabled. No case data was sent. "
            "Re-run with --enable-cloud only when you explicitly intend to transfer a case. "
            "This version still refuses network transfer because no cloud provider is configured."
        )
    raise CloudUploadBlocked(
        "Cloud upload was explicitly requested, but no provider is configured. "
        "Refusing to send case data off this machine."
    )
