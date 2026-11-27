"""UTC timestamp normalization for cross-source forensic correlation."""

from __future__ import annotations

import re
from datetime import datetime, timezone

_STAMP = re.compile(
    r"(?P<head>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>Z|[+-]\d{2}:\d{2})",
    re.IGNORECASE,
)


class TimestampError(ValueError):
    """Raised when a timestamp cannot be normalized to aware UTC."""


def parse_utc(value: str) -> datetime:
    """Parse an ISO-8601 timestamp that includes ``Z`` or a numeric offset.

    Naive timestamps are rejected so local time is never silently treated as UTC.
    Fractional seconds longer than microseconds are truncated.

    Args:
        value: Timestamp string from an evidence export or log.

    Returns:
        Timezone-aware datetime in UTC.
    """

    if not isinstance(value, str) or not value.strip():
        raise TimestampError("Timestamp is empty.")

    text = value.strip().replace(" ", "T", 1)
    match = _STAMP.fullmatch(text)
    if match is None:
        raise TimestampError(
            f"Timestamp {value!r} must include a timezone, for example 2024-11-02T09:04:12Z."
        )

    fraction = match.group("frac")
    tz = match.group("tz")
    if tz.upper() == "Z":
        tz = "+00:00"
    if fraction:
        normalized = f"{match.group('head')}.{fraction[:6]}{tz}"
    else:
        normalized = f"{match.group('head')}{tz}"
    return datetime.fromisoformat(normalized).astimezone(timezone.utc)


def ensure_utc(value: datetime) -> datetime:
    """Convert an aware datetime to UTC; treat naive values as already UTC.

    Args:
        value: Datetime from a parser that may omit ``tzinfo``.

    Returns:
        Timezone-aware UTC datetime.
    """

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def dump_utc(value: datetime) -> str:
    """Serialize a datetime as an ISO-8601 UTC string."""

    return ensure_utc(value).isoformat()
