"""Normalize investigator timestamps to timezone-aware UTC."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from pz.errors import TimestampError

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_STAMP = re.compile(
    r"(?P<head>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>[+-]\d{2}:\d{2})"
)


def parse_utc(value: str) -> datetime:
    """Parse an ISO-8601 timestamp that includes Z or a numeric offset.

    Naive timestamps are rejected so a local time is not silently treated as UTC.
    Fractional seconds longer than microseconds, common in Windows logs, are trimmed.
    """

    if not isinstance(value, str) or not value.strip():
        raise TimestampError("Timestamp is empty.")

    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = text.replace(" ", "T", 1)
    match = _STAMP.fullmatch(text)
    if match is None:
        raise TimestampError(
            f"Timestamp {value!r} must include a timezone, for example 2024-11-02T09:04:12Z."
        )

    fraction = match.group("frac")
    if fraction:
        normalized = f"{match.group('head')}.{fraction[:6]}{match.group('tz')}"
    else:
        normalized = f"{match.group('head')}{match.group('tz')}"
    return datetime.fromisoformat(normalized).astimezone(timezone.utc)


def ensure_utc(value: datetime) -> datetime:
    """Convert an aware datetime to UTC. Naive values are treated as UTC.

    Windows FILETIME and shortcut timestamps are defined in UTC. Some parsers
    return that instant without a tzinfo attached.
    """

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def filetime_to_utc(ticks: int) -> datetime:
    """Convert a Windows FILETIME (100-nanosecond ticks since 1601-01-01 UTC)."""

    if ticks < 0:
        raise TimestampError("FILETIME cannot be negative.")
    return _FILETIME_EPOCH + timedelta(microseconds=ticks // 10)


def dump_utc(value: datetime) -> str:
    return ensure_utc(value).isoformat()
