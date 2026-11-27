"""Forensic timestamp parsing and UTC normalisation.

Timezone-aware values can be normalised to UTC reliably. Timezone-naive values
are never silently treated as UTC unless the investigator supplies an explicit
source timezone (or ``assume_utc=True`` with a recorded warning).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_CHROMIUM_EPOCH = _FILETIME_EPOCH

_AWARE = re.compile(
    r"(?P<head>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})",
    re.IGNORECASE,
)
_NAIVE = re.compile(
    r"(?P<head>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?$"
)


class TimestampError(ValueError):
    """Raised when a timestamp cannot be parsed or converted safely."""


@dataclass(frozen=True)
class TimestampResult:
    """Parsed timestamp with explicit timezone provenance."""

    original: str
    utc: datetime | None
    precision: str
    timezone_status: str
    warnings: list[str] = field(default_factory=list)

    @property
    def timestamp_utc(self) -> datetime | None:
        return self.utc


def parse_utc(value: str) -> datetime:
    """Parse an ISO-8601 timestamp that already includes ``Z`` or an offset.

    Naive timestamps are rejected. Prefer :func:`parse_timestamp` when the
    source timezone may be missing or investigator-supplied.
    """

    result = parse_timestamp(value, require_timezone=True)
    if result.utc is None:
        raise TimestampError(result.warnings[0] if result.warnings else "No UTC value.")
    return result.utc


def parse_timestamp(
    value: str | datetime,
    *,
    source_timezone: str | None = None,
    assume_utc: bool = False,
    require_timezone: bool = False,
    precision: str = "second",
) -> TimestampResult:
    """Parse a forensic timestamp without fabricating timezone attribution.

    Args:
        value: ISO-8601 string or ``datetime``.
        source_timezone: IANA timezone name applied only to naive values
            (for example ``Asia/Kolkata`` or ``America/New_York``).
        assume_utc: If True, naive values are treated as UTC and a warning is
            recorded. If False, naive values stay without a UTC conversion.
        require_timezone: If True, raise when timezone cannot be determined.
        precision: Investigator-declared precision label.

    Returns:
        :class:`TimestampResult` with original text, optional UTC datetime,
        timezone status, and warnings.
    """

    if isinstance(value, datetime):
        original = value.isoformat()
        if value.tzinfo is not None:
            return TimestampResult(
                original=original,
                utc=value.astimezone(timezone.utc),
                precision=precision,
                timezone_status="known",
                warnings=[],
            )
        return _from_naive(
            value,
            original=original,
            source_timezone=source_timezone,
            assume_utc=assume_utc,
            require_timezone=require_timezone,
            precision=precision,
        )

    if not isinstance(value, str) or not value.strip():
        raise TimestampError("Timestamp is empty.")

    text = value.strip()
    normalized_text = text.replace(" ", "T", 1)
    aware_match = _AWARE.fullmatch(normalized_text)
    if aware_match:
        fraction = aware_match.group("frac")
        tz = aware_match.group("tz")
        if tz.upper() == "Z":
            tz = "+00:00"
        elif re.fullmatch(r"[+-]\d{4}", tz):
            tz = f"{tz[:3]}:{tz[3:]}"
        head = aware_match.group("head").replace(" ", "T")
        if fraction:
            stamp = f"{head}.{fraction[:6]}{tz}"
            detected_precision = "microsecond" if len(fraction) > 3 else "millisecond"
        else:
            stamp = f"{head}{tz}"
            detected_precision = precision
        parsed = datetime.fromisoformat(stamp).astimezone(timezone.utc)
        return TimestampResult(
            original=text,
            utc=parsed,
            precision=detected_precision if precision == "second" else precision,
            timezone_status="known",
            warnings=[],
        )

    naive_match = _NAIVE.fullmatch(normalized_text)
    if naive_match is None:
        raise TimestampError(f"Unrecognised timestamp format: {value!r}")

    fraction = naive_match.group("frac")
    head = naive_match.group("head").replace(" ", "T")
    if fraction:
        naive = datetime.fromisoformat(f"{head}.{fraction[:6]}")
        detected_precision = "microsecond" if len(fraction) > 3 else "millisecond"
    else:
        naive = datetime.fromisoformat(head)
        detected_precision = precision

    return _from_naive(
        naive,
        original=text,
        source_timezone=source_timezone,
        assume_utc=assume_utc,
        require_timezone=require_timezone,
        precision=detected_precision if precision == "second" else precision,
    )


def ensure_utc(
    value: datetime,
    *,
    assume_utc: bool = False,
    source_timezone: str | None = None,
) -> datetime:
    """Convert an aware datetime to UTC.

    Naive values raise unless ``source_timezone`` or ``assume_utc`` is provided.
    This avoids silently treating every forensic timestamp as UTC.
    """

    if value.tzinfo is not None:
        return value.astimezone(timezone.utc)
    result = _from_naive(
        value,
        original=value.isoformat(),
        source_timezone=source_timezone,
        assume_utc=assume_utc,
        require_timezone=True,
        precision="unknown",
    )
    assert result.utc is not None
    return result.utc


def filetime_to_utc(ticks: int) -> datetime:
    """Convert Windows FILETIME (100-ns intervals since 1601-01-01 UTC) to UTC."""

    if ticks < 0:
        raise TimestampError("FILETIME cannot be negative.")
    return _FILETIME_EPOCH + timedelta(microseconds=ticks // 10)


def chromium_to_utc(microseconds: int) -> datetime:
    """Convert Chromium/WebKit timestamp (µs since 1601-01-01 UTC) to UTC."""

    if microseconds < 0:
        raise TimestampError("Chromium timestamp cannot be negative.")
    return _CHROMIUM_EPOCH + timedelta(microseconds=microseconds)


def dump_utc(value: datetime) -> str:
    """Serialize an aware datetime as ISO-8601 UTC."""

    if value.tzinfo is None:
        raise TimestampError(
            "Refusing to dump a timezone-naive datetime as UTC without conversion."
        )
    return value.astimezone(timezone.utc).isoformat()


def _from_naive(
    value: datetime,
    *,
    original: str,
    source_timezone: str | None,
    assume_utc: bool,
    require_timezone: bool,
    precision: str,
) -> TimestampResult:
    warnings: list[str] = []
    if source_timezone:
        try:
            zone = ZoneInfo(source_timezone)
        except ZoneInfoNotFoundError as exc:
            raise TimestampError(f"Unknown source timezone: {source_timezone!r}") from exc
        aware = value.replace(tzinfo=zone)
        warnings.append(
            f"Timezone was missing on the source value; applied investigator "
            f"timezone {source_timezone!r}."
        )
        return TimestampResult(
            original=original,
            utc=aware.astimezone(timezone.utc),
            precision=precision,
            timezone_status="assumed",
            warnings=warnings,
        )

    if assume_utc:
        warnings.append(
            "Timezone was missing; investigator explicitly assumed UTC "
            "(assume_utc=True)."
        )
        return TimestampResult(
            original=original,
            utc=value.replace(tzinfo=timezone.utc),
            precision=precision,
            timezone_status="assumed",
            warnings=warnings,
        )

    warning = (
        "Timezone information is unavailable; UTC was not inferred. "
        "Provide source_timezone or assume_utc=True to normalise."
    )
    warnings.append(warning)
    if require_timezone:
        raise TimestampError(warning)
    return TimestampResult(
        original=original,
        utc=None,
        precision=precision,
        timezone_status="naive",
        warnings=warnings,
    )
