"""Tests for forensic timestamp handling."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from common.timestamps import (
    TimestampError,
    chromium_to_utc,
    ensure_utc,
    filetime_to_utc,
    parse_timestamp,
    parse_utc,
)


def test_parse_utc_requires_timezone() -> None:
    stamp = parse_utc("2024-03-10T08:00:00Z")
    assert stamp.tzinfo is not None
    with pytest.raises(TimestampError):
        parse_utc("2024-03-10T08:00:00")


def test_naive_timestamp_warns_without_assuming_utc() -> None:
    result = parse_timestamp("2024-03-10T08:00:00")
    assert result.utc is None
    assert result.timezone_status == "naive"
    assert result.warnings


def test_source_timezone_applied_explicitly() -> None:
    result = parse_timestamp("2024-03-10T08:00:00", source_timezone="Asia/Kolkata")
    assert result.utc is not None
    assert result.timezone_status == "assumed"
    assert result.utc.hour == 2  # 08:00 IST == 02:30 UTC? IST is +05:30 -> 02:30
    assert result.utc.minute == 30


def test_filetime_and_chromium() -> None:
    # 100-ns ticks for 2020-01-01 roughly — just ensure aware UTC returned.
    ft = filetime_to_utc(132223104000000000)
    assert ft.tzinfo == timezone.utc
    chrome = chromium_to_utc(13222310400000000)
    assert chrome.tzinfo == timezone.utc


def test_ensure_utc_refuses_silent_naive() -> None:
    naive = datetime(2024, 1, 1, 12, 0, 0)
    with pytest.raises(TimestampError):
        ensure_utc(naive)
    assumed = ensure_utc(naive, assume_utc=True)
    assert assumed.tzinfo == timezone.utc
