"""Multi-format timestamp extraction and normalization for heterogeneous logs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Callable


@dataclass
class TimestampResult:
    """Extracted timestamp metadata for a single log line."""

    dt: datetime | None
    iso: str | None
    raw: str | None
    format_name: str | None
    span: tuple[int, int] | None = None
    is_synthetic_date: bool = False


def _to_naive_utc(dt: datetime) -> datetime:
    """Normalize timezone-aware datetimes to naive UTC for safe sorting/deltas."""
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _parse_iso_variant(raw: str, _: date | None) -> datetime | None:
    cleaned = raw.strip().replace(",", ".")
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    try:
        return _to_naive_utc(datetime.fromisoformat(cleaned))
    except ValueError:
        return None


def _parse_slash_ymd(raw: str, _: date | None) -> datetime | None:
    cleaned = raw.strip().replace(",", ".")
    for fmt in ("%Y/%m/%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    return None


def _parse_clf(raw: str, _: date | None) -> datetime | None:
    cleaned = raw.strip()
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            return _to_naive_utc(datetime.strptime(cleaned, fmt))
        except ValueError:
            continue
    return None


def _parse_us_mdy(raw: str, _: date | None) -> datetime | None:
    cleaned = raw.strip().replace(",", ".")
    for fmt in (
        "%m-%d-%Y %H:%M:%S.%f",
        "%m-%d-%Y %H:%M:%S",
        "%m/%d/%Y %H:%M:%S.%f",
        "%m/%d/%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    return None


def _parse_syslog(raw: str, fallback_date: date | None) -> datetime | None:
    ref_year = (fallback_date or datetime.now(timezone.utc).date()).year
    cleaned = " ".join(raw.strip().split())
    try:
        parsed = datetime.strptime(f"{ref_year} {cleaned}", "%Y %b %d %H:%M:%S")
        return parsed
    except ValueError:
        return None


def _parse_time_only(raw: str, fallback_date: date | None) -> datetime | None:
    ref_date = fallback_date or datetime.now(timezone.utc).date()
    cleaned = raw.strip().replace(",", ".")
    for fmt in ("%H:%M:%S.%f", "%H:%M:%S"):
        try:
            t = datetime.strptime(cleaned, fmt).time()
            return datetime.combine(ref_date, t)
        except ValueError:
            continue
    return None


PatternEntry = tuple[str, re.Pattern[str], Callable[[str, date | None], datetime | None], bool]

TIMESTAMP_PATTERNS: list[PatternEntry] = [
    (
        "iso8601",
        re.compile(
            r"\[?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\]?"
        ),
        _parse_iso_variant,
        False,
    ),
    (
        "slash_ymd",
        re.compile(r"\[?(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)\]?"),
        _parse_slash_ymd,
        False,
    ),
    (
        "clf",
        re.compile(
            r"\[?(?P<ts>\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?)\]?"
        ),
        _parse_clf,
        False,
    ),
    (
        "us_mdy",
        re.compile(
            r"\[?(?P<ts>\d{2}[-/]\d{2}[-/]\d{4}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)\]?"
        ),
        _parse_us_mdy,
        False,
    ),
    (
        "syslog",
        re.compile(r"(?P<ts>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"),
        _parse_syslog,
        False,
    ),
    (
        "time_only",
        re.compile(r"^(?:\[)?(?P<ts>\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)(?:\])?(?=\s|$)"),
        _parse_time_only,
        True,
    ),
]


def parse_timestamp_value(
    value: str | int | float | None, fallback_date: date | None = None
) -> TimestampResult:
    """Parse a standalone timestamp string or Unix epoch from JSON/structured logs."""
    if value is None:
        return TimestampResult(None, None, None, None)

    if isinstance(value, (int, float)):
        epoch = float(value)
        if epoch > 1e12:  # milliseconds
            epoch /= 1000.0
        if 946684800 <= epoch <= 4102444800:  # 2000..2100
            dt = datetime.fromtimestamp(epoch, tz=timezone.utc).replace(tzinfo=None)
            return TimestampResult(
                dt=dt,
                iso=dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                raw=str(value),
                format_name="unix_epoch",
            )
        return TimestampResult(None, None, str(value), None)

    text = str(value).strip()
    if not text:
        return TimestampResult(None, None, None, None)

    if text.isdigit():
        return parse_timestamp_value(int(text), fallback_date)

    return extract_timestamp(text, fallback_date=fallback_date)


def extract_timestamp(
    line: str, fallback_date: date | None = None
) -> TimestampResult:
    """Extract the leading or embedded timestamp from a raw log line."""
    if not line:
        return TimestampResult(None, None, None, None)

    # Search primarily near the beginning of the line to avoid false hits in message text
    search_slice = line[:96]
    for fmt_name, pattern, parser, is_synthetic in TIMESTAMP_PATTERNS:
        match = pattern.search(search_slice)
        if not match:
            continue
        raw_ts = match.group("ts")
        dt = parser(raw_ts, fallback_date)
        if dt is not None:
            iso_str = dt.strftime("%Y-%m-%dT%H:%M:%S")
            if dt.microsecond:
                iso_str = f"{iso_str}.{dt.microsecond // 1000:03d}Z"
            else:
                iso_str = f"{iso_str}Z"
            return TimestampResult(
                dt=dt,
                iso=iso_str,
                raw=raw_ts,
                format_name=fmt_name,
                span=match.span(),
                is_synthetic_date=is_synthetic,
            )

    return TimestampResult(None, None, None, None)
