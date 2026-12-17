"""Unit tests covering formatters, numeric clamps, percentages, and pagination."""

from __future__ import annotations

from utils.helpers import clamp_int, format_bytes, format_duration, safe_percentage, truncate_text
from utils.validators import validate_page_bounds


def test_formatters_handle_none_and_boundaries():
    assert format_bytes(None) == "0 B"
    assert format_bytes(2048) == "2.0 KB"
    assert format_duration(None) == "N/A"
    assert format_duration(0.25) == "250 ms"
    assert format_duration(3665).startswith("1h")
    assert truncate_text("short", max_len=20) == "short"


def test_clamp_safe_percentage_and_page_bounds():
    assert clamp_int("999", 1, 100, 10) == 100
    assert clamp_int("nope", 1, 100, 10) == 10
    assert safe_percentage(1, 0) == 0.0
    assert safe_percentage(25, 200) == 12.5
    assert validate_page_bounds("0") == 1
    assert validate_page_bounds("abc") == 1
    assert validate_page_bounds("50000") == 10000

def test_format_display_timestamp_handles_invalid_and_none():
    from utils.helpers import format_display_timestamp

    assert format_display_timestamp(None) == '—'
    assert format_display_timestamp('not-a-date') == 'not-a-date'
    assert format_display_timestamp('2026-12-17T08:00:00Z') == '2026-12-17 08:00:00'

def test_delete_managed_file_ignores_missing_cleanly(tmp_path):
    from utils.file_handler import delete_managed_file

    assert delete_managed_file(tmp_path, None) is False
    assert delete_managed_file(tmp_path, 'missing.log') is False

def test_validate_time_gap_threshold_bounds():
    from utils.validators import validate_time_gap_threshold

    assert validate_time_gap_threshold('bad', default=60) == 60
    assert validate_time_gap_threshold('999999', default=60) <= 86400

def test_clamp_int_handles_lower_bound_and_none():
    assert clamp_int(-10, 1, 50, 5) == 1
    assert clamp_int(None, 1, 50, 5) == 5

def test_truncate_text_ellipsis_on_overflow():
    out = truncate_text('A' * 30, max_len=10)
    assert out.endswith('…') and len(out) <= 10

def test_safe_percentage_caps_above_100():
    assert safe_percentage(250, 100) == 100.0
    assert safe_percentage(-5, 100) == 0.0
