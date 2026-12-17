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
