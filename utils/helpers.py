"""Reusable formatting and sanitization helpers across LogTrace."""

from __future__ import annotations

from datetime import datetime
from typing import Any


CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def format_bytes(size_bytes: int | float | None) -> str:
    """Format byte counts into concise human-readable sizes."""
    if size_bytes is None or size_bytes < 0:
        return "0 B"
    value = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} GB"


def format_duration(seconds: float | int | None) -> str:
    """Format elapsed seconds into readable duration strings."""
    if seconds is None:
        return "N/A"
    secs = max(0.0, float(seconds))
    if secs < 1.0:
        return f"{int(round(secs * 1000))} ms"
    if secs < 60.0:
        return f"{secs:.1f}s" if secs < 10 else f"{int(round(secs))}s"
    total_secs = int(round(secs))
    hours, rem = divmod(total_secs, 3600)
    minutes, rem_secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours}h {minutes:02d}m {rem_secs:02d}s"
    return f"{minutes}m {rem_secs:02d}s"


def format_display_timestamp(iso_str: str | None) -> str:
    """Convert an ISO timestamp into a clean human-readable UTC/local label."""
    if not iso_str:
        return "—"
    cleaned = iso_str.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return iso_str


def truncate_text(text: str | None, max_len: int = 140) -> str:
    """Truncate long log lines cleanly with an ellipsis."""
    if not text:
        return ""
    if len(text) <= max_len:
        return text
    return f"{text[: max_len - 1].rstrip()}…"


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize leading spreadsheet formula characters when exporting CSV."""
    text = "" if value is None else str(value)
    if text.startswith(CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text



def clamp_int(value: Any, minimum: int, maximum: int, default: int) -> int:
    """Safely parse and clamp an integer within [minimum, maximum]."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))



def safe_percentage(part: float, total: float) -> float:
    """Compute bounded percentage [0.0, 100.0] safely without ZeroDivisionError."""
    if not total or total <= 0:
        return 0.0
    ratio = (float(part) / float(total)) * 100.0
    return round(max(0.0, min(100.0, ratio)), 2)



def format_cluster_count_label(count: Any) -> str:
    """Format singular/plural fault cluster count badges cleanly on any input."""
    try:
        val = max(0, int(count or 0))
    except (TypeError, ValueError):
        val = 0
    return f"{val} cluster" if val == 1 else f"{val} clusters"
