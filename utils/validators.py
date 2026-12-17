"""Validation routines for uploaded log files and analysis parameters."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from typing import Iterable

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename


BINARY_SIGNATURES = (
    b"\x00",
    b"%PDF-",
    b"\x89PNG\r\n\x1a\n",
    b"PK\x03\x04",
    b"\x7fELF",
)


@dataclass
class ValidationResult:
    """Outcome of validating an uploaded log file."""

    is_valid: bool
    error: str | None = None
    clean_filename: str | None = None
    file_size_bytes: int = 0


def is_allowed_extension(
    filename: str, allowed_extensions: Iterable[str] = ("log", "txt")
) -> bool:
    """Return True if the filename has a permitted extension."""
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower().strip()
    return ext in {item.lower().lstrip(".") for item in allowed_extensions}


def _looks_binary(sample: bytes) -> bool:
    """Check whether a leading byte sample indicates non-text binary content."""
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    for sig in BINARY_SIGNATURES[1:]:
        if sample.startswith(sig):
            return True
    # High ratio of non-printable control characters indicates binary payload
    control_chars = sum(
        1 for b in sample if b < 32 and b not in (9, 10, 13)
    )
    return (control_chars / len(sample)) > 0.15


def validate_upload_file(
    file_storage: FileStorage | None,
    allowed_extensions: Iterable[str] = ("log", "txt"),
    max_bytes: int = 16 * 1024 * 1024,
) -> ValidationResult:
    """Validate uploaded file presence, extension, size, and text safety."""
    if file_storage is None or not file_storage.filename:
        return ValidationResult(False, "Please select a .log or .txt file to analyze.")

    raw_name = Path(file_storage.filename).name
    clean_name = secure_filename(raw_name)
    if not clean_name or not is_allowed_extension(raw_name, allowed_extensions):
        return ValidationResult(
            False,
            "Unsupported file type. Only .log and .txt text log files are accepted.",
        )

    stream = file_storage.stream
    current_pos = stream.tell()
    stream.seek(0, 2)
    size_bytes = stream.tell()
    stream.seek(0)

    if size_bytes == 0:
        stream.seek(current_pos)
        return ValidationResult(False, "The uploaded file is empty (0 bytes).")

    if size_bytes > max_bytes:
        stream.seek(current_pos)
        max_mb = max_bytes / (1024 * 1024)
        return ValidationResult(
            False,
            f"File exceeds the maximum allowed size of {max_mb:.0f} MB.",
        )

    sample = stream.read(8192)
    stream.seek(0)

    if not sample.strip():
        return ValidationResult(
            False, "The uploaded file contains only whitespace and no log entries."
        )

    if _looks_binary(sample):
        return ValidationResult(
            False,
            "The uploaded file appears to contain binary data rather than plain-text logs.",
        )

    return ValidationResult(
        is_valid=True,
        clean_filename=clean_name,
        file_size_bytes=size_bytes,
    )


def validate_time_gap_threshold(raw_value: str | int | None, default: int = 60) -> int:
    """Parse and clamp user-specified time-gap threshold in seconds."""
    if raw_value is None or str(raw_value).strip() == "":
        return default
    try:
        parsed = int(str(raw_value).strip())
    except ValueError:
        return default
    return max(5, min(parsed, 86400))



def is_safe_redirect_url(target: str | None) -> bool:
    """Allow only internal relative paths without scheme, netloc, or control chars."""
    if not target or not isinstance(target, str):
        return False
    cleaned = target.strip()
    if not cleaned.startswith("/") or cleaned.startswith("//") or "\\" in cleaned:
        return False
    if any(ord(ch) < 32 for ch in cleaned):
        return False
    parsed = urlsplit(cleaned)
    return parsed.scheme == "" and parsed.netloc == ""



def validate_page_bounds(raw_page, default: int = 1, max_page: int = 10_000) -> int:
    """Parse 1-indexed pagination page bounds cleanly without raising."""
    try:
        num = int(raw_page)
    except (TypeError, ValueError):
        return default
    return max(1, min(max_page, num))



def is_safe_sample_filename(name: str | None) -> bool:
    """Validate that a candidate sample filename contains no path separators."""
    if not name or not isinstance(name, str):
        return False
    return "/" not in name and "\\" not in name and ".." not in name and name.endswith(".log")



def clamp_log_line_limit(raw_limit, minimum: int = 10, maximum: int = 200_000, default: int = 1000) -> int:
    """Clamp line inspection limit between safe minimum and maximum thresholds."""
    try:
        parsed = int(raw_limit)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))
