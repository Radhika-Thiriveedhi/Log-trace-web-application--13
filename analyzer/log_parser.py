"""Line-by-line log parser supporting plain-text, web access, JSON, and stack-trace logs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from analyzer.error_detector import detect_level_and_component
from analyzer.timestamp_extractor import extract_timestamp, parse_timestamp_value


UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I
)
HEX_RE = re.compile(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{16,}\b", re.I)
IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
DURATION_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|us|ns|s|sec|secs|minutes?)\b", re.I)
QUOTED_NUM_RE = re.compile(r"(?<=[=:/#\[])\d+(?=\b|\])")
BARE_INT_RE = re.compile(r"\b\d{3,}\b")

STACK_CONT_RE = re.compile(
    r"^(?:\s+|at\s+[A-Za-z0-9_.$]+|Caused by:|File\s+\".*\",\s+line\s+\d+|Traceback\s+\(|During handling of|\.{3}\s+\d+\s+more)"
)


def normalize_message(message: str) -> str:
    """Normalize dynamic tokens (UUIDs, IPs, IDs, durations) for event grouping."""
    text = message.strip()
    if not text:
        return "<empty>"
    text = UUID_RE.sub("<UUID>", text)
    text = IPV4_RE.sub("<IP>", text)
    text = HEX_RE.sub("<HEX>", text)
    text = DURATION_RE.sub("<DURATION>", text)
    text = QUOTED_NUM_RE.sub("<NUM>", text)
    text = BARE_INT_RE.sub("<NUM>", text)
    text = " ".join(text.split())
    return text[:280]


def _try_parse_json_line(
    raw_line: str, fallback_date: Any
) -> dict[str, Any] | None:
    stripped = raw_line.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None

    ts_raw = (
        payload.get("timestamp")
        or payload.get("ts")
        or payload.get("time")
        or payload.get("@timestamp")
        or payload.get("date")
    )
    ts_res = parse_timestamp_value(ts_raw, fallback_date=fallback_date)
    lvl_hint = (
        payload.get("level")
        or payload.get("severity")
        or payload.get("lvl")
        or payload.get("log_level")
    )
    comp_hint = (
        payload.get("component")
        or payload.get("service")
        or payload.get("logger")
        or payload.get("module")
    )
    msg_val = (
        payload.get("message")
        or payload.get("msg")
        or payload.get("error")
        or payload.get("event")
        or stripped
    )
    detected = detect_level_and_component(
        str(msg_val),
        explicit_level_hint=str(lvl_hint) if lvl_hint else None,
        explicit_component_hint=str(comp_hint) if comp_hint else None,
    )
    is_recognized = bool(ts_res.dt is not None or detected.matched_explicit_level)
    return {
        "timestamp_dt": ts_res.dt,
        "timestamp_raw": ts_res.raw,
        "timestamp_iso": ts_res.iso,
        "level": detected.level,
        "component": detected.component,
        "message": detected.message,
        "normalized_message": normalize_message(detected.message),
        "is_multiline_continuation": False,
        "is_recognized": is_recognized,
        "format_name": "json",
    }


def parse_log_lines(
    lines: list[str] | Any, max_lines: int = 200_000
) -> dict[str, Any]:
    """Parse an iterable of raw log lines safely while preserving unrecognized lines."""
    entries: list[dict[str, Any]] = []
    level_counts: dict[str, int] = {
        "CRITICAL": 0,
        "ERROR": 0,
        "WARNING": 0,
        "INFO": 0,
        "DEBUG": 0,
        "UNKNOWN": 0,
    }
    fallback_date = None
    total_non_empty = 0
    parsed_lines = 0
    unrecognized_lines = 0
    truncated = False
    last_entry: dict[str, Any] | None = None

    for line_idx, raw in enumerate(lines, start=1):
        if total_non_empty >= max_lines:
            truncated = True
            break

        line = raw.rstrip("\r\n")
        if not line.strip():
            continue

        total_non_empty += 1

        # 1. Try structured JSON line
        json_parsed = _try_parse_json_line(line, fallback_date)
        if json_parsed is not None:
            if json_parsed["timestamp_dt"] is not None:
                fallback_date = json_parsed["timestamp_dt"].date()
            entry = {
                "line_number": line_idx,
                "raw_line": line,
                **json_parsed,
            }
            entries.append(entry)
            level_counts[entry["level"]] = level_counts.get(entry["level"], 0) + 1
            if entry["is_recognized"]:
                parsed_lines += 1
            else:
                unrecognized_lines += 1
            last_entry = entry
            continue

        # 2. Extract timestamp from plain-text line
        ts_res = extract_timestamp(line, fallback_date=fallback_date)
        if ts_res.dt is not None and not ts_res.is_synthetic_date:
            fallback_date = ts_res.dt.date()

        # Check if this is an indented/stacktrace continuation of an existing error entry
        if (
            ts_res.dt is None
            and last_entry is not None
            and last_entry["level"] in ("CRITICAL", "ERROR", "WARNING")
            and STACK_CONT_RE.match(line)
        ):
            clean_msg = line.strip()
            entry = {
                "line_number": line_idx,
                "raw_line": line,
                "timestamp_dt": last_entry["timestamp_dt"],
                "timestamp_raw": None,
                "timestamp_iso": last_entry["timestamp_iso"],
                "level": last_entry["level"],
                "component": last_entry["component"],
                "message": clean_msg,
                "normalized_message": normalize_message(clean_msg),
                "is_multiline_continuation": True,
                "is_recognized": True,
                "format_name": "stack_continuation",
            }
            entries.append(entry)
            parsed_lines += 1
            continue

        remainder = line
        if ts_res.span is not None:
            start, end = ts_res.span
            remainder = (line[:start] + line[end:]).strip(" -|:")

        detected = detect_level_and_component(remainder)
        is_recognized = bool(ts_res.dt is not None or detected.matched_explicit_level or detected.level != "UNKNOWN")

        if is_recognized:
            parsed_lines += 1
        else:
            unrecognized_lines += 1

        entry = {
            "line_number": line_idx,
            "raw_line": line,
            "timestamp_dt": ts_res.dt,
            "timestamp_raw": ts_res.raw,
            "timestamp_iso": ts_res.iso,
            "level": detected.level,
            "component": detected.component,
            "message": detected.message,
            "normalized_message": normalize_message(detected.message),
            "is_multiline_continuation": False,
            "is_recognized": is_recognized,
            "format_name": ts_res.format_name or "unstructured",
        }
        entries.append(entry)
        level_counts[entry["level"]] = level_counts.get(entry["level"], 0) + 1
        last_entry = entry

    return {
        "entries": entries,
        "total_lines": total_non_empty,
        "parsed_lines": parsed_lines,
        "unrecognized_lines": unrecognized_lines,
        "level_counts": level_counts,
        "truncated": truncated,
    }


def parse_log_file(
    file_path: str | Path, max_lines: int = 200_000
) -> dict[str, Any]:
    """Read a log file line by line with resilient UTF-8 decoding and parse it."""
    path = Path(file_path)
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return parse_log_lines(handle, max_lines=max_lines)
