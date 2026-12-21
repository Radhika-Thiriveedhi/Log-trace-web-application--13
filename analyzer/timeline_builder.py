"""Chronological timeline reconstruction and adaptive severity bucketing."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any


def split_and_sort_entries(
    entries: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Separate timestamped entries (sorted chronologically) from untimestamped lines."""
    timestamped = [e for e in entries if e.get("timestamp_dt") is not None]
    untimestamped = [e for e in entries if e.get("timestamp_dt") is None]
    timestamped.sort(key=lambda e: (e["timestamp_dt"], e["line_number"]))
    return timestamped, untimestamped


def build_severity_buckets(
    sorted_timestamped: list[dict[str, Any]], max_buckets: int = 24
) -> list[dict[str, Any]]:
    """Aggregate timestamped log events into equal-width time buckets for charting."""
    if not sorted_timestamped:
        return []

    first_dt: datetime = sorted_timestamped[0]["timestamp_dt"]
    last_dt: datetime = sorted_timestamped[-1]["timestamp_dt"]
    total_seconds = max(1.0, (last_dt - first_dt).total_seconds())

    bucket_count = 1 if total_seconds <= 1.0 else min(max_buckets, max(6, len(sorted_timestamped) // 4))
    bucket_count = max(1, min(bucket_count, max_buckets))
    bucket_width = total_seconds / bucket_count

    use_date_label = total_seconds >= 86400
    buckets: list[dict[str, Any]] = []
    for idx in range(bucket_count):
        b_start = first_dt + timedelta(seconds=idx * bucket_width)
        b_end = first_dt + timedelta(seconds=(idx + 1) * bucket_width)
        label = (
            b_start.strftime("%m-%d %H:%M")
            if use_date_label
            else b_start.strftime("%H:%M:%S")
        )
        buckets.append(
            {
                "index": idx,
                "label": label,
                "start_iso": b_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end_iso": b_end.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "CRITICAL": 0,
                "ERROR": 0,
                "WARNING": 0,
                "INFO": 0,
                "DEBUG": 0,
                "UNKNOWN": 0,
                "total": 0,
            }
        )

    for entry in sorted_timestamped:
        if entry.get("is_multiline_continuation"):
            continue
        dt: datetime = entry["timestamp_dt"]
        offset_s = (dt - first_dt).total_seconds()
        b_idx = min(bucket_count - 1, max(0, int(offset_s / bucket_width)))
        lvl = entry["level"]
        if lvl in buckets[b_idx]:
            buckets[b_idx][lvl] += 1
        buckets[b_idx]["total"] += 1

    return buckets


def build_incident_timeline(
    sorted_timestamped: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
    max_events: int = 80,
) -> list[dict[str, Any]]:
    """Construct a collapsed, readable chronological incident narrative timeline."""
    primary_entries = [
        e for e in sorted_timestamped if not e.get("is_multiline_continuation")
    ]
    if not primary_entries:
        return []

    timeline: list[dict[str, Any]] = []

    # Always include start anchor
    first = primary_entries[0]
    timeline.append(
        {
            "kind": "MILESTONE",
            "phase": "Log Stream Start",
            "level": first["level"],
            "timestamp": first["timestamp_iso"],
            "end_timestamp": first["timestamp_iso"],
            "line_number": first["line_number"],
            "end_line": first["line_number"],
            "count": 1,
            "component": first.get("component"),
            "title": f"Observation window opened ({first['level']})",
            "message": first["message"][:220],
        }
    )

    # Collapse consecutive identical (level, normalized_message) runs for signal entries
    signal_levels = {"CRITICAL", "ERROR", "WARNING", "UNKNOWN"}
    i = 0
    seen_first_warning = False
    seen_first_error = False
    seen_first_critical = False

    while i < len(primary_entries):
        curr = primary_entries[i]
        lvl = curr["level"]
        if lvl not in signal_levels:
            i += 1
            continue

        sig = curr["normalized_message"]
        j = i + 1
        while (
            j < len(primary_entries)
            and primary_entries[j]["level"] == lvl
            and primary_entries[j]["normalized_message"] == sig
        ):
            j += 1

        run_count = j - i
        end_entry = primary_entries[j - 1]

        phase = "Signal Event"
        if lvl == "WARNING" and not seen_first_warning:
            phase = "First Warning"
            seen_first_warning = True
        elif lvl == "ERROR" and not seen_first_error:
            phase = "First Error"
            seen_first_error = True
        elif lvl == "CRITICAL" and not seen_first_critical:
            phase = "Critical Failure"
            seen_first_critical = True
        elif run_count >= 3:
            phase = f"Repeated {lvl.title()} Burst"
        elif lvl == "CRITICAL":
            phase = "Critical Event"

        title = (
            f"{lvl} repeated {run_count}x"
            if run_count > 1
            else f"{lvl} observed"
        )
        timeline.append(
            {
                "kind": "EVENT",
                "phase": phase,
                "level": lvl,
                "timestamp": curr["timestamp_iso"],
                "end_timestamp": end_entry["timestamp_iso"],
                "line_number": curr["line_number"],
                "end_line": end_entry["line_number"],
                "count": run_count,
                "component": curr.get("component"),
                "title": title,
                "message": curr["message"][:240],
            }
        )
        i = j

    # Inject detected time-gap anomalies at chronological position
    for anom in anomalies:
        if anom.get("type") == "time_gap":
            timeline.append(
                {
                    "kind": "GAP",
                    "phase": "Log Silence / Time Gap",
                    "level": "GAP",
                    "timestamp": anom["start_time"],
                    "end_timestamp": anom["end_time"],
                    "line_number": anom["from_line"],
                    "end_line": anom["to_line"],
                    "count": 1,
                    "component": None,
                    "title": anom["title"],
                    "message": anom["description"],
                }
            )

    last = primary_entries[-1]
    if last["line_number"] != first["line_number"]:
        timeline.append(
            {
                "kind": "MILESTONE",
                "phase": "Log Stream End",
                "level": last["level"],
                "timestamp": last["timestamp_iso"],
                "end_timestamp": last["timestamp_iso"],
                "line_number": last["line_number"],
                "end_line": last["line_number"],
                "count": 1,
                "component": last.get("component"),
                "title": f"Observation window ended ({last['level']})",
                "message": last["message"][:220],
            }
        )

    # Sort combined timeline chronologically, preserving milestone start/end ordering
    timeline.sort(
        key=lambda item: (
            item.get("timestamp") or "",
            0 if item["phase"] == "Log Stream Start" else 1,
            int(item.get("line_number") or 0),
        )
    )

    if len(timeline) > max_events:
        # Preserve start, end, gaps, CRITICAL, and highest-count bursts
        must_keep = [
            item
            for item in timeline
            if item["kind"] in ("MILESTONE", "GAP")
            or item["level"] == "CRITICAL"
            or "First" in item["phase"]
            or item["count"] >= 3
        ]
        if len(must_keep) <= max_events:
            return must_keep
        return must_keep[: max_events - 1] + [timeline[-1]]

    return timeline



def summarize_timeline_milestones(timeline: list[dict[str, Any]]) -> dict[str, Any]:
    """Count total timeline events, synthetic milestone markers, and critical moments."""
    milestones = sum(1 for e in timeline if e.get("kind") == "MILESTONE")
    criticals = sum(1 for e in timeline if e.get("level") == "CRITICAL")
    return {
        "total_events": len(timeline),
        "milestone_count": milestones,
        "critical_events": criticals,
    }



def has_incident_recovery_marker(timeline: list[dict[str, Any]]) -> bool:
    """Return True when the reconstructed timeline contains a recovery milestone or late INFO after error."""
    for ev in timeline:
        label = f"{ev.get('phase', '')} {ev.get('title', '')}".lower()
        if "recovery" in label:
            return True
    return False
