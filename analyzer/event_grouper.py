"""Groups repeated errors, warnings, and message signatures into structured clusters."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


SEVERITY_PRIORITY = {
    "CRITICAL": 5,
    "ERROR": 4,
    "WARNING": 3,
    "UNKNOWN": 2,
    "INFO": 1,
    "DEBUG": 0,
}


def group_events(
    entries: list[dict[str, Any]],
    repeated_threshold: int = 3,
    include_info_debug: bool = False,
) -> list[dict[str, Any]]:
    """Aggregate identical normalized messages into incident event groups."""
    buckets: dict[tuple[str, str], dict[str, Any]] = {}

    for entry in entries:
        # Stack trace lines belong to their parent error; keep grouping on primary events
        if entry.get("is_multiline_continuation"):
            continue
        level = entry["level"]
        if not include_info_debug and level in ("INFO", "DEBUG"):
            continue

        key = (level, entry["normalized_message"])
        ts_iso = entry.get("timestamp_iso")
        ts_dt = entry.get("timestamp_dt")
        line_no = int(entry["line_number"])
        comp = entry.get("component")

        if key not in buckets:
            buckets[key] = {
                "level": level,
                "signature": entry["normalized_message"],
                "sample_message": entry["message"],
                "count": 0,
                "first_seen": ts_iso,
                "last_seen": ts_iso,
                "_first_dt": ts_dt,
                "_last_dt": ts_dt,
                "first_line": line_no,
                "last_line": line_no,
                "sample_lines": [],
                "components": defaultdict(int),
            }

        grp = buckets[key]
        grp["count"] += 1
        grp["last_line"] = line_no
        if ts_iso:
            if grp["first_seen"] is None:
                grp["first_seen"] = ts_iso
            grp["last_seen"] = ts_iso
        if ts_dt is not None:
            if grp["_first_dt"] is None or ts_dt < grp["_first_dt"]:
                grp["_first_dt"] = ts_dt
                grp["first_seen"] = ts_iso
            if grp["_last_dt"] is None or ts_dt > grp["_last_dt"]:
                grp["_last_dt"] = ts_dt
                grp["last_seen"] = ts_iso

        if len(grp["sample_lines"]) < 5:
            grp["sample_lines"].append(line_no)
        if comp:
            grp["components"][comp] += 1

    groups: list[dict[str, Any]] = []
    for grp in buckets.values():
        first_dt = grp.pop("_first_dt")
        last_dt = grp.pop("_last_dt")
        span_seconds = (
            max(0.0, (last_dt - first_dt).total_seconds())
            if first_dt is not None and last_dt is not None
            else None
        )
        count = grp["count"]
        rate_per_min = (
            round(count / max(span_seconds / 60.0, 1.0 / 60.0), 1)
            if span_seconds is not None and count > 1
            else None
        )
        grp["span_seconds"] = round(span_seconds, 2) if span_seconds is not None else None
        grp["rate_per_minute"] = rate_per_min
        grp["is_repeated"] = count >= repeated_threshold
        grp["is_flood"] = count >= max(10, repeated_threshold * 3)
        grp["components"] = sorted(
            grp["components"].keys(),
            key=lambda k: grp["components"][k],
            reverse=True,
        )[:5]
        groups.append(grp)

    groups.sort(
        key=lambda g: (
            SEVERITY_PRIORITY.get(g["level"], 0),
            g["count"],
        ),
        reverse=True,
    )
    return groups



def summarize_error_clusters(groups: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize total fault clusters, repeated clusters, and error concentration."""
    repeated = sum(1 for g in groups if g.get("is_repeated"))
    total_events = sum(int(g.get("count", 0)) for g in groups)
    return {
        "cluster_count": len(groups),
        "repeated_clusters": repeated,
        "total_clustered_events": total_events,
    }



def has_dominant_error_cluster(groups: list[dict[str, Any]], min_share: float = 0.5) -> bool:
    """Return True when the top fault cluster represents >= min_share of grouped events."""
    total = sum(int(g.get("count", 0)) for g in groups)
    if total <= 0:
        return False
    top = max(int(g.get("count", 0)) for g in groups)
    return (top / total) >= float(min_share)
