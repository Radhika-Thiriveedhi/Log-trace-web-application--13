"""Anomaly detection for time gaps, error floods, severity spikes, and unrecognized output."""

from __future__ import annotations

from statistics import median
from typing import Any

from utils.helpers import format_duration


def detect_time_gaps(
    sorted_timestamped: list[dict[str, Any]],
    threshold_seconds: int = 60,
) -> list[dict[str, Any]]:
    """Identify unusually long silence intervals between consecutive log events."""
    primary = [e for e in sorted_timestamped if not e.get("is_multiline_continuation")]
    if len(primary) < 2:
        return []

    deltas: list[tuple[float, dict[str, Any], dict[str, Any]]] = []
    for prev, curr in zip(primary, primary[1:]):
        delta = (curr["timestamp_dt"] - prev["timestamp_dt"]).total_seconds()
        if delta > 0:
            deltas.append((delta, prev, curr))

    if not deltas:
        return []

    raw_deltas = [d[0] for d in deltas]
    med_delta = median(raw_deltas)
    # Require exceeding both user threshold and adaptive multiple of typical cadence
    effective_threshold = (
        max(float(threshold_seconds), med_delta * 6.0)
        if len(raw_deltas) >= 12 and med_delta > 0
        else float(threshold_seconds)
    )

    gaps: list[dict[str, Any]] = []
    for delta, prev, curr in deltas:
        if delta >= effective_threshold:
            severity = "HIGH" if delta >= threshold_seconds * 4 else "MEDIUM"
            gaps.append(
                {
                    "type": "time_gap",
                    "severity": severity,
                    "title": f"Unusual log gap of {format_duration(delta)}",
                    "description": (
                        f"No events logged for {format_duration(delta)} between line {prev['line_number']} "
                        f"and line {curr['line_number']}."
                    ),
                    "duration_seconds": round(delta, 2),
                    "start_time": prev["timestamp_iso"],
                    "end_time": curr["timestamp_iso"],
                    "from_line": prev["line_number"],
                    "to_line": curr["line_number"],
                    "before_message": prev["message"][:160],
                    "after_message": curr["message"][:160],
                }
            )

    gaps.sort(key=lambda g: g["duration_seconds"], reverse=True)
    return gaps


def detect_repeated_error_storms(
    event_groups: list[dict[str, Any]],
    repeated_threshold: int = 3,
) -> list[dict[str, Any]]:
    """Flag recurring error/critical patterns occurring unusually frequently."""
    storms: list[dict[str, Any]] = []
    for grp in event_groups:
        if grp["level"] not in ("CRITICAL", "ERROR"):
            continue
        if grp["count"] < max(5, repeated_threshold * 2):
            continue
        severity = "HIGH" if grp["count"] >= 20 or grp["level"] == "CRITICAL" else "MEDIUM"
        rate_note = (
            f" (~{grp['rate_per_minute']}/min)"
            if grp.get("rate_per_minute") is not None
            else ""
        )
        storms.append(
            {
                "type": "repeated_error",
                "severity": severity,
                "title": f"{grp['level']} pattern repeated {grp['count']} times{rate_note}",
                "description": grp["sample_message"][:200],
                "count": grp["count"],
                "start_time": grp.get("first_seen"),
                "end_time": grp.get("last_seen"),
                "from_line": grp.get("first_line"),
                "to_line": grp.get("last_line"),
            }
        )
    return storms[:10]


def detect_severity_spikes(
    severity_buckets: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Detect time windows with sudden spikes in ERROR + CRITICAL volume."""
    if len(severity_buckets) < 4:
        return []

    failure_counts = [b["ERROR"] + b["CRITICAL"] for b in severity_buckets]
    med_failures = median(failure_counts)
    spike_floor = max(4.0, med_failures * 3.0)

    spikes: list[dict[str, Any]] = []
    for bucket in severity_buckets:
        fail_total = bucket["ERROR"] + bucket["CRITICAL"]
        if fail_total >= spike_floor and fail_total > 0:
            spikes.append(
                {
                    "type": "error_spike",
                    "severity": "HIGH" if bucket["CRITICAL"] > 0 or fail_total >= spike_floor * 2 else "MEDIUM",
                    "title": f"Failure spike at {bucket['label']} ({fail_total} failures)",
                    "description": (
                        f"Bucket recorded {bucket['CRITICAL']} CRITICAL, {bucket['ERROR']} ERROR, "
                        f"and {bucket['WARNING']} WARNING events."
                    ),
                    "count": fail_total,
                    "start_time": bucket["start_iso"],
                    "end_time": bucket["end_iso"],
                }
            )
    return spikes[:8]


def detect_unrecognized_anomaly(
    total_lines: int, unrecognized_lines: int
) -> list[dict[str, Any]]:
    """Surface an anomaly when a meaningful share of log lines could not be parsed."""
    if total_lines <= 0 or unrecognized_lines <= 0:
        return []
    ratio = unrecognized_lines / total_lines
    if unrecognized_lines >= 5 or ratio >= 0.05:
        pct = round(ratio * 100, 1)
        return [
            {
                "type": "unrecognized_lines",
                "severity": "MEDIUM" if ratio < 0.25 else "HIGH",
                "title": f"{unrecognized_lines} unrecognized lines ({pct}%)",
                "description": (
                    f"{unrecognized_lines} of {total_lines} non-empty lines lacked a standard timestamp "
                    "or severity token and were preserved as UNKNOWN for manual review."
                ),
                "count": unrecognized_lines,
                "start_time": None,
                "end_time": None,
            }
        ]
    return []


def detect_all_anomalies(
    sorted_timestamped: list[dict[str, Any]],
    event_groups: list[dict[str, Any]],
    severity_buckets: list[dict[str, Any]],
    total_lines: int,
    unrecognized_lines: int,
    time_gap_threshold: int = 60,
    repeated_threshold: int = 3,
) -> list[dict[str, Any]]:
    """Run all anomaly detectors and return severity-ordered findings."""
    anomalies: list[dict[str, Any]] = []
    anomalies.extend(detect_time_gaps(sorted_timestamped, threshold_seconds=time_gap_threshold))
    anomalies.extend(detect_repeated_error_storms(event_groups, repeated_threshold=repeated_threshold))
    anomalies.extend(detect_severity_spikes(severity_buckets))
    anomalies.extend(detect_unrecognized_anomaly(total_lines, unrecognized_lines))

    sev_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
    anomalies.sort(key=lambda a: sev_rank.get(a.get("severity", "LOW"), 0), reverse=True)
    return anomalies



def count_high_severity_anomalies(anomalies: list[dict[str, Any]]) -> int:
    """Return total HIGH severity anomalies or silence intervals detected."""
    return sum(1 for item in anomalies if str(item.get("severity", "")).upper() == "HIGH")



def summarize_anomalies(anomalies: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize total anomalies, high severity count, and silence time gaps."""
    time_gaps = [a for a in anomalies if a.get("type") == "time_gap"]
    max_gap = max((float(a.get("duration_seconds", 0) or 0) for a in time_gaps), default=0.0)
    return {
        "total_anomalies": len(anomalies),
        "high_severity": count_high_severity_anomalies(anomalies),
        "time_gap_count": len(time_gaps),
        "max_gap_seconds": round(max_gap, 2),
    }



def has_critical_silence_gap(anomalies: list[dict[str, Any]], min_seconds: float = 120.0) -> bool:
    """Return True if any detected log silence interval equals or exceeds min_seconds."""
    return summarize_anomalies(anomalies)["max_gap_seconds"] >= float(min_seconds)
