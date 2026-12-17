"""End-to-end incident analysis orchestrator, sequence detection, and log comparison."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from analyzer.anomaly_detector import detect_all_anomalies, detect_time_gaps
from analyzer.error_detector import identify_root_cause_clues
from analyzer.event_grouper import group_events
from analyzer.log_parser import parse_log_file
from analyzer.timeline_builder import (
    build_incident_timeline,
    build_severity_buckets,
    split_and_sort_entries,
)
from utils.helpers import format_duration


def detect_error_sequences(
    sorted_timestamped: list[dict[str, Any]],
    window_seconds: int = 300,
    max_chains: int = 5,
) -> list[dict[str, Any]]:
    """Reconstruct Precursor -> Escalation -> Failure sequences preceding major faults."""
    primary = [e for e in sorted_timestamped if not e.get("is_multiline_continuation")]
    if not primary:
        return []

    # Target CRITICAL events first, then distinct ERROR clusters if no CRITICAL exists
    targets: list[int] = [
        idx for idx, e in enumerate(primary) if e["level"] == "CRITICAL"
    ]
    if not targets:
        seen_sigs: set[str] = set()
        for idx, e in enumerate(primary):
            if e["level"] == "ERROR" and e["normalized_message"] not in seen_sigs:
                seen_sigs.add(e["normalized_message"])
                targets.append(idx)

    chains: list[dict[str, Any]] = []
    used_target_sigs: set[str] = set()

    for t_idx in targets:
        target = primary[t_idx]
        if target["normalized_message"] in used_target_sigs and len(chains) > 0:
            continue

        t_dt = target["timestamp_dt"]
        precursors: list[dict[str, Any]] = []
        seen_precursor_sigs: set[str] = set()

        for p_idx in range(t_idx - 1, -1, -1):
            cand = primary[p_idx]
            delta = (t_dt - cand["timestamp_dt"]).total_seconds()
            if delta > window_seconds:
                break
            if cand["level"] not in ("WARNING", "ERROR"):
                continue
            sig_key = f"{cand['level']}::{cand['normalized_message']}"
            if sig_key in seen_precursor_sigs:
                continue
            seen_precursor_sigs.add(sig_key)
            precursors.append(
                {
                    "line_number": cand["line_number"],
                    "timestamp": cand["timestamp_iso"],
                    "level": cand["level"],
                    "component": cand.get("component"),
                    "message": cand["message"][:180],
                    "seconds_before_failure": round(delta, 1),
                }
            )
            if len(precursors) >= 5:
                break

        if not precursors:
            continue

        precursors.reverse()
        used_target_sigs.add(target["normalized_message"])
        chains.append(
            {
                "failure_level": target["level"],
                "failure_line": target["line_number"],
                "failure_timestamp": target["timestamp_iso"],
                "failure_component": target.get("component"),
                "failure_message": target["message"][:200],
                "precursors": precursors,
                "lead_time_seconds": precursors[0]["seconds_before_failure"],
            }
        )
        if len(chains) >= max_chains:
            break

    return chains


def determine_incident_severity(
    level_counts: dict[str, int],
    anomalies: list[dict[str, Any]],
) -> str:
    """Compute overall incident severity label from error counts and anomalies."""
    crit = level_counts.get("CRITICAL", 0)
    err = level_counts.get("ERROR", 0)
    warn = level_counts.get("WARNING", 0)
    high_anomalies = sum(1 for a in anomalies if a.get("severity") == "HIGH")

    if crit > 0 or err >= 25 or high_anomalies >= 2:
        return "CRITICAL"
    if err >= 5 or high_anomalies >= 1:
        return "HIGH"
    if err > 0 or warn >= 5:
        return "MEDIUM"
    if warn > 0:
        return "LOW"
    return "HEALTHY"


def build_summary_narrative(
    original_filename: str,
    total_lines: int,
    unrecognized_lines: int,
    level_counts: dict[str, int],
    duration_seconds: float | None,
    event_groups: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
    clues: list[dict[str, Any]],
) -> str:
    """Produce a concise, objective plain-English incident summary."""
    crit = level_counts.get("CRITICAL", 0)
    err = level_counts.get("ERROR", 0)
    warn = level_counts.get("WARNING", 0)
    dur_str = format_duration(duration_seconds)

    parts = [
        f"Analyzed {total_lines:,} non-empty log lines from {original_filename} spanning {dur_str}."
    ]
    parts.append(
        f"Detected {crit} critical, {err} error, and {warn} warning events"
        + (f" ({unrecognized_lines} unrecognized lines preserved)." if unrecognized_lines else ".")
    )

    repeated = [g for g in event_groups if g.get("is_repeated") and g["level"] in ("CRITICAL", "ERROR")]
    if repeated:
        top = repeated[0]
        parts.append(
            f"Top recurring failure ({top['count']}x {top['level']}): \"{top['sample_message'][:95]}\"."
        )

    gaps = [a for a in anomalies if a.get("type") == "time_gap"]
    if gaps:
        parts.append(f"Observed {len(gaps)} unusual log silence gap(s), longest lasting {format_duration(gaps[0]['duration_seconds'])}.")

    if clues:
        parts.append(f"Primary investigative clue: {clues[0]['category']} ({clues[0]['confidence']}).")

    return " ".join(parts)


def analyze_log_file(
    file_path: str | Path,
    original_filename: str,
    stored_filename: str,
    file_size_bytes: int,
    time_gap_threshold: int = 60,
    repeated_threshold: int = 3,
    sequence_window_seconds: int = 300,
    max_lines: int = 200_000,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run the complete LogTrace incident reconstruction pipeline on a log file."""
    parsed = parse_log_file(file_path, max_lines=max_lines)
    entries = parsed["entries"]
    level_counts = parsed["level_counts"]

    sorted_timestamped, _ = split_and_sort_entries(entries)
    first_ts = sorted_timestamped[0]["timestamp_iso"] if sorted_timestamped else None
    last_ts = sorted_timestamped[-1]["timestamp_iso"] if sorted_timestamped else None
    duration_seconds = (
        round(
            (sorted_timestamped[-1]["timestamp_dt"] - sorted_timestamped[0]["timestamp_dt"]).total_seconds(),
            2,
        )
        if len(sorted_timestamped) >= 2
        else (0.0 if len(sorted_timestamped) == 1 else None)
    )

    event_groups = group_events(entries, repeated_threshold=repeated_threshold)
    severity_buckets = build_severity_buckets(sorted_timestamped)
    anomalies = detect_all_anomalies(
        sorted_timestamped=sorted_timestamped,
        event_groups=event_groups,
        severity_buckets=severity_buckets,
        total_lines=parsed["total_lines"],
        unrecognized_lines=parsed["unrecognized_lines"],
        time_gap_threshold=time_gap_threshold,
        repeated_threshold=repeated_threshold,
    )
    time_gaps = detect_time_gaps(sorted_timestamped, threshold_seconds=time_gap_threshold)
    timeline = build_incident_timeline(sorted_timestamped, time_gaps)
    incident_sequences = detect_error_sequences(
        sorted_timestamped, window_seconds=sequence_window_seconds
    )
    root_cause_clues = identify_root_cause_clues(entries, event_groups, anomalies)
    incident_severity = determine_incident_severity(level_counts, anomalies)
    summary_text = build_summary_narrative(
        original_filename=original_filename,
        total_lines=parsed["total_lines"],
        unrecognized_lines=parsed["unrecognized_lines"],
        level_counts=level_counts,
        duration_seconds=duration_seconds,
        event_groups=event_groups,
        anomalies=anomalies,
        clues=root_cause_clues,
    )

    analysis_data = {
        "analysis_uid": uuid.uuid4().hex[:12],
        "original_filename": original_filename,
        "stored_filename": stored_filename,
        "file_size_bytes": file_size_bytes,
        "total_lines": parsed["total_lines"],
        "parsed_lines": parsed["parsed_lines"],
        "unrecognized_lines": parsed["unrecognized_lines"],
        "level_counts": level_counts,
        "critical_count": level_counts.get("CRITICAL", 0),
        "error_count": level_counts.get("ERROR", 0),
        "warning_count": level_counts.get("WARNING", 0),
        "info_count": level_counts.get("INFO", 0),
        "debug_count": level_counts.get("DEBUG", 0),
        "unknown_count": level_counts.get("UNKNOWN", 0),
        "incident_severity": incident_severity,
        "time_gap_threshold": time_gap_threshold,
        "first_timestamp": first_ts,
        "last_timestamp": last_ts,
        "duration_seconds": duration_seconds,
        "summary_text": summary_text,
        "root_cause_clues": root_cause_clues,
        "anomalies": anomalies,
        "timeline": timeline,
        "event_groups": event_groups,
        "severity_buckets": severity_buckets,
        "incident_sequences": incident_sequences,
        "chart_filename": None,
        "truncated": parsed["truncated"],
    }
    return analysis_data, entries


def compare_analyses(
    baseline: dict[str, Any], target: dict[str, Any]
) -> dict[str, Any]:
    """Compare two analyzed log files to surface new, resolved, and shifting error patterns."""
    def _group_map(analysis: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
        mapping: dict[tuple[str, str], dict[str, Any]] = {}
        for grp in analysis.get("event_groups", []):
            if grp.get("level") in ("CRITICAL", "ERROR", "WARNING"):
                mapping[(grp["level"], grp["signature"])] = grp
        return mapping

    map_a = _group_map(baseline)
    map_b = _group_map(target)
    all_keys = set(map_a.keys()) | set(map_b.keys())

    new_patterns: list[dict[str, Any]] = []
    resolved_patterns: list[dict[str, Any]] = []
    changed_patterns: list[dict[str, Any]] = []

    for key in all_keys:
        in_a = map_a.get(key)
        in_b = map_b.get(key)
        level, sig = key
        if in_b and not in_a:
            new_patterns.append(
                {
                    "level": level,
                    "signature": sig,
                    "sample_message": in_b["sample_message"],
                    "count_b": in_b["count"],
                }
            )
        elif in_a and not in_b:
            resolved_patterns.append(
                {
                    "level": level,
                    "signature": sig,
                    "sample_message": in_a["sample_message"],
                    "count_a": in_a["count"],
                }
            )
        elif in_a and in_b:
            delta = in_b["count"] - in_a["count"]
            changed_patterns.append(
                {
                    "level": level,
                    "signature": sig,
                    "sample_message": in_b["sample_message"],
                    "count_a": in_a["count"],
                    "count_b": in_b["count"],
                    "delta": delta,
                }
            )

    new_patterns.sort(key=lambda x: x["count_b"], reverse=True)
    resolved_patterns.sort(key=lambda x: x["count_a"], reverse=True)
    changed_patterns.sort(key=lambda x: abs(x["delta"]), reverse=True)

    return {
        "baseline": baseline,
        "target": target,
        "deltas": {
            "total_lines": target["total_lines"] - baseline["total_lines"],
            "critical": target["critical_count"] - baseline["critical_count"],
            "error": target["error_count"] - baseline["error_count"],
            "warning": target["warning_count"] - baseline["warning_count"],
            "unrecognized": target["unrecognized_lines"] - baseline["unrecognized_lines"],
        },
        "new_patterns": new_patterns,
        "resolved_patterns": resolved_patterns,
        "changed_patterns": changed_patterns,
    }
