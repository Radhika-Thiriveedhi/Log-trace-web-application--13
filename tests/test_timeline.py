"""Tests for chronological timeline building, gap anomalies, escalation chains, and comparison."""

from pathlib import Path

from analyzer.anomaly_detector import detect_time_gaps
from analyzer.incident_analyzer import analyze_log_file, compare_analyses, detect_error_sequences
from analyzer.log_parser import parse_log_lines
from analyzer.timeline_builder import build_incident_timeline, split_and_sort_entries


def test_timeline_and_time_gap_and_error_sequence(tmp_path: Path):
    log_content = "\n".join(
        [
            "2026-12-17 09:00:00 INFO [app] Service started",
            "2026-12-17 09:00:10 WARNING [db] Query latency high (1800ms)",
            "2026-12-17 09:00:15 ERROR [db] Connection pool timeout",
            "2026-12-17 09:00:16 ERROR [db] Connection pool timeout",
            "2026-12-17 09:00:17 ERROR [db] Connection pool timeout",
            "2026-12-17 09:00:25 CRITICAL [health] Health probe failed; worker shutting down",
            "2026-12-17 09:03:45 INFO [app] Service restarted cleanly",
        ]
    )
    log_file = tmp_path / "incident.log"
    log_file.write_text(log_content, encoding="utf-8")

    analysis, entries = analyze_log_file(
        file_path=log_file,
        original_filename="incident.log",
        stored_filename="stored_incident.log",
        file_size_bytes=log_file.stat().st_size,
        time_gap_threshold=60,
    )

    assert analysis["incident_severity"] == "CRITICAL"
    assert analysis["critical_count"] == 1
    assert analysis["error_count"] == 3
    assert analysis["warning_count"] == 1
    assert analysis["duration_seconds"] == 225.0

    # Time gap between 09:00:25 and 09:03:45 (200s >= 60s)
    gaps = [a for a in analysis["anomalies"] if a["type"] == "time_gap"]
    assert len(gaps) == 1
    assert gaps[0]["duration_seconds"] == 200.0

    # Timeline should collapse consecutive identical errors and include GAP
    phases = [ev["phase"] for ev in analysis["timeline"]]
    assert "Log Stream Start" in phases
    assert "First Warning" in phases
    assert "Log Silence / Time Gap" in phases
    assert "Critical Failure" in phases

    # Error sequence should link warning + error precursors to the CRITICAL failure
    assert len(analysis["incident_sequences"]) >= 1
    seq = analysis["incident_sequences"][0]
    assert seq["failure_level"] == "CRITICAL"
    assert len(seq["precursors"]) >= 2


def test_split_and_sort_handles_out_of_order_timestamps():
    lines = [
        "2026-12-17 10:00:10 ERROR [svc] Late logged line",
        "2026-12-17 10:00:02 WARNING [svc] Earlier logged line",
        "unstructured line without timestamp",
    ]
    parsed = parse_log_lines(lines)
    ts_sorted, unts = split_and_sort_entries(parsed["entries"])
    assert len(ts_sorted) == 2
    assert len(unts) == 1
    assert ts_sorted[0]["line_number"] == 2
    assert ts_sorted[1]["line_number"] == 1

    gaps = detect_time_gaps(ts_sorted, threshold_seconds=5)
    assert len(gaps) == 1
    assert gaps[0]["duration_seconds"] == 8.0

    timeline = build_incident_timeline(ts_sorted, gaps)
    assert timeline[0]["line_number"] == 2

    seqs = detect_error_sequences(ts_sorted, window_seconds=60)
    assert len(seqs) == 1


def test_compare_analyses_identifies_new_and_resolved_errors(tmp_path: Path):
    log_a = tmp_path / "a.log"
    log_b = tmp_path / "b.log"
    log_a.write_text(
        "2026-12-17 08:00:00 ERROR [auth] Old token error\n"
        "2026-12-17 08:00:05 WARNING [cache] Cache miss spike\n",
        encoding="utf-8",
    )
    log_b.write_text(
        "2026-12-17 09:00:00 WARNING [cache] Cache miss spike\n"
        "2026-12-17 09:00:02 WARNING [cache] Cache miss spike\n"
        "2026-12-17 09:00:10 CRITICAL [db] Connection refused\n",
        encoding="utf-8",
    )

    a_data, _ = analyze_log_file(log_a, "a.log", "a.log", log_a.stat().st_size)
    b_data, _ = analyze_log_file(log_b, "b.log", "b.log", log_b.stat().st_size)

    diff = compare_analyses(a_data, b_data)
    assert len(diff["new_patterns"]) == 1
    assert diff["new_patterns"][0]["level"] == "CRITICAL"
    assert len(diff["resolved_patterns"]) == 1
    assert diff["resolved_patterns"][0]["level"] == "ERROR"
    assert diff["changed_patterns"][0]["delta"] == 1

def test_split_and_sort_separates_untimestamped():
    res = parse_log_lines(['2026-12-17 10:00:05 INFO a', 'plain line', '2026-12-17 10:00:01 INFO b'])
    ts, un = split_and_sort_entries(res['entries'])
    assert len(ts) == 2 and len(un) == 1 and ts[0]['message'] == 'b'

def test_detect_time_gaps_empty_on_single_entry():
    assert detect_time_gaps([]) == []

def test_count_high_severity_anomalies_filters_medium():
    from analyzer.anomaly_detector import count_high_severity_anomalies

    assert count_high_severity_anomalies([{'severity': 'HIGH'}, {'severity': 'MEDIUM'}, {'severity': 'high'}]) == 2
