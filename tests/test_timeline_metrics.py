"""Unit, API, and edge-case tests for timeline milestones and anomaly telemetry."""

from __future__ import annotations

from analyzer.anomaly_detector import has_critical_silence_gap, summarize_anomalies
from analyzer.timeline_builder import has_incident_recovery_marker, summarize_timeline_milestones
from tests.test_api_endpoints import _upload_sample
from utils.helpers import format_cluster_count_label


def test_timeline_milestone_and_recovery_helpers():
    tl = [
        {"kind": "MILESTONE", "phase": "First Warning", "level": "WARNING"},
        {"kind": "EVENT", "phase": "Critical Failure", "level": "CRITICAL"},
        {"kind": "MILESTONE", "phase": "Recovery Signal", "level": "INFO"},
    ]
    res = summarize_timeline_milestones(tl)
    assert res == {"total_events": 3, "milestone_count": 2, "critical_events": 1}
    assert has_incident_recovery_marker(tl) is True
    assert has_incident_recovery_marker([]) is False



def test_anomaly_summary_silence_gap_and_cluster_badge():
    anoms = [
        {"type": "time_gap", "severity": "HIGH", "duration_seconds": 150.5},
        {"type": "error_flood", "severity": "MEDIUM"},
    ]
    res = summarize_anomalies(anoms)
    assert res == {"total_anomalies": 2, "high_severity": 1, "time_gap_count": 1, "max_gap_seconds": 150.5}
    assert has_critical_silence_gap(anoms, min_seconds=120.0) is True
    assert format_cluster_count_label(1) == "1 cluster"
    assert format_cluster_count_label("bad") == "0 clusters"



def test_timeline_and_anomaly_metrics_apis_succeed(client):
    aid = _upload_sample(client)
    t_res = client.get(f"/api/analysis/{aid}/timeline-metrics")
    assert t_res.status_code == 200 and t_res.get_json()["total_events"] >= 1
    a_res = client.get(f"/api/analysis/{aid}/anomaly-metrics")
    assert a_res.status_code == 200 and a_res.get_json()["time_gap_count"] >= 1



def test_day2_telemetry_apis_return_404_for_missing_analysis(client):
    assert client.get("/api/analysis/999999/timeline-metrics").status_code == 404
    assert client.get("/api/analysis/999999/anomaly-metrics").status_code == 404



def test_empty_anomalies_and_negative_badge_count():
    assert summarize_anomalies([]) == {
        "total_anomalies": 0,
        "high_severity": 0,
        "time_gap_count": 0,
        "max_gap_seconds": 0.0,
    }
    assert format_cluster_count_label(-4) == "0 clusters"
    assert format_cluster_count_label(3) == "3 clusters"



def test_has_critical_silence_gap_false_below_threshold():
    assert has_critical_silence_gap([{"type": "time_gap", "duration_seconds": 30}], min_seconds=120.0) is False



def test_timeline_summary_zero_on_empty_input():
    assert summarize_timeline_milestones([]) == {
        "total_events": 0,
        "milestone_count": 0,
        "critical_events": 0,
    }
