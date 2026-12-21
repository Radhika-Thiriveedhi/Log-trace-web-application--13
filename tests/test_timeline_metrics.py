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
