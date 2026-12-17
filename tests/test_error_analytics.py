"""Unit, API, and validation tests for cluster density and severity rate metrics."""

from __future__ import annotations

from analyzer.error_detector import compute_severity_rates, is_elevated_failure_rate
from analyzer.event_grouper import has_dominant_error_cluster, summarize_error_clusters
from tests.test_api_endpoints import _upload_sample
from utils.validators import clamp_log_line_limit, is_safe_sample_filename


def test_cluster_summary_and_dominance_detection():
    groups = [
        {"level": "ERROR", "count": 8, "is_repeated": True},
        {"level": "WARNING", "count": 2, "is_repeated": False},
    ]
    res = summarize_error_clusters(groups)
    assert res == {"cluster_count": 2, "repeated_clusters": 1, "total_clustered_events": 10}
    assert has_dominant_error_cluster(groups, min_share=0.5) is True
    assert has_dominant_error_cluster([], min_share=0.5) is False
