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



def test_compute_severity_rates_and_elevated_threshold():
    sample = {"total_lines": 20, "error_count": 4, "critical_count": 2, "warning_count": 1}
    rates = compute_severity_rates(sample)
    assert rates["error_rate_pct"] == 20.0
    assert rates["critical_rate_pct"] == 10.0
    assert is_elevated_failure_rate(sample, threshold_pct=25.0) is True
    assert is_elevated_failure_rate({"total_lines": 100, "error_count": 1, "critical_count": 0}, threshold_pct=15.0) is False



def test_cluster_metrics_and_severity_rates_apis(client):
    aid = _upload_sample(client)
    cm = client.get(f"/api/analysis/{aid}/cluster-metrics")
    assert cm.status_code == 200 and cm.get_json()["cluster_count"] >= 1
    sr = client.get(f"/api/analysis/{aid}/severity-rates")
    assert sr.status_code == 200 and sr.get_json()["error_rate_pct"] > 0



def test_error_analytics_apis_return_404_when_missing(client):
    assert client.get("/api/analysis/999999/cluster-metrics").status_code == 404
    assert client.get("/api/analysis/999999/severity-rates").status_code == 404



def test_sample_filename_validator_blocks_traversal():
    assert is_safe_sample_filename("checkout-outage.log") is True
    assert is_safe_sample_filename("../secret.log") is False
    assert is_safe_sample_filename("bad/path.log") is False
    assert is_safe_sample_filename("not-a-log.txt") is False



def test_clamp_log_line_limit_boundaries():
    assert clamp_log_line_limit("500000") == 200_000
    assert clamp_log_line_limit("2") == 10
    assert clamp_log_line_limit("invalid") == 1000



def test_severity_rates_zero_lines_safe():
    rates = compute_severity_rates({"total_lines": 0, "error_count": 0, "critical_count": 0})
    assert rates["error_rate_pct"] == 0.0 and rates["critical_rate_pct"] == 0.0
