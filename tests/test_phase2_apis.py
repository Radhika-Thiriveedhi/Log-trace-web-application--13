"""Tests for Phase 2 report summary, diff comparison JSON APIs, and severity helpers."""

from __future__ import annotations

from tests.test_api_endpoints import _upload_sample


def test_reports_summary_json_lists_analyses(client):
    _upload_sample(client)
    res = client.get("/api/reports/summary")
    assert res.status_code == 200 and res.get_json()["count"] >= 1



def test_api_compare_endpoints_error_and_diff_paths(client):
    a1 = _upload_sample(client)
    a2 = _upload_sample(client)
    assert client.get(f"/api/compare/{a1}/{a1}").status_code == 400
    assert client.get(f"/api/compare/{a1}/999999").status_code == 404
    ok = client.get(f"/api/compare/{a1}/{a2}")
    assert ok.status_code == 200 and ok.get_json()["baseline_id"] == a1

def test_dashboard_summary_zero_state(client):
    res = client.get('/api/dashboard/summary').get_json()
    assert res['total_analyses'] == 0 and res['critical_incidents'] == 0
