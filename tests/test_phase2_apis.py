"""Tests for Phase 2 report summary, diff comparison JSON APIs, and severity helpers."""

from __future__ import annotations

from tests.test_api_endpoints import _upload_sample


def test_reports_summary_json_lists_analyses(client):
    _upload_sample(client)
    res = client.get("/api/reports/summary")
    assert res.status_code == 200 and res.get_json()["count"] >= 1
