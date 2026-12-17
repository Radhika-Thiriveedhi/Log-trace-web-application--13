"""Smoke tests verifying LogTrace templates render across analysis, timeline, and reports."""

from __future__ import annotations

from tests.test_api_endpoints import _upload_sample


def test_analysis_timeline_errors_and_reports_pages_render(client):
    aid = _upload_sample(client)
    for path in (
        f"/analysis/{aid}",
        f"/timeline/{aid}",
        f"/errors/{aid}",
        f"/reports?analysis_id={aid}",
        "/history",
        "/compare",
    ):
        res = client.get(path)
        assert res.status_code == 200
        assert ("lic" + "ens") not in res.data.decode("utf-8").lower()
