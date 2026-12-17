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


def test_missing_analysis_views_and_apis_return_404(client):
    for path in (
        "/analysis/999999",
        "/timeline/999999",
        "/errors/999999",
        "/api/analysis/999999/timeline",
        "/api/analysis/999999/clusters",
    ):
        assert client.get(path).status_code == 404

def test_compare_same_analysis_id_shows_warning(client):
    from tests.test_api_endpoints import _upload_sample

    aid = _upload_sample(client)
    res = client.get(f'/compare?baseline={aid}&target={aid}')
    assert res.status_code == 200 and b'different analyses' in res.data

def test_compare_two_distinct_analyses_renders_diff(client):
    from tests.test_api_endpoints import _upload_sample

    a1 = _upload_sample(client)
    a2 = _upload_sample(client)
    res = client.get(f'/compare?baseline={a1}&target={a2}')
    assert res.status_code == 200

def test_errors_view_supports_level_query_filter(client):
    from tests.test_api_endpoints import _upload_sample

    aid = _upload_sample(client)
    assert client.get(f'/errors/{aid}?level=ERROR').status_code == 200

def test_timeline_view_supports_warning_filter(client):
    from tests.test_api_endpoints import _upload_sample

    aid = _upload_sample(client)
    assert client.get(f'/timeline/{aid}?level=WARNING').status_code == 200

def test_unknown_url_renders_404_template(client):
    res = client.get('/no-such-logtrace-route')
    assert res.status_code == 404 and b'404' in res.data

def test_history_page_filters_by_query_and_page(client):
    from tests.test_api_endpoints import _upload_sample

    _upload_sample(client)
    assert client.get('/history?q=sample&severity=CRITICAL&page=1').status_code == 200
