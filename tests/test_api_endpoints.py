"""Integration tests for LogTrace JSON telemetry, history, timeline, and cluster APIs."""

from __future__ import annotations

import io


def _upload_sample(client):
    payload = (
        "2026-12-17 10:00:00 INFO [api] Booted worker\n"
        "2026-12-17 10:00:05 ERROR [db] Connection timeout\n"
        "2026-12-17 10:00:06 ERROR [db] Connection timeout\n"
        "2026-12-17 10:00:07 ERROR [db] Connection timeout\n"
        "2026-12-17 10:02:15 CRITICAL [api] Worker halted\n"
    ).encode("utf-8")
    res = client.post(
        "/upload",
        data={"logfile": (io.BytesIO(payload), "sample.log")},
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert res.status_code == 200
    return res.get_json()["analysis_id"]


def test_health_dashboard_history_and_samples_apis(client):
    assert client.get("/health").get_json()["status"] == "ok"
    assert client.get("/api/samples").get_json()["count"] >= 3
    aid = _upload_sample(client)
    assert client.get("/api/dashboard/summary").get_json()["total_analyses"] >= 1
    assert client.get("/api/history?severity=CRITICAL").get_json()["total"] >= 1
    assert client.get(f"/api/analysis/{aid}/timeline").get_json()["count"] >= 1
    assert client.get(f"/api/analysis/{aid}/clusters").get_json()["cluster_count"] >= 1

def test_summarize_runtime_diagnostics_reflects_uploads(app, client):
    from app import summarize_runtime_diagnostics

    with app.app_context():
        before = summarize_runtime_diagnostics(app)['analyses_count']
        _upload_sample(client)
        after = summarize_runtime_diagnostics(app)['analyses_count']
        assert after == before + 1

def test_delete_analysis_removes_record_from_history(client):
    aid = _upload_sample(client)
    del_res = client.post(f'/history/{aid}/delete', follow_redirects=True)
    assert del_res.status_code == 200
    assert client.get(f'/analysis/{aid}').status_code == 404

def test_delete_missing_analysis_flashes_warning(client):
    res = client.post('/history/999999/delete', follow_redirects=True)
    assert res.status_code == 200 and b'not found' in res.data

def test_csv_groups_export_streams_cluster_rows(client):
    aid = _upload_sample(client)
    res = client.get(f'/reports/{aid}/csv?type=groups')
    assert res.status_code == 200 and b'Normalized Signature' in res.data

def test_serve_chart_streams_valid_png_signature(client):
    aid = _upload_sample(client)
    res = client.get(f'/reports/{aid}/chart')
    assert res.status_code == 200 and res.data.startswith(b'\x89PNG')

def test_analysis_api_logs_filters_by_level_and_search(client):
    aid = _upload_sample(client)
    res = client.get(f'/api/analysis/{aid}/logs?level=ERROR&q=Connection')
    assert res.status_code == 200 and res.get_json()['total'] == 3

def test_analysis_api_summary_matches_ingested_levels(client):
    aid = _upload_sample(client)
    res = client.get(f'/api/analysis/{aid}/summary')
    assert res.status_code == 200 and res.get_json()['counts']['ERROR'] == 3

def test_analysis_timeline_api_filters_critical_plus_milestones(client):
    aid = _upload_sample(client)
    res = client.get(f'/api/analysis/{aid}/timeline?level=CRITICAL')
    assert res.status_code == 200 and res.get_json()['count'] >= 1

def test_missing_report_downloads_return_404(client):
    assert client.get('/reports/999999/pdf').status_code == 404
    assert client.get('/reports/999999/csv').status_code == 404
    assert client.get('/reports/999999/chart').status_code == 404

def test_api_history_unmatched_query_returns_zero(client):
    res = client.get('/api/history?q=NoSuchLogFileXYZ')
    assert res.status_code == 200 and res.get_json()['total'] == 0

def test_api_analysis_logs_and_summary_missing_404(client):
    assert client.get('/api/analysis/999999/logs').status_code == 404
    assert client.get('/api/analysis/999999/summary').status_code == 404

def test_delete_analysis_record_returns_none_for_unknown(app):
    from models.analysis_model import delete_analysis_record

    with app.app_context():
        assert delete_analysis_record(999999) is None
