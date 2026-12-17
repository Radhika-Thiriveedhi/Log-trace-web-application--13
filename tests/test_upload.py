"""Integration tests for file upload validation, routes, reports, and security."""

import io


def test_main_pages_render_successfully(client):
    for route in ("/", "/dashboard", "/upload", "/history", "/compare", "/reports"):
        resp = client.get(route)
        assert resp.status_code == 200, f"Failed route {route}"


def test_upload_rejects_invalid_extension_empty_and_binary(client):
    # Wrong extension
    resp = client.post(
        "/upload",
        data={"logfile": (io.BytesIO(b"2026-12-17 INFO ok"), "script.py")},
        follow_redirects=True,
    )
    assert b"Unsupported file type" in resp.data

    # Empty file
    resp_empty = client.post(
        "/upload",
        data={"logfile": (io.BytesIO(b""), "empty.log")},
        follow_redirects=True,
    )
    assert b"empty" in resp_empty.data.lower()

    # Binary disguised as .log
    resp_bin = client.post(
        "/upload",
        data={"logfile": (io.BytesIO(b"\x89PNG\r\n\x1a\n\x00\x00\x00"), "fake.log")},
        follow_redirects=True,
    )
    assert b"binary" in resp_bin.data.lower()


def test_full_upload_analysis_timeline_and_reports_flow(client):
    sample_payload = (
        "2026-12-17 10:00:00 INFO [web] Server listening\n"
        "2026-12-17 10:00:12 WARNING [db] Slow query 2100ms\n"
        "2026-12-17 10:00:20 ERROR [db] Timeout <test> & retry failed\n"
        "2026-12-17 10:00:21 ERROR [db] Timeout <test> & retry failed\n"
        "2026-12-17 10:00:22 ERROR [db] Timeout <test> & retry failed\n"
        "2026-12-17 10:00:25 CRITICAL [web] Worker crashed\n"
        "2026-12-17 10:02:40 INFO [web] Worker restarted\n"
    ).encode("utf-8")

    resp = client.post(
        "/upload",
        data={
            "logfile": (io.BytesIO(sample_payload), "prod_outage.log"),
            "time_gap_threshold": "60",
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert resp.status_code == 302
    analysis_url = resp.headers["Location"]
    assert "/analysis/" in analysis_url
    analysis_id = analysis_url.rstrip("/").split("/")[-1]

    # Check analysis, timeline, errors, and JSON API views
    assert client.get(f"/analysis/{analysis_id}").status_code == 200
    assert client.get(f"/timeline/{analysis_id}").status_code == 200
    assert client.get(f"/errors/{analysis_id}").status_code == 200

    api_logs = client.get(f"/api/analysis/{analysis_id}/logs?level=ERROR")
    assert api_logs.status_code == 200
    assert api_logs.get_json()["total"] == 3

    # Check chart PNG, PDF report (including XML special chars '<' and '&'), and CSV exports
    chart_resp = client.get(f"/reports/{analysis_id}/chart")
    assert chart_resp.status_code == 200
    assert chart_resp.mimetype == "image/png"

    pdf_resp = client.get(f"/reports/{analysis_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF-")

    csv_entries = client.get(f"/reports/{analysis_id}/csv?type=entries")
    assert csv_entries.status_code == 200
    assert b"Line Number" in csv_entries.data

    csv_groups = client.get(f"/reports/{analysis_id}/csv?type=groups")
    assert csv_groups.status_code == 200
    assert b"Normalized Signature" in csv_groups.data

    # Delete workflow
    del_resp = client.post(f"/history/{analysis_id}/delete", follow_redirects=True)
    assert del_resp.status_code == 200
    assert client.get(f"/analysis/{analysis_id}").status_code == 404


def test_sample_incident_launch_and_404_page(client):
    resp = client.post(
        "/upload",
        data={"sample_name": "checkout-outage.log"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"checkout-outage.log" in resp.data

    missing = client.get("/analysis/999999")
    assert missing.status_code == 404
    assert b"404" in missing.data


def test_csv_formula_neutralization_and_compare_route(client):
    payload_a = b"2026-12-17 08:00:00 ERROR [calc] =CMD('bad') failed\n"
    payload_b = (
        b"2026-12-17 09:00:00 ERROR [calc] =CMD('bad') failed\n"
        b"2026-12-17 09:00:05 CRITICAL [db] Deadlock detected\n"
    )
    r1 = client.post(
        "/upload",
        data={"logfile": (io.BytesIO(payload_a), "run_a.log")},
        follow_redirects=False,
    )
    r2 = client.post(
        "/upload",
        data={"logfile": (io.BytesIO(payload_b), "run_b.log")},
        follow_redirects=False,
    )
    id1 = r1.headers["Location"].rstrip("/").split("/")[-1]
    id2 = r2.headers["Location"].rstrip("/").split("/")[-1]

    csv_resp = client.get(f"/reports/{id1}/csv?type=entries")
    assert csv_resp.status_code == 200
    assert b"'=CMD('bad') failed" in csv_resp.data

    cmp_resp = client.get(f"/compare?baseline={id1}&target={id2}")
    assert cmp_resp.status_code == 200
    assert b"Deadlock detected" in cmp_resp.data
    assert b"New Fault Patterns in Target" in cmp_resp.data

    # Also confirm security headers are attached
    assert cmp_resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert cmp_resp.headers.get("X-Frame-Options") == "SAMEORIGIN"


def test_unknown_sample_log_name_redirects_cleanly(client):
    res = client.post('/upload', data={'sample_name': 'does-not-exist.log'}, follow_redirects=True)
    assert res.status_code == 200 and b'Unknown sample' in res.data

def test_builtin_sample_checkout_outage_analyzes(client):
    res = client.post('/upload', data={'sample_name': 'checkout-outage.log'}, follow_redirects=True)
    assert res.status_code == 200 and b'checkout-outage.log' in res.data

def test_empty_xhr_upload_returns_400_json(client):
    res = client.post('/upload', data={'logfile': (io.BytesIO(b''), 'empty.log')}, headers={'X-Requested-With': 'XMLHttpRequest'})
    assert res.status_code == 400 and res.get_json()['ok'] is False

def test_whitespace_only_log_rejected(client):
    res = client.post('/upload', data={'logfile': (io.BytesIO(b'   \n\t  '), 'blank.log')}, follow_redirects=True)
    assert b'whitespace' in res.data.lower()

def test_missing_file_returns_json_400_over_xhr(client):
    res = client.post('/upload', data={}, headers={'X-Requested-With': 'XMLHttpRequest'})
    assert res.status_code == 400 and res.get_json()['ok'] is False
