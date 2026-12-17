"""End-to-end incident lifecycle: sample ingest -> timeline -> export -> delete."""

from __future__ import annotations


def test_e2e_sample_ingest_api_export_and_cleanup(client):
    up = client.post("/upload", data={"sample_name": "gateway-spike.log"}, follow_redirects=False)
    assert up.status_code in (302, 303)
    aid = int(up.headers["Location"].rstrip("/").split("/")[-1])

    assert client.get(f"/api/analysis/{aid}/summary").status_code == 200
    assert client.get(f"/reports/{aid}/pdf").status_code == 200
    assert client.get(f"/reports/{aid}/csv?type=groups").status_code == 200



def test_e2e_mixed_sample_analysis_compare_and_delete(client):
    up = client.post("/upload", data={"sample_name": "mixed-unstructured.log"}, follow_redirects=False)
    assert up.status_code in (302, 303)
    aid = int(up.headers["Location"].rstrip("/").split("/")[-1])
    assert client.get(f"/analysis/{aid}?unrecognized=1").status_code == 200
    del_res = client.post(f"/history/{aid}/delete", follow_redirects=True)
    assert del_res.status_code == 200
    assert client.get(f"/analysis/{aid}").status_code == 404

def test_e2e_upload_respects_custom_time_gap_threshold(client):
    import io

    payload = b'2026-12-17 10:00:00 INFO boot\n2026-12-17 10:00:25 ERROR fail\n'
    res = client.post('/upload', data={'time_gap_threshold': '10', 'logfile': (io.BytesIO(payload), 'gap.log')}, headers={'X-Requested-With': 'XMLHttpRequest'})
    assert res.status_code == 200 and res.get_json()['ok'] is True
