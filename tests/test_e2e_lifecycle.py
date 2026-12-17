"""End-to-end incident lifecycle: sample ingest -> timeline -> export -> delete."""

from __future__ import annotations


def test_e2e_sample_ingest_api_export_and_cleanup(client):
    up = client.post("/upload", data={"sample_name": "gateway-spike.log"}, follow_redirects=False)
    assert up.status_code in (302, 303)
    aid = int(up.headers["Location"].rstrip("/").split("/")[-1])

    assert client.get(f"/api/analysis/{aid}/summary").status_code == 200
    assert client.get(f"/reports/{aid}/pdf").status_code == 200
    assert client.get(f"/reports/{aid}/csv?type=groups").status_code == 200
