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
