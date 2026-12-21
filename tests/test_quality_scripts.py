"""Automated verification for LogTrace quality and smoke scripts."""

from __future__ import annotations

from scripts.check_quality import run_quality_checks


def test_quality_auditor_passes_without_issues():
    assert run_quality_checks() == []

from scripts.verify_platform import run_smoke_verification


def test_smoke_verification_runner_succeeds():
    res = run_smoke_verification()
    assert res["analyses_count"] == 1 and res["sample_logs_count"] >= 3



def test_day2_samples_catalog_endpoint_responds_200(client):
    res = client.get("/api/samples")
    assert res.status_code == 200 and res.get_json()["count"] >= 3
