"""Automated verification for LogTrace quality and smoke scripts."""

from __future__ import annotations

from scripts.check_quality import run_quality_checks


def test_quality_auditor_passes_without_issues():
    assert run_quality_checks() == []
