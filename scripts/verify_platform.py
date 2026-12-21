"""Isolated runtime smoke test booting LogTrace, ingesting a sample log, and probing /health."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app, summarize_runtime_diagnostics
from config import TestingConfig


def run_smoke_verification() -> dict:
    """Boot isolated LogTrace instance in temp storage and verify sample ingestion + health."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        class SmokeConfig(TestingConfig):
            INSTANCE_DIR = tmp_path / "instance"
            DATABASE_PATH = tmp_path / "instance" / "smoke.db"
            UPLOAD_FOLDER = tmp_path / "uploads"
            REPORTS_FOLDER = tmp_path / "reports"

        app = create_app(SmokeConfig)
        with app.app_context():
            client = app.test_client()
            assert client.get("/health").status_code == 200
            assert client.get("/api/dashboard/summary").status_code == 200
            up = client.post("/upload", data={"sample_name": "checkout-outage.log"}, follow_redirects=True)
            assert up.status_code == 200
            diag = summarize_runtime_diagnostics(app)
            assert diag["analyses_count"] == 1
            return diag


if __name__ == "__main__":
    print(f"LogTrace smoke verification passed: {run_smoke_verification()}")
