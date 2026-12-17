"""Shared pytest fixtures for isolated Flask app and temporary storage."""

from __future__ import annotations

import pytest

from app import create_app
from config import TestingConfig


@pytest.fixture()
def app(tmp_path):
    """Create an isolated Flask app instance backed by temp directories."""
    class LocalTestConfig(TestingConfig):
        INSTANCE_DIR = tmp_path / "instance"
        DATABASE_PATH = tmp_path / "instance" / "test_logtrace.db"
        UPLOAD_FOLDER = tmp_path / "uploads"
        REPORTS_FOLDER = tmp_path / "reports"

    application = create_app(LocalTestConfig)
    yield application


@pytest.fixture()
def client(app):
    """Return a Flask test client."""
    return app.test_client()
