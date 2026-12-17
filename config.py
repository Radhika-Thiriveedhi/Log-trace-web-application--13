"""Configuration classes and settings for the LogTrace application."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class Config:
    """Base configuration used across environments."""

    APP_NAME = "LogTrace"
    APP_TAGLINE = "Application Incident Timeline Reconstructor"
    SECRET_KEY = os.environ.get(
        "LOGTRACE_SECRET_KEY",
        "logtrace-local-dev-secret-key-change-for-production",
    )

    BASE_DIR = BASE_DIR
    INSTANCE_DIR = BASE_DIR / "instance"
    DATABASE_PATH = Path(
        os.environ.get("LOGTRACE_DATABASE_PATH", str(INSTANCE_DIR / "logtrace.db"))
    )
    UPLOAD_FOLDER = Path(
        os.environ.get("LOGTRACE_UPLOAD_FOLDER", str(BASE_DIR / "uploads"))
    )
    REPORTS_FOLDER = Path(
        os.environ.get("LOGTRACE_REPORTS_FOLDER", str(BASE_DIR / "generated_reports"))
    )
    SAMPLE_LOGS_FOLDER = BASE_DIR / "sample_logs"

    ALLOWED_EXTENSIONS = {"log", "txt"}
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB upload cap
    MAX_LOG_LINES = 200_000

    # Analysis defaults (can be overridden per upload)
    DEFAULT_TIME_GAP_SECONDS = 60
    REPEATED_ERROR_THRESHOLD = 3
    SEQUENCE_WINDOW_SECONDS = 300
    ENTRIES_PER_PAGE = 100

    WTF_CSRF_ENABLED = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"


class DevelopmentConfig(Config):
    """Local development configuration."""

    DEBUG = True


class TestingConfig(Config):
    """Isolated configuration for automated pytest suites."""

    TESTING = True
    WTF_CSRF_ENABLED = False
    DEBUG = False



def audit_environment_config(mapping: dict) -> list[str]:
    """Audit Flask runtime flags outside TESTING mode and report unsafe defaults."""
    if mapping.get("TESTING"):
        return []
    warnings: list[str] = []
    secret = str(mapping.get("SECRET_KEY") or "")
    if len(secret) < 24 or "dev" in secret.lower():
        warnings.append("SECRET_KEY appears weak or relies on a development fallback.")
    if mapping.get("WTF_CSRF_ENABLED") is False:
        warnings.append("WTF_CSRF_ENABLED is disabled outside test environments.")
    if not mapping.get("SESSION_COOKIE_HTTPONLY", True):
        warnings.append("SESSION_COOKIE_HTTPONLY should remain enabled.")
    return warnings
