"""Main Flask application factory and entrypoint for LogTrace."""

from __future__ import annotations

import secrets
from typing import Type

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for

from config import Config
from database.db import init_db
from routes import analysis_bp, main_bp, report_bp, upload_bp
from utils.file_handler import ensure_directory
from utils.helpers import (
    format_bytes,
    format_display_timestamp,
    format_duration,
    truncate_text,
)


def _get_or_create_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(24)
        session["_csrf_token"] = token
    return token


def create_app(config_class: Type[Config] | Config = Config) -> Flask:
    """Create and configure the LogTrace Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    ensure_directory(app.config["UPLOAD_FOLDER"])
    ensure_directory(app.config["REPORTS_FOLDER"])
    ensure_directory(app.config["INSTANCE_DIR"])
    init_db(app.config["DATABASE_PATH"])

    # Register blueprints
    app.register_blueprint(main_bp)
    app.register_blueprint(upload_bp)
    app.register_blueprint(analysis_bp)
    app.register_blueprint(report_bp)

    # Register template filters and context helpers
    app.jinja_env.filters["format_bytes"] = format_bytes
    app.jinja_env.filters["format_duration"] = format_duration
    app.jinja_env.filters["format_ts"] = format_display_timestamp
    app.jinja_env.filters["truncate_text"] = truncate_text

    @app.context_processor
    def inject_globals():
        return {
            "app_name": app.config.get("APP_NAME", "LogTrace"),
            "app_tagline": app.config.get(
                "APP_TAGLINE", "Application Incident Timeline Reconstructor"
            ),
            "csrf_token": _get_or_create_csrf_token,
        }

    @app.before_request
    def verify_csrf():
        if not app.config.get("WTF_CSRF_ENABLED", True):
            return
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("_csrf_token")
            submitted = request.form.get("csrf_token") or request.headers.get(
                "X-CSRF-Token"
            )
            if not expected or not submitted or not secrets.compare_digest(
                expected, submitted
            ):
                if request.headers.get("X-Requested-With") == "XMLHttpRequest":
                    return {"ok": False, "error": "Invalid or missing CSRF token."}, 403
                abort(403)

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        return response

    @app.errorhandler(404)
    def handle_404(_err):
        return render_template("404.html"), 404

    @app.errorhandler(413)
    def handle_413(_err):
        max_mb = int(app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024))
        flash(f"Upload rejected: file exceeds the {max_mb} MB limit.", "danger")
        return redirect(url_for("upload.upload_log"))

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)



def summarize_runtime_diagnostics(flask_app: Flask | None = None) -> dict:
    """Summarize stored analyses count and sample log readiness inside app context."""
    from models.analysis_model import count_analyses

    target = flask_app or app
    samples_dir = target.config.get("SAMPLE_LOGS_FOLDER")
    samples = list(samples_dir.glob("*.log")) if samples_dir and samples_dir.exists() else []
    return {
        "app_name": target.config.get("APP_NAME", "LogTrace"),
        "analyses_count": count_analyses(),
        "sample_logs_count": len(samples),
    }
