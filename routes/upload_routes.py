"""Routes for uploading log files, launching sample analyses, and validation."""

from __future__ import annotations

from pathlib import Path

from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from analyzer.incident_analyzer import analyze_log_file
from analyzer.report_generator import generate_incident_chart
from models.analysis_model import save_analysis, update_chart_filename
from routes.main_routes import SAMPLE_CATALOG
from utils.file_handler import (
    copy_sample_to_uploads,
    resolve_safe_path,
    save_uploaded_file,
)
from utils.validators import validate_time_gap_threshold, validate_upload_file

upload_bp = Blueprint("upload", __name__)


def _wants_json() -> bool:
    return (
        request.headers.get("X-Requested-With") == "XMLHttpRequest"
        or request.accept_mimetypes.best == "application/json"
    )


def _run_and_persist(
    original_name: str,
    stored_name: str,
    saved_path: Path,
    size_bytes: int,
    gap_threshold: int,
) -> int:
    analysis_data, entries = analyze_log_file(
        file_path=saved_path,
        original_filename=original_name,
        stored_filename=stored_name,
        file_size_bytes=size_bytes,
        time_gap_threshold=gap_threshold,
        repeated_threshold=current_app.config.get("REPEATED_ERROR_THRESHOLD", 3),
        sequence_window_seconds=current_app.config.get("SEQUENCE_WINDOW_SECONDS", 300),
        max_lines=current_app.config.get("MAX_LOG_LINES", 200_000),
    )
    analysis_id = save_analysis(analysis_data, entries)
    analysis_data["id"] = analysis_id

    chart_filename = generate_incident_chart(
        analysis_data, current_app.config["REPORTS_FOLDER"]
    )
    if chart_filename:
        update_chart_filename(analysis_id, chart_filename)
    return analysis_id


@upload_bp.route("/upload", methods=["GET", "POST"])
def upload_log():
    """Render the log upload page and process .log/.txt submissions."""
    if request.method == "GET":
        max_mb = int(current_app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024))
        return render_template(
            "upload.html",
            max_mb=max_mb,
            allowed_extensions=sorted(current_app.config["ALLOWED_EXTENSIONS"]),
            default_gap=current_app.config.get("DEFAULT_TIME_GAP_SECONDS", 60),
            samples=SAMPLE_CATALOG,
        )

    gap_threshold = validate_time_gap_threshold(
        request.form.get("time_gap_threshold"),
        default=current_app.config.get("DEFAULT_TIME_GAP_SECONDS", 60),
    )

    sample_name = (request.form.get("sample_name") or "").strip()
    if sample_name:
        allowed_samples = {s["filename"] for s in SAMPLE_CATALOG}
        if sample_name not in allowed_samples:
            flash("Unknown sample log requested.", "danger")
            return redirect(url_for("upload.upload_log"))
        sample_path = resolve_safe_path(
            current_app.config["SAMPLE_LOGS_FOLDER"], sample_name
        )
        orig, stored, saved_path, size_bytes = copy_sample_to_uploads(
            sample_path, current_app.config["UPLOAD_FOLDER"]
        )
        analysis_id = _run_and_persist(orig, stored, saved_path, size_bytes, gap_threshold)
        flash(f"Sample incident '{orig}' analyzed successfully.", "success")
        return redirect(url_for("analysis.analysis_detail", analysis_id=analysis_id))

    file_storage = request.files.get("logfile")
    validation = validate_upload_file(
        file_storage,
        allowed_extensions=current_app.config["ALLOWED_EXTENSIONS"],
        max_bytes=current_app.config["MAX_CONTENT_LENGTH"],
    )
    if not validation.is_valid:
        if _wants_json():
            return jsonify({"ok": False, "error": validation.error}), 400
        flash(validation.error or "Invalid upload.", "danger")
        return redirect(url_for("upload.upload_log"))

    assert file_storage is not None
    orig, stored, saved_path, size_bytes = save_uploaded_file(
        file_storage, current_app.config["UPLOAD_FOLDER"]
    )
    analysis_id = _run_and_persist(orig, stored, saved_path, size_bytes, gap_threshold)
    target_url = url_for("analysis.analysis_detail", analysis_id=analysis_id)

    if _wants_json():
        return jsonify({"ok": True, "analysis_id": analysis_id, "redirect_url": target_url})

    flash(f"Analyzed '{orig}' and reconstructed incident timeline.", "success")
    return redirect(target_url)
