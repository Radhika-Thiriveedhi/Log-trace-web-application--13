"""Routes for report generation, PDF/CSV downloads, and Matplotlib chart viewing."""

from __future__ import annotations

import io
from pathlib import Path

from flask import (
    Blueprint,
    abort,
    current_app,
    jsonify,
    render_template,
    request,
    send_file,
)

from analyzer.report_generator import (
    generate_csv_report,
    generate_incident_chart,
    generate_pdf_report,
)
from models.analysis_model import (
    get_all_entries_for_export,
    get_analysis,
    get_analysis_or_404 as _require_analysis,
    list_analyses,
    update_chart_filename,
)
from utils.file_handler import resolve_safe_path

report_bp = Blueprint("reports", __name__)


@report_bp.route("/reports")
def reports_hub():
    """Render the downloadable incident reports hub."""
    selected_id = request.args.get("analysis_id", type=int)
    analyses = list_analyses(limit=50)
    selected_analysis = None
    if selected_id:
        selected_analysis = get_analysis(selected_id)
    elif analyses:
        selected_analysis = get_analysis(analyses[0]["id"])

    return render_template(
        "reports.html",
        analyses=analyses,
        selected_analysis=selected_analysis,
    )


def _send_bytes_file(path: Path, mimetype: str, download_name: str | None = None, as_attachment: bool = False):
    """Stream file contents from memory with strict download isolation headers."""
    from flask import make_response

    payload = io.BytesIO(path.read_bytes())
    payload.seek(0)
    resp = make_response(
        send_file(
            payload,
            mimetype=mimetype,
            as_attachment=as_attachment,
            download_name=download_name,
        )
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    if as_attachment:
        resp.headers["Content-Security-Policy"] = "sandbox"
    return resp


@report_bp.route("/reports/<int:analysis_id>/pdf")
def download_pdf(analysis_id: int):
    """Generate and stream the PDF incident reconstruction report."""
    analysis = _require_analysis(analysis_id)
    pdf_path = generate_pdf_report(analysis, current_app.config["REPORTS_FOLDER"])
    safe_dl_name = f"LogTrace_Report_{analysis['id']}.pdf"
    return _send_bytes_file(
        pdf_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=safe_dl_name,
    )


@report_bp.route("/reports/<int:analysis_id>/csv")
def download_csv(analysis_id: int):
    """Generate and stream parsed entries or grouped errors as CSV."""
    analysis = _require_analysis(analysis_id)
    raw_type = (request.args.get("type") or "entries").strip().lower()
    export_type = raw_type if raw_type in ("entries", "groups") else "entries"

    entries = (
        get_all_entries_for_export(analysis_id)
        if export_type == "entries"
        else []
    )
    csv_path = generate_csv_report(
        analysis,
        entries,
        current_app.config["REPORTS_FOLDER"],
        export_type=export_type,
    )
    safe_dl_name = f"LogTrace_{export_type}_{analysis['id']}.csv"
    return _send_bytes_file(
        csv_path,
        mimetype="text/csv; charset=utf-8",
        as_attachment=True,
        download_name=safe_dl_name,
    )


@report_bp.route("/reports/<int:analysis_id>/chart")
def serve_chart(analysis_id: int):
    """Serve the Matplotlib PNG chart for an analysis, regenerating if needed."""
    analysis = _require_analysis(analysis_id)
    reports_dir = current_app.config["REPORTS_FOLDER"]
    chart_filename = analysis.get("chart_filename")

    if chart_filename:
        try:
            candidate = resolve_safe_path(reports_dir, chart_filename)
            if candidate.is_file():
                return _send_bytes_file(candidate, mimetype="image/png")
        except ValueError:
            pass

    generated_name = generate_incident_chart(analysis, reports_dir)
    if not generated_name:
        abort(404)
    update_chart_filename(analysis_id, generated_name)
    chart_path = resolve_safe_path(reports_dir, generated_name)
    return _send_bytes_file(chart_path, mimetype="image/png")



@report_bp.route("/api/reports/summary")
def api_reports_summary():
    """Return summarized post-mortem inventory over JSON."""
    items = list_analyses(limit=50)
    return jsonify(
        {
            "count": len(items),
            "analyses": [
                {
                    "id": a["id"],
                    "filename": a["original_filename"],
                    "severity": a["incident_severity"],
                    "has_chart": bool(a.get("chart_filename")),
                }
                for a in items
            ],
        }
    )
