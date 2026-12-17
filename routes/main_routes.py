"""Main navigation, dashboard, history, and incident comparison routes."""

from __future__ import annotations

from flask import Blueprint, current_app, flash, jsonify, redirect, render_template, request, url_for

from analyzer.incident_analyzer import compare_analyses
from models.analysis_model import (
    count_analyses,
    delete_analysis_record,
    get_analysis,
    get_dashboard_metrics,
    list_analyses,
)
from utils.file_handler import delete_managed_file

main_bp = Blueprint("main", __name__)


SAMPLE_CATALOG = [
    {
        "filename": "checkout-outage.log",
        "label": "Checkout DB Pool Exhaustion",
        "desc": "Python stack traces, pool exhaustion warnings, 140s outage gap, and recovery.",
    },
    {
        "filename": "gateway-spike.log",
        "label": "JSON Edge Gateway 502/504 Storm",
        "desc": "Structured JSON logs with rate-limit warnings, upstream timeouts, and circuit breaker trip.",
    },
    {
        "filename": "mixed-unstructured.log",
        "label": "Mixed Formats & Unrecognized Lines",
        "desc": "Syslog, Nginx, CLF HTTP status, OOMKilled critical failure, and unformatted stdout.",
    },
]


@main_bp.route("/")
def index():
    """Render the landing page with workflow overview and quick-start metrics."""
    metrics = get_dashboard_metrics()
    recent = list_analyses(limit=4)
    return render_template(
        "index.html",
        metrics=metrics,
        recent_analyses=recent,
        samples=SAMPLE_CATALOG,
    )


@main_bp.route("/dashboard")
def dashboard():
    """Render the aggregate operational dashboard with charts and recent incidents."""
    metrics = get_dashboard_metrics()
    recent = metrics.get("recent_analyses", [])
    latest_analysis = get_analysis(recent[0]["id"]) if recent else None
    return render_template(
        "dashboard.html",
        metrics=metrics,
        latest_analysis=latest_analysis,
    )


@main_bp.route("/history")
def history():
    """Render searchable and filterable analysis history."""
    search = request.args.get("q", "").strip()
    severity = request.args.get("severity", "ALL").strip().upper()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 15

    total = count_analyses(search=search or None, severity=severity)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, total_pages)
    offset = (page - 1) * per_page

    analyses = list_analyses(
        search=search or None,
        severity=severity,
        limit=per_page,
        offset=offset,
    )
    return render_template(
        "history.html",
        analyses=analyses,
        search=search,
        severity=severity,
        page=page,
        total_pages=total_pages,
        total_count=total,
    )


@main_bp.route("/history/<int:analysis_id>/delete", methods=["POST"])
def delete_analysis(analysis_id: int):
    """Delete an analysis record and its managed upload/chart artifacts."""
    deleted = delete_analysis_record(analysis_id)
    if deleted is None:
        flash("Analysis record was not found.", "warning")
        return redirect(url_for("main.history"))

    delete_managed_file(current_app.config["UPLOAD_FOLDER"], deleted.get("stored_filename"))
    delete_managed_file(current_app.config["REPORTS_FOLDER"], deleted.get("chart_filename"))
    flash(f"Deleted analysis #{analysis_id} and associated artifacts.", "success")
    return redirect(url_for("main.history"))


@main_bp.route("/compare")
def compare():
    """Compare two previously analyzed log files side-by-side."""
    all_runs = list_analyses(limit=50)
    baseline_id = request.args.get("baseline", type=int)
    target_id = request.args.get("target", type=int)

    if not baseline_id and not target_id and len(all_runs) >= 2:
        baseline_id = all_runs[1]["id"]
        target_id = all_runs[0]["id"]

    comparison = None
    error_msg = None
    if baseline_id and target_id:
        if baseline_id == target_id:
            error_msg = "Select two different analyses to compare pattern changes."
        else:
            baseline = get_analysis(baseline_id)
            target = get_analysis(target_id)
            if not baseline or not target:
                error_msg = "One or both selected analyses no longer exist."
            else:
                comparison = compare_analyses(baseline, target)

    return render_template(
        "compare.html",
        analyses=all_runs,
        baseline_id=baseline_id,
        target_id=target_id,
        comparison=comparison,
        error_msg=error_msg,
    )



@main_bp.route("/health")
def health_check():
    """Return service health and database availability probe."""
    total = count_analyses()
    return jsonify({"status": "ok", "app": "LogTrace", "analyses_count": total})



@main_bp.route("/api/dashboard/summary")
def api_dashboard_summary():
    """Return aggregate operational dashboard metrics over JSON."""
    metrics = get_dashboard_metrics()
    return jsonify(
        {
            "total_analyses": metrics.get("total_analyses", 0),
            "critical_incidents": metrics.get("critical_incidents", 0),
            "total_errors": metrics.get("total_errors", 0),
            "recent_count": len(metrics.get("recent_analyses", [])),
        }
    )



@main_bp.route("/api/history")
def api_history_filter():
    """Filter analyzed incident logs over JSON by search keyword and severity."""
    search = request.args.get("q", "").strip() or None
    severity = request.args.get("severity", "ALL").strip().upper()
    total = count_analyses(search=search, severity=severity)
    rows = list_analyses(search=search, severity=severity, limit=50, offset=0)
    return jsonify(
        {
            "total": total,
            "items": [
                {
                    "id": item["id"],
                    "filename": item["original_filename"],
                    "severity": item["incident_severity"],
                    "error_count": item["error_count"],
                    "critical_count": item["critical_count"],
                }
                for item in rows
            ],
        }
    )



@main_bp.route("/api/samples")
def api_sample_catalog():
    """Return built-in sample log metadata for UI or automation discovery."""
    return jsonify({"count": len(SAMPLE_CATALOG), "samples": SAMPLE_CATALOG})



@main_bp.route("/api/compare/<int:baseline_id>/<int:target_id>")
def api_compare_analyses(baseline_id: int, target_id: int):
    """Compare two incident analyses over JSON cleanly."""
    if baseline_id == target_id:
        return jsonify({"error": "Baseline and target IDs must differ."}), 400
    base = get_analysis(baseline_id)
    tgt = get_analysis(target_id)
    if not base or not tgt:
        return jsonify({"error": "One or both analyses were not found."}), 404
    diff = compare_analyses(base, tgt)
    return jsonify({"baseline_id": baseline_id, "target_id": target_id, "diff": diff})
