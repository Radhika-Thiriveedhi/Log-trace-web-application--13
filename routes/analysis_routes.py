"""Routes for viewing incident analysis, reconstructed timeline, error clusters, and log JSON APIs."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, render_template, request

from analyzer.anomaly_detector import has_critical_silence_gap, summarize_anomalies
from analyzer.error_detector import compute_severity_rates, is_elevated_failure_rate
from analyzer.event_grouper import has_dominant_error_cluster, summarize_error_clusters
from analyzer.timeline_builder import has_incident_recovery_marker, summarize_timeline_milestones
from models.analysis_model import get_analysis_or_404 as _require_analysis, query_log_entries

analysis_bp = Blueprint("analysis", __name__)


@analysis_bp.route("/analysis/<int:analysis_id>")
def analysis_detail(analysis_id: int):
    """Render the full incident analysis overview and interactive log explorer."""
    analysis = _require_analysis(analysis_id)
    level_filter = request.args.get("level", "ALL").strip().upper()
    search = request.args.get("q", "").strip()
    only_unrecognized = request.args.get("unrecognized") == "1"
    page = max(1, request.args.get("page", 1, type=int))
    per_page = current_app.config.get("ENTRIES_PER_PAGE", 100)

    entries, total_matching = query_log_entries(
        analysis_id=analysis_id,
        level=level_filter,
        search=search or None,
        only_unrecognized=only_unrecognized,
        page=page,
        per_page=per_page,
    )
    total_pages = max(1, (total_matching + per_page - 1) // per_page)

    return render_template(
        "analysis.html",
        analysis=analysis,
        entries=entries,
        total_matching=total_matching,
        level_filter=level_filter,
        search=search,
        only_unrecognized=only_unrecognized,
        page=page,
        total_pages=total_pages,
    )


@analysis_bp.route("/timeline/<int:analysis_id>")
def timeline_view(analysis_id: int):
    """Render the dedicated chronological incident timeline and gap visualization."""
    analysis = _require_analysis(analysis_id)
    level_filter = request.args.get("level", "ALL").strip().upper()
    timeline_events = analysis.get("timeline", [])
    if level_filter != "ALL":
        timeline_events = [
            ev
            for ev in timeline_events
            if ev.get("level") == level_filter or ev.get("kind") == "MILESTONE"
        ]
    return render_template(
        "timeline.html",
        analysis=analysis,
        timeline_events=timeline_events,
        level_filter=level_filter,
    )


@analysis_bp.route("/errors/<int:analysis_id>")
def errors_view(analysis_id: int):
    """Render grouped repeated errors, failure rates, and unrecognized lines."""
    analysis = _require_analysis(analysis_id)
    level_filter = request.args.get("level", "ALL").strip().upper()
    groups = analysis.get("event_groups", [])
    if level_filter != "ALL":
        groups = [g for g in groups if g.get("level") == level_filter]

    unrecognized_entries, unrecognized_total = query_log_entries(
        analysis_id=analysis_id,
        only_unrecognized=True,
        page=1,
        per_page=100,
    )
    return render_template(
        "errors.html",
        analysis=analysis,
        groups=groups,
        level_filter=level_filter,
        unrecognized_entries=unrecognized_entries,
        unrecognized_total=unrecognized_total,
    )


@analysis_bp.route("/api/analysis/<int:analysis_id>/logs")
def api_analysis_logs(analysis_id: int):
    """JSON endpoint powering dynamic search, severity filtering, and pagination."""
    _require_analysis(analysis_id)
    level = request.args.get("level", "ALL").strip().upper()
    search = request.args.get("q", "").strip()
    only_unrecognized = request.args.get("unrecognized") == "1"
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(200, max(10, request.args.get("per_page", 100, type=int)))

    entries, total = query_log_entries(
        analysis_id=analysis_id,
        level=level,
        search=search or None,
        only_unrecognized=only_unrecognized,
        page=page,
        per_page=per_page,
    )
    total_pages = max(1, (total + per_page - 1) // per_page)
    return jsonify(
        {
            "entries": entries,
            "total": total,
            "page": page,
            "per_page": per_page,
            "total_pages": total_pages,
        }
    )


@analysis_bp.route("/api/analysis/<int:analysis_id>/summary")
def api_analysis_summary(analysis_id: int):
    """JSON summary endpoint for interactive timeline and severity charts."""
    analysis = _require_analysis(analysis_id)
    return jsonify(
        {
            "id": analysis["id"],
            "original_filename": analysis["original_filename"],
            "incident_severity": analysis["incident_severity"],
            "counts": {
                "CRITICAL": analysis["critical_count"],
                "ERROR": analysis["error_count"],
                "WARNING": analysis["warning_count"],
                "INFO": analysis["info_count"],
                "DEBUG": analysis["debug_count"],
                "UNKNOWN": analysis["unknown_count"],
            },
            "severity_buckets": analysis.get("severity_buckets", []),
            "anomalies": analysis.get("anomalies", []),
        }
    )



@analysis_bp.route("/api/analysis/<int:analysis_id>/timeline")
def api_analysis_timeline(analysis_id: int):
    """Return reconstructed chronological timeline milestones over JSON."""
    analysis = _require_analysis(analysis_id)
    level = request.args.get("level", "ALL").strip().upper()
    events = analysis.get("timeline", [])
    if level != "ALL":
        events = [e for e in events if e.get("level") == level or e.get("kind") == "MILESTONE"]
    return jsonify({"analysis_id": analysis_id, "count": len(events), "events": events})



@analysis_bp.route("/api/analysis/<int:analysis_id>/clusters")
def api_analysis_clusters(analysis_id: int):
    """Return grouped repeated error and warning fault clusters over JSON."""
    analysis = _require_analysis(analysis_id)
    groups = analysis.get("event_groups", [])
    return jsonify({"analysis_id": analysis_id, "cluster_count": len(groups), "clusters": groups})



@analysis_bp.route("/api/analysis/<int:analysis_id>/cluster-metrics")
def api_cluster_metrics(analysis_id: int):
    """Return cluster repetition concentration metrics over JSON."""
    analysis = _require_analysis(analysis_id)
    groups = analysis.get("event_groups", [])
    payload = summarize_error_clusters(groups)
    payload["analysis_id"] = analysis_id
    payload["dominant_cluster"] = has_dominant_error_cluster(groups)
    payload["severity"] = analysis.get("incident_severity")
    return jsonify(payload)



@analysis_bp.route("/api/analysis/<int:analysis_id>/severity-rates")
def api_severity_rates(analysis_id: int):
    """Return error/critical/warning percentage rates over JSON."""
    analysis = _require_analysis(analysis_id)
    rates = compute_severity_rates(analysis)
    rates["analysis_id"] = analysis_id
    rates["elevated_failure"] = is_elevated_failure_rate(analysis)
    rates["filename"] = analysis.get("original_filename")
    return jsonify(rates)



@analysis_bp.route("/api/analysis/<int:analysis_id>/timeline-metrics")
def api_timeline_metrics(analysis_id: int):
    """Return timeline milestone counts and recovery detection over JSON."""
    analysis = _require_analysis(analysis_id)
    timeline = analysis.get("timeline", [])
    res = summarize_timeline_milestones(timeline)
    res["analysis_id"] = analysis_id
    res["has_recovery"] = has_incident_recovery_marker(timeline)
    res["bucket_count"] = len(analysis.get("severity_buckets", []))
    return jsonify(res)



@analysis_bp.route("/api/analysis/<int:analysis_id>/anomaly-metrics")
def api_anomaly_metrics(analysis_id: int):
    """Return anomaly gap maxima and severity totals over JSON."""
    analysis = _require_analysis(analysis_id)
    anomalies = analysis.get("anomalies", [])
    summary = summarize_anomalies(anomalies)
    summary["analysis_id"] = analysis_id
    summary["long_silence_gap"] = has_critical_silence_gap(anomalies)
    summary["severity"] = analysis.get("incident_severity")
    return jsonify(summary)
