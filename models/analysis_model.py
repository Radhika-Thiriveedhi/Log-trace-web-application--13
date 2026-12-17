"""Repository operations for storing and querying log analyses."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from database.db import db_session


def _safe_json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return fallback


def _hydrate_analysis_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    data["root_cause_clues"] = _safe_json_loads(data.pop("root_cause_clues_json", "[]"), [])
    data["anomalies"] = _safe_json_loads(data.pop("anomalies_json", "[]"), [])
    data["timeline"] = _safe_json_loads(data.pop("timeline_json", "[]"), [])
    data["event_groups"] = _safe_json_loads(data.pop("event_groups_json", "[]"), [])
    data["severity_buckets"] = _safe_json_loads(data.pop("severity_buckets_json", "[]"), [])
    data["incident_sequences"] = _safe_json_loads(
        data.pop("incident_sequences_json", "[]"), []
    )
    return data


def save_analysis(
    analysis_data: dict[str, Any],
    entries: list[dict[str, Any]],
    db_path: str | Path | None = None,
) -> int:
    """Persist an analysis summary and all parsed log lines in one transaction."""
    created_at = analysis_data.get("created_at") or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    counts = analysis_data.get("level_counts", {})

    with db_session(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO analyses (
                analysis_uid, original_filename, stored_filename, file_size_bytes,
                total_lines, parsed_lines, unrecognized_lines,
                error_count, warning_count, critical_count, info_count,
                debug_count, unknown_count, incident_severity, time_gap_threshold,
                first_timestamp, last_timestamp, duration_seconds, summary_text,
                root_cause_clues_json, anomalies_json, timeline_json,
                event_groups_json, severity_buckets_json, incident_sequences_json,
                chart_filename, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                analysis_data["analysis_uid"],
                analysis_data["original_filename"],
                analysis_data["stored_filename"],
                int(analysis_data.get("file_size_bytes", 0)),
                int(analysis_data.get("total_lines", 0)),
                int(analysis_data.get("parsed_lines", 0)),
                int(analysis_data.get("unrecognized_lines", 0)),
                int(counts.get("ERROR", 0)),
                int(counts.get("WARNING", 0)),
                int(counts.get("CRITICAL", 0)),
                int(counts.get("INFO", 0)),
                int(counts.get("DEBUG", 0)),
                int(counts.get("UNKNOWN", 0)),
                analysis_data.get("incident_severity", "LOW"),
                int(analysis_data.get("time_gap_threshold", 60)),
                analysis_data.get("first_timestamp"),
                analysis_data.get("last_timestamp"),
                analysis_data.get("duration_seconds"),
                analysis_data.get("summary_text", ""),
                json.dumps(analysis_data.get("root_cause_clues", [])),
                json.dumps(analysis_data.get("anomalies", [])),
                json.dumps(analysis_data.get("timeline", [])),
                json.dumps(analysis_data.get("event_groups", [])),
                json.dumps(analysis_data.get("severity_buckets", [])),
                json.dumps(analysis_data.get("incident_sequences", [])),
                analysis_data.get("chart_filename"),
                created_at,
            ),
        )
        analysis_id = int(cursor.lastrowid)

        if entries:
            conn.executemany(
                """
                INSERT INTO log_entries (
                    analysis_id, line_number, raw_line, timestamp_raw, timestamp_iso,
                    level, component, message, normalized_message,
                    is_multiline_continuation, is_recognized
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        analysis_id,
                        int(entry["line_number"]),
                        entry["raw_line"],
                        entry.get("timestamp_raw"),
                        entry.get("timestamp_iso"),
                        entry["level"],
                        entry.get("component"),
                        entry["message"],
                        entry["normalized_message"],
                        1 if entry.get("is_multiline_continuation") else 0,
                        1 if entry.get("is_recognized", True) else 0,
                    )
                    for entry in entries
                ],
            )

    return analysis_id


def get_analysis(analysis_id: int, db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Fetch a single analysis record by ID."""
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM analyses WHERE id = ?", (analysis_id,)
        ).fetchone()
    return _hydrate_analysis_row(row)


def update_chart_filename(
    analysis_id: int, chart_filename: str, db_path: str | Path | None = None
) -> None:
    """Update the generated Matplotlib chart filename for an analysis."""
    with db_session(db_path) as conn:
        conn.execute(
            "UPDATE analyses SET chart_filename = ? WHERE id = ?",
            (chart_filename, analysis_id),
        )


def list_analyses(
    search: str | None = None,
    severity: str | None = None,
    limit: int = 50,
    offset: int = 0,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """List analysis records ordered newest-first with optional search and severity filter."""
    clauses: list[str] = []
    params: list[Any] = []

    if search:
        clauses.append("(original_filename LIKE ? OR summary_text LIKE ?)")
        pattern = f"%{search.strip()}%"
        params.extend([pattern, pattern])

    if severity and severity.upper() != "ALL":
        clauses.append("incident_severity = ?")
        params.append(severity.upper())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT id, analysis_uid, original_filename, stored_filename, file_size_bytes,
               total_lines, parsed_lines, unrecognized_lines,
               error_count, warning_count, critical_count, info_count,
               debug_count, unknown_count, incident_severity, time_gap_threshold,
               first_timestamp, last_timestamp, duration_seconds, summary_text,
               chart_filename, created_at
        FROM analyses
        {where_sql}
        ORDER BY id DESC
        LIMIT ? OFFSET ?
    """
    params.extend([limit, offset])

    with db_session(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def count_analyses(
    search: str | None = None,
    severity: str | None = None,
    db_path: str | Path | None = None,
) -> int:
    """Count total analyses matching filters."""
    clauses: list[str] = []
    params: list[Any] = []
    if search:
        clauses.append("(original_filename LIKE ? OR summary_text LIKE ?)")
        pattern = f"%{search.strip()}%"
        params.extend([pattern, pattern])
    if severity and severity.upper() != "ALL":
        clauses.append("incident_severity = ?")
        params.append(severity.upper())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db_session(db_path) as conn:
        row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM analyses {where_sql}", params
        ).fetchone()
    return int(row["cnt"]) if row else 0


def query_log_entries(
    analysis_id: int,
    level: str | None = None,
    search: str | None = None,
    only_unrecognized: bool = False,
    page: int = 1,
    per_page: int = 100,
    db_path: str | Path | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Query paginated, filtered log entries for an analysis."""
    clauses = ["analysis_id = ?"]
    params: list[Any] = [analysis_id]

    if level and level.upper() != "ALL":
        clauses.append("level = ?")
        params.append(level.upper())

    if only_unrecognized:
        clauses.append("is_recognized = 0")

    if search:
        clauses.append("(raw_line LIKE ? OR message LIKE ? OR component LIKE ?)")
        pattern = f"%{search.strip()}%"
        params.extend([pattern, pattern, pattern])

    where_sql = " AND ".join(clauses)
    offset = max(0, (page - 1) * per_page)

    with db_session(db_path) as conn:
        count_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM log_entries WHERE {where_sql}", params
        ).fetchone()
        total = int(count_row["cnt"]) if count_row else 0

        rows = conn.execute(
            f"""
            SELECT id, line_number, raw_line, timestamp_raw, timestamp_iso,
                   level, component, message, normalized_message,
                   is_multiline_continuation, is_recognized
            FROM log_entries
            WHERE {where_sql}
            ORDER BY line_number ASC
            LIMIT ? OFFSET ?
            """,
            [*params, per_page, offset],
        ).fetchall()

    return [dict(r) for r in rows], total


def get_all_entries_for_export(
    analysis_id: int, db_path: str | Path | None = None
) -> list[dict[str, Any]]:
    """Fetch all parsed log entries for CSV export."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            """
            SELECT line_number, timestamp_raw, timestamp_iso, level, component,
                   message, is_recognized, raw_line
            FROM log_entries
            WHERE analysis_id = ?
            ORDER BY line_number ASC
            """,
            (analysis_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_dashboard_metrics(db_path: str | Path | None = None) -> dict[str, Any]:
    """Compute aggregate KPIs and recent activity for the dashboard."""
    with db_session(db_path) as conn:
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_analyses,
                COALESCE(SUM(total_lines), 0) AS total_lines,
                COALESCE(SUM(error_count), 0) AS total_errors,
                COALESCE(SUM(warning_count), 0) AS total_warnings,
                COALESCE(SUM(critical_count), 0) AS total_criticals,
                COALESCE(SUM(info_count), 0) AS total_infos,
                COALESCE(SUM(debug_count), 0) AS total_debugs,
                COALESCE(SUM(unrecognized_lines), 0) AS total_unrecognized
            FROM analyses
            """
        ).fetchone()

        recent_rows = conn.execute(
            """
            SELECT id, original_filename, total_lines, error_count, warning_count,
                   critical_count, incident_severity, duration_seconds, created_at
            FROM analyses
            ORDER BY id DESC
            LIMIT 8
            """
        ).fetchall()

        severity_dist_rows = conn.execute(
            """
            SELECT incident_severity, COUNT(*) AS cnt
            FROM analyses
            GROUP BY incident_severity
            """
        ).fetchall()

        top_errors = conn.execute(
            """
            SELECT level, normalized_message, COUNT(*) AS occurrences,
                   COUNT(DISTINCT analysis_id) AS file_count,
                   MAX(message) AS sample_message
            FROM log_entries
            WHERE level IN ('CRITICAL', 'ERROR')
              AND is_multiline_continuation = 0
            GROUP BY level, normalized_message
            ORDER BY occurrences DESC
            LIMIT 6
            """
        ).fetchall()

    metrics = dict(agg) if agg else {}
    metrics["recent_analyses"] = [dict(r) for r in recent_rows]
    metrics["severity_distribution"] = {
        r["incident_severity"]: int(r["cnt"]) for r in severity_dist_rows
    }
    metrics["top_recurring_errors"] = [dict(r) for r in top_errors]
    return metrics


def delete_analysis_record(
    analysis_id: int, db_path: str | Path | None = None
) -> dict[str, Any] | None:
    """Delete an analysis and its log entries, returning deleted file references."""
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT id, stored_filename, chart_filename FROM analyses WHERE id = ?",
            (analysis_id,),
        ).fetchone()
        if row is None:
            return None
        meta = dict(row)
        conn.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
    return meta



def get_analysis_or_404(analysis_id: int) -> dict[str, Any]:
    """Fetch an analyzed log record or abort with HTTP 404."""
    from flask import abort

    item = get_analysis(analysis_id)
    if item is None:
        abort(404)
    return item
