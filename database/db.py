"""SQLite connection management and schema initialization for LogTrace."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from flask import current_app, has_app_context

from config import Config


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_uid TEXT NOT NULL UNIQUE,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL DEFAULT 0,
    total_lines INTEGER NOT NULL DEFAULT 0,
    parsed_lines INTEGER NOT NULL DEFAULT 0,
    unrecognized_lines INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    warning_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    info_count INTEGER NOT NULL DEFAULT 0,
    debug_count INTEGER NOT NULL DEFAULT 0,
    unknown_count INTEGER NOT NULL DEFAULT 0,
    incident_severity TEXT NOT NULL DEFAULT 'LOW',
    time_gap_threshold INTEGER NOT NULL DEFAULT 60,
    first_timestamp TEXT,
    last_timestamp TEXT,
    duration_seconds REAL,
    summary_text TEXT NOT NULL DEFAULT '',
    root_cause_clues_json TEXT NOT NULL DEFAULT '[]',
    anomalies_json TEXT NOT NULL DEFAULT '[]',
    timeline_json TEXT NOT NULL DEFAULT '[]',
    event_groups_json TEXT NOT NULL DEFAULT '[]',
    severity_buckets_json TEXT NOT NULL DEFAULT '[]',
    incident_sequences_json TEXT NOT NULL DEFAULT '[]',
    chart_filename TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS log_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER NOT NULL,
    line_number INTEGER NOT NULL,
    raw_line TEXT NOT NULL,
    timestamp_raw TEXT,
    timestamp_iso TEXT,
    level TEXT NOT NULL,
    component TEXT,
    message TEXT NOT NULL,
    normalized_message TEXT NOT NULL,
    is_multiline_continuation INTEGER NOT NULL DEFAULT 0,
    is_recognized INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY (analysis_id) REFERENCES analyses (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_analyses_created_at
    ON analyses (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_analyses_severity
    ON analyses (incident_severity);

CREATE INDEX IF NOT EXISTS idx_log_entries_analysis_line
    ON log_entries (analysis_id, line_number);

CREATE INDEX IF NOT EXISTS idx_log_entries_analysis_level
    ON log_entries (analysis_id, level);
"""


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve the active SQLite database path."""
    if db_path is not None:
        return Path(db_path)
    if has_app_context() and "DATABASE_PATH" in current_app.config:
        return Path(current_app.config["DATABASE_PATH"])
    return Path(Config.DATABASE_PATH)


def get_db_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Open a configured SQLite connection with foreign keys enabled."""
    target = resolve_db_path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def db_session(db_path: str | Path | None = None) -> Iterator[sqlite3.Connection]:
    """Provide a transactional SQLite connection context."""
    conn = get_db_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | Path | None = None) -> Path:
    """Create database tables and indexes if they do not exist."""
    target = resolve_db_path(db_path)
    with db_session(target) as conn:
        conn.executescript(SCHEMA_SQL)
    return target
