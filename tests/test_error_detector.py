"""Tests for severity classification, repeated event grouping, and root-cause clues."""

from analyzer.error_detector import detect_level_and_component, identify_root_cause_clues
from analyzer.event_grouper import group_events
from analyzer.log_parser import parse_log_lines


def test_detect_level_and_component_variants():
    res1 = detect_level_and_component("[WARN] [db.pool] Active connections at 95%")
    assert res1.level == "WARNING"
    assert res1.component == "db.pool"

    res2 = detect_level_and_component('level=fatal service=auth msg="Token signing key missing"')
    assert res2.level == "CRITICAL"

    res3 = detect_level_and_component('"POST /checkout HTTP/1.1" 502 512')
    assert res3.level == "ERROR"


def test_group_events_aggregates_repeated_errors():
    lines = [
        f"2026-12-17 11:00:0{i} ERROR [db.pool] Timeout acquiring DB connection id={1000 + i}"
        for i in range(6)
    ] + [
        "2026-12-17 11:00:09 INFO [server] Request finished",
    ]
    parsed = parse_log_lines(lines)
    groups = group_events(parsed["entries"], repeated_threshold=3)

    assert len(groups) == 1
    grp = groups[0]
    assert grp["level"] == "ERROR"
    assert grp["count"] == 6
    assert grp["is_repeated"] is True
    assert "db.pool" in grp["components"]


def test_identify_root_cause_clues_surfaces_db_pool_hypothesis():
    lines = [
        "2026-12-17 12:00:01 WARNING [db.pool] Pool near capacity: waiting=12",
        "2026-12-17 12:00:02 ERROR [db.pool] Timeout waiting for connection from pool",
        "2026-12-17 12:00:03 ERROR [db.pool] Timeout waiting for connection from pool",
        "2026-12-17 12:00:04 CRITICAL [api] OperationalError: too many connections",
    ]
    parsed = parse_log_lines(lines)
    groups = group_events(parsed["entries"])
    clues = identify_root_cause_clues(parsed["entries"], groups, [])

    assert len(clues) >= 1
    assert clues[0]["category"] == "Database & Connection Pool"
    assert "Possible" in clues[0]["title"]

def test_detect_http_status_500_maps_to_error():
    res = detect_level_and_component('"GET /pay HTTP/1.1" 503 128')
    assert res.level == 'ERROR'

def test_detect_level_info_default():
    res = detect_level_and_component('2026-12-17 10:00:00 INFO [worker] Ready')
    assert res.level == 'INFO'
    assert detect_level_and_component('[worker] Unclassified output').level == 'UNKNOWN'

def test_count_critical_and_error_ignores_warnings():
    from analyzer.error_detector import count_critical_and_error

    assert count_critical_and_error([{'level': 'CRITICAL', 'count': 2}, {'level': 'WARNING', 'count': 5}, {'level': 'ERROR', 'count': 3}]) == 5

def test_detect_level_kv_warning_line():
    res = detect_level_and_component('level=warning service=cache msg="eviction high"')
    assert res.level == 'WARNING'
