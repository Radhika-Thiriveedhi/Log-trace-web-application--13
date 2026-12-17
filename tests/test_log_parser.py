"""Tests for multi-format timestamp extraction and line-by-line log parsing."""

from analyzer.log_parser import normalize_message, parse_log_lines
from analyzer.timestamp_extractor import extract_timestamp


def test_extract_timestamp_multiple_formats():
    iso = extract_timestamp("2026-12-17T10:15:30.250Z ERROR [api] failed")
    assert iso.dt is not None
    assert iso.format_name == "iso8601"
    assert iso.iso == "2026-12-17T10:15:30.250Z"

    py_log = extract_timestamp("2026-12-17 10:15:30,456 WARNING db pool high")
    assert py_log.dt is not None
    assert py_log.format_name == "iso8601"

    nginx = extract_timestamp("2026/12/17 10:15:30 [error] upstream timed out")
    assert nginx.dt is not None
    assert nginx.format_name == "slash_ymd"

    clf = extract_timestamp('[17/Dec/2026:10:15:30 +0000] "GET /health HTTP/1.1" 500 120')
    assert clf.dt is not None
    assert clf.format_name == "clf"

    syslog = extract_timestamp("Dec 17 10:15:30 web-01 kernel: oom-killer invoked")
    assert syslog.dt is not None
    assert syslog.format_name == "syslog"


def test_parse_log_lines_preserves_unrecognized_and_handles_multiline():
    raw_lines = [
        "2026-12-17 10:00:00 INFO [server] Boot complete\n",
        "2026-12-17 10:00:05 ERROR [worker] Failed job 99412\n",
        "Traceback (most recent call last):\n",
        '  File "/app/jobs.py", line 42, in run\n',
        "    raise RuntimeError('boom')\n",
        "totally unstructured garbage output 0xFF\n",
        '{"timestamp": "2026-12-17T10:00:10Z", "level": "WARNING", "service": "cache", "message": "eviction rate elevated"}\n',
    ]
    parsed = parse_log_lines(raw_lines)

    assert parsed["total_lines"] == 7
    assert parsed["unrecognized_lines"] == 1
    assert parsed["level_counts"]["INFO"] == 1
    assert parsed["level_counts"]["ERROR"] == 1
    assert parsed["level_counts"]["WARNING"] == 1
    assert parsed["level_counts"]["UNKNOWN"] == 1

    # Stack trace continuation lines must be attached as multiline continuations
    cont_entries = [e for e in parsed["entries"] if e["is_multiline_continuation"]]
    assert len(cont_entries) == 3

    # Unrecognized line must be surfaced safely with is_recognized=False
    unrec = [e for e in parsed["entries"] if not e["is_recognized"]]
    assert len(unrec) == 1
    assert "unstructured garbage" in unrec[0]["raw_line"]


def test_normalize_message_masks_dynamic_tokens():
    msg_a = "Connection timeout for request 9f8c7a6b-1122-44aa-9988-112233445566 from 10.0.1.45:8080 after 5000ms"
    msg_b = "Connection timeout for request 2a1b3c4d-5566-47aa-8899-aabbccddeeff from 192.168.4.12:9000 after 5120ms"
    assert normalize_message(msg_a) == normalize_message(msg_b)

def test_parse_log_lines_keeps_unrecognized_output():
    from analyzer.log_parser import parse_log_lines

    res = parse_log_lines(['random nonstandard stdout text without timestamp'])
    assert len(res['entries']) == 1 and res['entries'][0]['is_recognized'] is False

def test_parse_log_lines_handles_blank_lines():
    from analyzer.log_parser import parse_log_lines

    res = parse_log_lines(['', '   '])
    assert len(res['entries']) == 0

def test_parse_log_lines_parses_iso_timestamp_entry():
    from analyzer.log_parser import parse_log_lines

    res = parse_log_lines(['2026-12-17T08:15:30Z ERROR [queue] Job failed'])
    assert len(res['entries']) == 1 and res['entries'][0]['level'] == 'ERROR'
