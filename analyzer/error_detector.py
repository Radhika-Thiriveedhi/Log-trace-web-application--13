"""Severity classification, component extraction, and rule-based root-cause clues."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


LEVEL_ALIASES: dict[str, str] = {
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "FATAL": "CRITICAL",
    "EMERG": "CRITICAL",
    "EMERGENCY": "CRITICAL",
    "ALERT": "CRITICAL",
    "PANIC": "CRITICAL",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "SEVERE": "ERROR",
    "WARNING": "WARNING",
    "WARN": "WARNING",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "DEBUG": "DEBUG",
    "TRACE": "DEBUG",
}

EXPLICIT_LEVEL_RE = re.compile(
    r"(?:^|\s|[\[\(\|])(?P<lvl>CRITICAL|CRIT|FATAL|EMERG|EMERGENCY|ALERT|PANIC|ERROR|ERR|SEVERE|WARNING|WARN|INFO|NOTICE|DEBUG|TRACE)(?:[\]\)\s:\|\-,=]|$)",
    re.IGNORECASE,
)

KV_LEVEL_RE = re.compile(
    r"\b(?:level|severity|lvl)\s*=\s*['\"]?(?P<lvl>[A-Za-z]+)['\"]?",
    re.IGNORECASE,
)

COMPONENT_BRACKET_RE = re.compile(
    r"^\s*\[(?P<comp>[A-Za-z0-9_.\-/]{2,40})\]\s*(?P<rest>.*)$"
)
COMPONENT_COLON_RE = re.compile(
    r"^(?P<comp>[a-zA-Z][a-zA-Z0-9_.\-]{1,36}):\s+(?P<rest>.+)$"
)
HTTP_STATUS_RE = re.compile(r"(?:\bHTTP/\d\.\d\"\s+|\bstatus[=: ]+)(?P<code>[1-5]\d{2})\b")

CRITICAL_KEYWORD_RE = re.compile(
    r"\b(outofmemoryerror|memoryerror|oomkilled|out of memory|segmentation fault|sigsegv|kernel panic|system halt|fatal exception|service unavailable|database crashed)\b",
    re.IGNORECASE,
)
ERROR_KEYWORD_RE = re.compile(
    r"\b(traceback \(most recent call last\)|unhandled exception|exception in|connection refused|econnrefused|etimedout|deadlock detected|broken pipe|failed to|nullpointerexception|attributeerror|keyerror|valueerror|typeerror|operationalerror)\b",
    re.IGNORECASE,
)
WARNING_KEYWORD_RE = re.compile(
    r"\b(retrying|retry attempt|slow query|high latency|deprecated|rate limit|throttled|circuit breaker|degraded|pool near capacity|disk usage above|timeout approaching)\b",
    re.IGNORECASE,
)


@dataclass
class DetectionResult:
    """Detected severity level, cleaned message, component, and recognition status."""

    level: str
    message: str
    component: str | None
    matched_explicit_level: bool


def normalize_level_token(token: str | None) -> str:
    """Map variant log level tokens to canonical LogTrace levels."""
    if not token:
        return "UNKNOWN"
    return LEVEL_ALIASES.get(token.strip().upper(), "UNKNOWN")


def detect_level_and_component(
    remainder_text: str,
    explicit_level_hint: str | None = None,
    explicit_component_hint: str | None = None,
) -> DetectionResult:
    """Detect canonical severity, component name, and cleaned message body."""
    text = remainder_text.strip()
    component = explicit_component_hint
    matched_explicit = False

    if explicit_level_hint:
        level = normalize_level_token(explicit_level_hint)
        if level != "UNKNOWN":
            matched_explicit = True
            return DetectionResult(level, text or remainder_text, component, True)

    # Check key=value severity notation first (e.g., level=error)
    kv_match = KV_LEVEL_RE.search(text[:120])
    if kv_match:
        level = normalize_level_token(kv_match.group("lvl"))
        if level != "UNKNOWN":
            matched_explicit = True
            cleaned = (text[: kv_match.start()] + text[kv_match.end() :]).strip(" -:|")
            return DetectionResult(level, cleaned or text, component, True)

    # Check standard log level token near start of remainder
    lvl_match = EXPLICIT_LEVEL_RE.search(text[:80])
    level = "UNKNOWN"
    cleaned_text = text

    if lvl_match:
        candidate = normalize_level_token(lvl_match.group("lvl"))
        if candidate != "UNKNOWN":
            level = candidate
            matched_explicit = True
            before = text[: lvl_match.start()].strip(" []()-|:")
            after = text[lvl_match.end() :].lstrip(" \t-:|")
            if before and not component and len(before) <= 40 and " " not in before:
                component = before
                cleaned_text = after or text
            else:
                cleaned_text = f"{before} {after}".strip() if (before and after) else (after or before or text)

    # Extract optional component prefix from cleaned message
    if not component:
        comp_bracket = COMPONENT_BRACKET_RE.match(cleaned_text)
        if comp_bracket:
            comp_candidate = comp_bracket.group("comp")
            if normalize_level_token(comp_candidate) == "UNKNOWN":
                component = comp_candidate
                cleaned_text = comp_bracket.group("rest").strip() or cleaned_text
        else:
            comp_colon = COMPONENT_COLON_RE.match(cleaned_text)
            if comp_colon and comp_colon.group("comp").upper() not in LEVEL_ALIASES:
                comp_candidate = comp_colon.group("comp")
                if "." in comp_candidate or "-" in comp_candidate or "_" in comp_candidate:
                    component = comp_candidate
                    cleaned_text = comp_colon.group("rest").strip() or cleaned_text

    # Fallback inference if no explicit severity tag appeared
    if level == "UNKNOWN":
        http_match = HTTP_STATUS_RE.search(text)
        if http_match:
            code = int(http_match.group("code"))
            if code >= 500:
                level = "ERROR"
                matched_explicit = True
            elif code in (401, 403, 404, 408, 429) or 400 <= code < 500:
                level = "WARNING"
                matched_explicit = True
            elif 200 <= code < 400:
                level = "INFO"
                matched_explicit = True

    if level == "UNKNOWN":
        if CRITICAL_KEYWORD_RE.search(text):
            level = "CRITICAL"
        elif ERROR_KEYWORD_RE.search(text):
            level = "ERROR"
        elif WARNING_KEYWORD_RE.search(text):
            level = "WARNING"

    return DetectionResult(
        level=level,
        message=cleaned_text or text,
        component=component,
        matched_explicit_level=matched_explicit,
    )


CLUE_RULES: list[dict[str, Any]] = [
    {
        "category": "Database & Connection Pool",
        "title": "Possible database connection saturation or lock contention",
        "pattern": re.compile(
            r"(connection pool|too many connections|database is locked|econnrefused.*(?:5432|3306|27017)|deadlock|pool.*exhausted|timeout waiting for connection|operationalerror)",
            re.IGNORECASE,
        ),
        "explanation": (
            "Multiple log entries reference database connectivity, pool timeouts, or lock contention. "
            "This pattern commonly precedes request timeouts or cascading worker failures."
        ),
        "checks": [
            "Inspect active DB connections and max_connections / pool_size limits.",
            "Check slow query logs around the first warning timestamp for long-running locks.",
            "Verify connection release/close handling in recent code changes.",
        ],
    },
    {
        "category": "Memory & System Resources",
        "title": "Possible memory pressure, OOM kill, or disk/descriptor exhaustion",
        "pattern": re.compile(
            r"(outofmemory|memoryerror|oomkilled|out of memory|heap space|no space left on device|disk full|emfile|too many open files|cannot allocate memory)",
            re.IGNORECASE,
        ),
        "explanation": (
            "Resource exhaustion indicators appeared in application logs, suggesting host memory limits, "
            "file descriptor caps, or disk capacity may have constrained process stability."
        ),
        "checks": [
            "Review container/VM memory limits and RSS growth before the first critical event.",
            "Check disk utilization (`df -h`) and open file descriptor limits (`ulimit -n`).",
        ],
    },
    {
        "category": "Upstream & Network Timeouts",
        "title": "Possible upstream dependency timeout or gateway failure",
        "pattern": re.compile(
            r"(502 bad gateway|503 service unavailable|504 gateway timeout|upstream timed out|etimedout|connection reset|socket hang up|dns resolution|econnrefused|read timed out)",
            re.IGNORECASE,
        ),
        "explanation": (
            "Repeated network or upstream gateway errors suggest an external API, downstream microservice, "
            "or reverse proxy became unresponsive or slow during the incident window."
        ),
        "checks": [
            "Correlate upstream service health and proxy timeout settings during the burst window.",
            "Check DNS resolution and TLS/network connectivity between services.",
        ],
    },
    {
        "category": "Rate Limiting & Backpressure",
        "title": "Possible traffic spike triggering rate limits or circuit breakers",
        "pattern": re.compile(
            r"(429 too many requests|rate limit|throttl|circuit breaker|queue full|backpressure|retry budget)",
            re.IGNORECASE,
        ),
        "explanation": (
            "Throttling or circuit-breaker signals indicate the system or an upstream dependency "
            "rejected excess traffic to prevent overload."
        ),
        "checks": [
            "Inspect request volume surges and retry amplification loops.",
            "Verify exponential backoff and jitter configuration on retrying clients.",
        ],
    },
    {
        "category": "Authentication & Authorization",
        "title": "Possible expired credentials, token validation failure, or permission drift",
        "pattern": re.compile(
            r"(401 unauthorized|403 forbidden|jwt expired|token expired|invalid signature|authentication failed|permissionerror|access denied|ssl.*handshake)",
            re.IGNORECASE,
        ),
        "explanation": (
            "Authentication or permission failures clustered in the log stream, which can result from "
            "rotated secrets, expired certificates/tokens, or misconfigured ACLs."
        ),
        "checks": [
            "Verify API keys, OAuth secrets, clock skew, and TLS certificate expiration dates.",
            "Audit recent IAM or role-permission deployments.",
        ],
    },
    {
        "category": "Unhandled Application Exceptions",
        "title": "Possible unhandled code exception or malformed payload",
        "pattern": re.compile(
            r"(traceback \(most recent call last\)|nullpointerexception|attributeerror|keyerror|typeerror|valueerror|unhandled|segfault|panic)",
            re.IGNORECASE,
        ),
        "explanation": (
            "Uncaught runtime exceptions or tracebacks were recorded. These frequently indicate unexpected "
            "null inputs, schema drift, or an unhandled edge case in application code."
        ),
        "checks": [
            "Inspect the earliest stack trace before error repetition started.",
            "Compare failing payload shapes against recent schema or deployment changes.",
        ],
    },
    {
        "category": "Configuration & Missing Assets",
        "title": "Possible missing environment config, file, or dependency",
        "pattern": re.compile(
            r"(filenotfounderror|enoent|modulenotfounderror|importerror|missing env|environment variable.*not set|config.*not found)",
            re.IGNORECASE,
        ),
        "explanation": (
            "Startup or runtime configuration errors point toward missing files, paths, packages, or "
            "environment variables."
        ),
        "checks": [
            "Verify environment configuration parity and mounted volume paths.",
            "Confirm installed package versions match deployment manifests.",
        ],
    },
]


def identify_root_cause_clues(
    entries: list[dict[str, Any]],
    event_groups: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Suggest cautious, evidence-backed possible root-cause clues from log signals."""
    clues: list[dict[str, Any]] = []
    relevant_entries = [
        e for e in entries if e["level"] in ("CRITICAL", "ERROR", "WARNING")
    ]
    if not relevant_entries:
        return clues

    for rule in CLUE_RULES:
        matched_lines: list[dict[str, Any]] = []
        for entry in relevant_entries:
            if rule["pattern"].search(entry["raw_line"]):
                matched_lines.append(entry)

        if not matched_lines:
            continue

        crit_hits = sum(1 for m in matched_lines if m["level"] == "CRITICAL")
        err_hits = sum(1 for m in matched_lines if m["level"] == "ERROR")
        total_hits = len(matched_lines)

        if crit_hits > 0 or err_hits >= 5 or total_hits >= 10:
            confidence = "High Signal"
        elif err_hits >= 2 or total_hits >= 3:
            confidence = "Moderate Signal"
        else:
            confidence = "Early Indicator"

        first_entry = matched_lines[0]
        clues.append(
            {
                "category": rule["category"],
                "title": rule["title"],
                "confidence": confidence,
                "evidence_count": total_hits,
                "critical_hits": crit_hits,
                "error_hits": err_hits,
                "first_seen": first_entry.get("timestamp_iso") or f"Line {first_entry['line_number']}",
                "sample_lines": [
                    {
                        "line_number": m["line_number"],
                        "level": m["level"],
                        "message": m["message"][:180],
                    }
                    for m in matched_lines[:3]
                ],
                "explanation": rule["explanation"],
                "recommended_checks": rule["checks"],
            }
        )

    # Surface anomaly-driven clue if unrecognized format or silence gap dominates
    unrecognized_anomalies = [a for a in anomalies if a.get("type") == "unrecognized_lines"]
    if unrecognized_anomalies:
        anom = unrecognized_anomalies[0]
        clues.append(
            {
                "category": "Log Format & Observability",
                "title": "High volume of unrecognized or non-standard log lines detected",
                "confidence": "Moderate Signal",
                "evidence_count": anom.get("count", 0),
                "critical_hits": 0,
                "error_hits": 0,
                "first_seen": "Across file",
                "sample_lines": [],
                "explanation": (
                    "A notable portion of lines lacked standard timestamps or severity tags. "
                    "This may reflect custom log formatting, binary/truncated output, or unformatted stdout."
                ),
                "recommended_checks": [
                    "Filter the Log Explorer to 'Unrecognized' lines to inspect raw format.",
                    "Ensure structured logging is enabled across worker subprocesses.",
                ],
            }
        )

    # Sort clues by severity impact and evidence count
    confidence_rank = {"High Signal": 3, "Moderate Signal": 2, "Early Indicator": 1}
    clues.sort(
        key=lambda c: (confidence_rank.get(c["confidence"], 0), c["evidence_count"]),
        reverse=True,
    )
    return clues



def count_critical_and_error(groups: list[dict[str, Any]]) -> int:
    """Count total occurrences across CRITICAL and ERROR clusters."""
    return sum(int(g.get("count", 0)) for g in groups if g.get("level") in ("CRITICAL", "ERROR"))



def compute_severity_rates(analysis: dict[str, Any]) -> dict[str, float]:
    """Compute error and critical event percentage rates relative to total_lines."""
    total = max(1, int(analysis.get("total_lines", 0) or 0))
    err_cnt = int(analysis.get("error_count", 0) or 0)
    crit_cnt = int(analysis.get("critical_count", 0) or 0)
    warn_cnt = int(analysis.get("warning_count", 0) or 0)
    return {
        "total_lines": int(analysis.get("total_lines", 0) or 0),
        "error_rate_pct": round((err_cnt / total) * 100.0, 2),
        "critical_rate_pct": round((crit_cnt / total) * 100.0, 2),
        "warning_rate_pct": round((warn_cnt / total) * 100.0, 2),
    }



def is_elevated_failure_rate(analysis: dict[str, Any], threshold_pct: float = 15.0) -> bool:
    """Return True when combined CRITICAL+ERROR line ratio exceeds threshold_pct."""
    rates = compute_severity_rates(analysis)
    return (rates["error_rate_pct"] + rates["critical_rate_pct"]) >= float(threshold_pct)
