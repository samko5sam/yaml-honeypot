"""Rule-based attack detection engine (Person 2)."""

from __future__ import annotations

import re
from urllib.parse import unquote

from honeypot.models import DetectionConfig, DetectionResult, RequestEvent

SQLI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "sqli_union_select",
        re.compile(r"\bunion\s+(all\s+)?select\b", re.IGNORECASE),
    ),
    (
        "sqli_boolean_tautology",
        re.compile(
            r"(['\"]\s*(or|and)\s*['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?|\b(or|and)\s+\d+\s*=\s*\d+)",
            re.IGNORECASE,
        ),
    ),
    (
        "sqli_comment_bypass",
        re.compile(r"['\"`]\s*(--|#|/\*)", re.IGNORECASE),
    ),
    (
        "sqli_stacked_query",
        re.compile(
            r";\s*(drop|delete|insert|update|alter|exec|execute|union)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sqli_time_or_schema",
        re.compile(
            r"\b(sleep\s*\(|benchmark\s*\(|waitfor\s+delay|information_schema)\b",
            re.IGNORECASE,
        ),
    ),
]

PATH_TRAVERSAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "path_traversal_dot_dot",
        re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%2e%2e%5c)", re.IGNORECASE),
    ),
    (
        "path_traversal_sensitive_file",
        re.compile(
            r"(/etc/passwd|/etc/shadow|/proc/self/environ|windows[/\\]win\.ini|boot\.ini)",
            re.IGNORECASE,
        ),
    ),
]


def _collect_inspectable_text(event: RequestEvent) -> str:
    """Combine path, query params, and body (raw + URL-decoded) for pattern matching."""
    parts = [event.path, event.body]
    for key, value in event.query_params.items():
        parts.append(f"{key}={value}")
    raw = "\n".join(parts)
    decoded = unquote(raw)
    if decoded != raw:
        return f"{raw}\n{decoded}"
    return raw


def detect_sqli(text: str) -> DetectionResult | None:
    """Return a DetectionResult if SQL injection-like input is found."""
    for rule_name, pattern in SQLI_PATTERNS:
        match = pattern.search(text)
        if match:
            return DetectionResult(
                label="sqli",
                matched_rule=rule_name,
                detail=f"Matched SQLi pattern: {match.group(0)!r}",
            )
    return None


def detect_path_traversal(text: str) -> DetectionResult | None:
    """Return a DetectionResult if path traversal-like input is found."""
    for rule_name, pattern in PATH_TRAVERSAL_PATTERNS:
        match = pattern.search(text)
        if match:
            return DetectionResult(
                label="path_traversal",
                matched_rule=rule_name,
                detail=f"Matched Path Traversal pattern: {match.group(0)!r}",
            )
    return None


def is_login_attempt(event: RequestEvent, config: DetectionConfig) -> bool:
    """Check whether the request targets the configured login endpoint."""
    normalized_event_path = event.path.rstrip("/") or "/"
    normalized_login_path = config.login_path.rstrip("/") or "/"
    return normalized_event_path == normalized_login_path and event.method.upper() == "POST"


def analyze_request(
    event: RequestEvent,
    recent_login_count: int = 0,
    config: DetectionConfig | None = None,
) -> list[DetectionResult]:
    """Run all rule-based detectors on a RequestEvent."""
    cfg = config or DetectionConfig()
    text = _collect_inspectable_text(event)
    results: list[DetectionResult] = []

    sqli_match = detect_sqli(text)
    if sqli_match is not None:
        results.append(sqli_match)

    traversal_match = detect_path_traversal(text)
    if traversal_match is not None:
        results.append(traversal_match)

    if is_login_attempt(event, cfg) and (recent_login_count + 1) > cfg.login_threshold:
        results.append(
            DetectionResult(
                label="brute_force",
                matched_rule="login_threshold_exceeded",
                detail=(
                    f"IP {event.client_ip} reached {recent_login_count + 1} login attempts "
                    f"within {cfg.login_window_seconds}s (threshold: {cfg.login_threshold})"
                ),
            )
        )

    return results
