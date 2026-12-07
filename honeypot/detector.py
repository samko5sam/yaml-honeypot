"""Rule-based attack detection engine (Person 2)."""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, unquote

from honeypot.models import DetectionConfig, DetectionResult, RequestEvent

LOGIN_THRESHOLD_RULE = "login_threshold_exceeded"

SQLI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "sqli_union_select",
        re.compile(r"\bunion\s+(all\s+)?select\b", re.IGNORECASE),
    ),
    (
        "sqli_boolean_tautology",
        re.compile(
            r"['\"]\s*(?:or|and)\s*['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?"
            r"|(?:\A|/)\s*(?:[+-]?[0-9]+\s+)?(?:or|and)\s+"
            r"0*(?P<integer>[1-9][0-9]*|0)\s*=\s*0*(?P=integer)"
            r"(?=\s*(?:\Z|--|#|/\*))",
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
            r";\s*(?:(?:drop|delete|insert|alter|exec|execute|union)\b"
            r"|update\s+(?:[^;\s]+\s+)+?set\b)",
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
        re.compile(
            r"\A\s*(?:[^\s/\\]*[/\\])*(?:\.\.[/\\]|%2e%2e(?:%2f|%5c|/))",
            re.IGNORECASE,
        ),
    ),
    (
        "path_traversal_sensitive_file",
        re.compile(
            r"(/etc/passwd|/etc/shadow|/proc/self/environ|windows[/\\]win\.ini|boot\.ini)",
            re.IGNORECASE,
        ),
    ),
]


def _body_fields(event: RequestEvent) -> list[str]:
    """Extract individual fields from structured bodies for pattern context."""
    content_type = event.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type == "application/x-www-form-urlencoded":
        return [part for pair in parse_qsl(event.body, keep_blank_values=True) for part in pair]

    if not event.body.lstrip().startswith(("{", "[", '"')):
        key, separator, value = event.body.partition("=")
        if separator and re.fullmatch(r"[A-Za-z_][\w.-]*", key.strip()):
            return [event.body, value]
        return [event.body]
    try:
        # Keep every object member, including repeated keys.
        pending = [json.loads(event.body, object_pairs_hook=list)]
    except (ValueError, RecursionError):
        return [event.body]

    fields: list[str] = []
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            fields.append(value)
        elif isinstance(value, (list, tuple)):
            pending.extend(reversed(value))
    return fields


def _collect_inspectable_text(event: RequestEvent) -> list[str]:
    """Collect independent request fields and their URL-decoded variants."""
    parts = [event.path, *_body_fields(event)]
    for key, value in event.query_params.items():
        parts.extend((key, value))
    decoded_parts = [decoded for part in parts if (decoded := unquote(part)) != part]
    return parts + decoded_parts


def _detect_pattern(
    fields: list[str],
    patterns: list[tuple[str, re.Pattern[str]]],
    label: str,
    description: str,
) -> DetectionResult | None:
    for rule_name, pattern in patterns:
        for field in fields:
            if match := pattern.search(field):
                return DetectionResult(
                    label=label,
                    matched_rule=rule_name,
                    detail=f"Matched {description} pattern: {match.group(0)!r}",
                )
    return None


def detect_sqli(text: str) -> DetectionResult | None:
    """Return a DetectionResult if SQL injection-like input is found."""
    return _detect_pattern([text], SQLI_PATTERNS, "sqli", "SQLi")


def detect_path_traversal(text: str) -> DetectionResult | None:
    """Return a DetectionResult if path traversal-like input is found."""
    return _detect_pattern([text], PATH_TRAVERSAL_PATTERNS, "path_traversal", "Path Traversal")


def is_login_attempt(event: RequestEvent, config: DetectionConfig) -> bool:
    """Check whether the request targets the configured login endpoint."""
    normalized_event_path = event.path.rstrip("/") or "/"
    normalized_login_path = config.login_path.rstrip("/") or "/"
    return normalized_event_path == normalized_login_path and event.method.upper() == "POST"


def detect_repeated_login(
    client_ip: str, attempt_count: int, config: DetectionConfig
) -> DetectionResult | None:
    """Label a login when the count including that attempt exceeds the threshold."""
    if attempt_count <= config.login_threshold:
        return None
    return DetectionResult(
        label="brute_force",
        matched_rule=LOGIN_THRESHOLD_RULE,
        detail=(
            f"IP {client_ip} reached {attempt_count} login attempts "
            f"within {config.login_window_seconds}s (threshold: {config.login_threshold})"
        ),
    )


def analyze_request(
    event: RequestEvent,
    recent_login_count: int = 0,
    config: DetectionConfig | None = None,
) -> list[DetectionResult]:
    """Run all rule-based detectors on a RequestEvent."""
    cfg = config or DetectionConfig()
    fields = _collect_inspectable_text(event)
    results: list[DetectionResult] = []

    sqli_match = _detect_pattern(fields, SQLI_PATTERNS, "sqli", "SQLi")
    if sqli_match is not None:
        results.append(sqli_match)

    traversal_match = _detect_pattern(
        fields, PATH_TRAVERSAL_PATTERNS, "path_traversal", "Path Traversal"
    )
    if traversal_match is not None:
        results.append(traversal_match)

    if is_login_attempt(event, cfg):
        repeated_login = detect_repeated_login(event.client_ip, recent_login_count + 1, cfg)
        if repeated_login is not None:
            results.append(repeated_login)

    return results
