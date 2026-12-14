"""Rule-based attack detection engine (Person 2)."""

from __future__ import annotations

import json
import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from honeypot.models import DetectionConfig, DetectionResult, RequestEvent

LOGIN_THRESHOLD_RULE = "login_threshold_exceeded"

# These describe the apparent purpose of incoming probes, not their outcome.
ATTACK_CONTEXT = {
    "xss": "T1190: Possible attempt to inject browser script through a public application.",
    "command_injection": "T1190: Possible attempt to pass a shell command through a public application.",
    "ssrf": "T1190: Possible attempt to make a public application contact an internal service.",
    "enumeration": "T1595: 同一來源在短時間內嘗試多個不存在的路徑，可能是路徑列舉。",
    "scanner": "T1595: 請求的 User-Agent 標頭含有已知掃描工具的名稱，可能是主動掃描。",
}

XSS_PATTERNS = [
    ("xss_script_tag", re.compile(r"<script(?=[\s/>])", re.I)),
    ("xss_event_attribute", re.compile(
        r"<[a-z][\w:-]*(?:\s+(?!(?:onerror|onload|onclick)\s*=)[^\s=<>/'\"]++"
        r"(?:\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s<>\"']++))?)*"
        r"\s+on(?:error|load|click)\s*=", re.I
    )),
]
COMMAND_PATTERNS = [
    ("shell_command_separator", re.compile(
        r"(?:&&|\|\||[;|]|\$\()\s*(?:/usr/bin/|/bin/)?"
        r"(?:id(?=\s*(?:$|[)|;&]|-))|whoami|uname|bash|sh|powershell|cmd\.exe)(?=\s|[)|;&]|$)", re.I
    )),
]
SCANNER_PATTERNS = [
    ("scanner_user_agent", re.compile(
        r"(?:^|[\s(;])(?:nikto|sqlmap|nuclei|nmap scripting engine)(?=$|[/\s;)])", re.I
    )),
]
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(prefix) for prefix in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
))


def _internal_url(field: str) -> bool:
    """Recognize explicit internal HTTP destinations without resolving or fetching them."""
    value = field.strip()
    if not value.lower().startswith(("http://", "https://")):
        return False
    try:
        parsed = urlsplit(value)
        # Accessing port validates both its numeric form and its range.
        _ = parsed.port
        host = (parsed.hostname or "").lower().rstrip(".")
        if host == "localhost" or host.endswith(".localhost"):
            return True
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_loopback or address.is_link_local or any(
        address in network for network in INTERNAL_NETWORKS
    )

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

    agents = [value for key, value in event.headers.items() if key.lower() == "user-agent"]
    for label, patterns, candidates in (
        ("xss", XSS_PATTERNS, fields),
        ("command_injection", COMMAND_PATTERNS, fields),
        ("scanner", SCANNER_PATTERNS, agents),
    ):
        match = _detect_pattern(candidates, patterns, label, label)
        if match:
            match.detail = ATTACK_CONTEXT[label]
            results.append(match)
    if any(_internal_url(field) for field in fields):
        results.append(DetectionResult(
            label="ssrf", matched_rule="internal_http_destination", detail=ATTACK_CONTEXT["ssrf"]
        ))

    if is_login_attempt(event, cfg):
        repeated_login = detect_repeated_login(event.client_ip, recent_login_count + 1, cfg)
        if repeated_login is not None:
            results.append(repeated_login)

    return results
