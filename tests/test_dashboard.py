"""Smoke tests ensuring dashboard-consumed API contracts stay intact (Person 3).

These tests guard against silent breakage when Person 2 renames columns or
changes the return schema of RequestStore query methods that dashboard/app.py
relies on at runtime.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pandas as pd
import pytest

from dashboard.app import DISPLAY_COLUMNS, prepare_csv_bytes, sanitize_csv_cell
from honeypot.models import RequestEvent
from honeypot.storage import RequestStore, process_request

# Columns that dashboard/app.py accesses by name on the dicts returned by
# fetch_logs().  If any of these disappear the dashboard will crash at runtime.
REQUIRED_LOG_COLUMNS = set(DISPLAY_COLUMNS) | {
    "id",
    "timestamp",
    "client_ip",
    "method",
    "path",
    "status_code",
    "is_defined_endpoint",
    "is_suspicious",
    "labels",
    "query_params",
    "headers",
    "body",
}

# Keys that dashboard/app.py reads from get_detection_summary().
REQUIRED_SUMMARY_KEYS = {"total_requests", "suspicious_requests", "by_label"}

# Keys that dashboard/app.py reads from each row of get_endpoint_stats().
REQUIRED_ENDPOINT_STAT_KEYS = {"path", "method", "total_requests", "suspicious_requests"}


@pytest.fixture()
def populated_store(tmp_path: Path) -> RequestStore:
    """Return a RequestStore with one normal and one suspicious request."""
    store = RequestStore(tmp_path / "dashboard_test.db")

    normal = RequestEvent(
        client_ip="1.2.3.4",
        method="GET",
        path="/users",
        is_defined_endpoint=True,
        status_code=200,
    )
    process_request(normal, store)

    sqli = RequestEvent(
        client_ip="5.6.7.8",
        method="GET",
        path="/users",
        query_params={"id": "1 UNION SELECT * FROM users--"},
        is_defined_endpoint=True,
        status_code=200,
    )
    process_request(sqli, store)

    return store


def test_fetch_logs_contains_all_dashboard_columns(populated_store: RequestStore) -> None:
    """Every dict returned by fetch_logs() must have all keys the dashboard uses."""
    logs = populated_store.fetch_logs()
    assert logs, "fetch_logs() must return at least one row"
    for log in logs:
        missing = REQUIRED_LOG_COLUMNS - log.keys()
        assert not missing, f"fetch_logs() row is missing dashboard columns: {missing}"


def test_fetch_logs_field_types(populated_store: RequestStore) -> None:
    """Key fields must have the types that dashboard/app.py expects."""
    logs = populated_store.fetch_logs()
    for log in logs:
        assert isinstance(log["id"], int), "'id' must be int"
        assert isinstance(log["timestamp"], str), "'timestamp' must be str (ISO-8601)"
        assert isinstance(log["is_defined_endpoint"], bool), "'is_defined_endpoint' must be bool"
        assert isinstance(log["is_suspicious"], bool), "'is_suspicious' must be bool"
        assert isinstance(log["labels"], str), "'labels' must be str (comma-joined)"
        # query_params is stored as JSON string in the DB; dashboard parses it via pandas
        assert isinstance(log["query_params"], str), "'query_params' must be JSON str"


def test_fetch_logs_suspicious_flag_is_consistent(populated_store: RequestStore) -> None:
    """is_suspicious must be True iff labels is non-empty."""
    for log in populated_store.fetch_logs():
        has_labels = bool(log["labels"])
        assert log["is_suspicious"] == has_labels, (
            f"is_suspicious={log['is_suspicious']} but labels={log['labels']!r}"
        )


def test_get_detection_summary_schema(populated_store: RequestStore) -> None:
    """get_detection_summary() must return all keys the dashboard reads."""
    summary = populated_store.get_detection_summary()
    missing = REQUIRED_SUMMARY_KEYS - summary.keys()
    assert not missing, f"get_detection_summary() is missing keys: {missing}"
    assert isinstance(summary["by_label"], dict)
    assert summary["total_requests"] >= 0
    assert summary["suspicious_requests"] >= 0


def test_get_endpoint_stats_schema(populated_store: RequestStore) -> None:
    """Every row from get_endpoint_stats() must have all keys the dashboard reads."""
    rows = populated_store.get_endpoint_stats()
    assert rows, "get_endpoint_stats() must return at least one row"
    for row in rows:
        missing = REQUIRED_ENDPOINT_STAT_KEYS - row.keys()
        assert not missing, f"get_endpoint_stats() row is missing keys: {missing}"


def test_get_detection_summary_counts(populated_store: RequestStore) -> None:
    """Counts must reflect the two requests seeded by the fixture."""
    summary = populated_store.get_detection_summary()
    assert summary["total_requests"] == 2
    assert summary["suspicious_requests"] == 1
    assert "sqli" in summary["by_label"]


def test_query_params_stored_as_valid_json(populated_store: RequestStore) -> None:
    """query_params values must be parseable JSON (dashboard passes them to pandas)."""
    for log in populated_store.fetch_logs():
        try:
            parsed = json.loads(log["query_params"])
        except (TypeError, ValueError) as exc:
            pytest.fail(f"query_params is not valid JSON: {exc} — value: {log['query_params']!r}")
        assert isinstance(parsed, dict), "query_params JSON must deserialize to a dict"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("=cmd|'/C calc'!A0", "'=cmd|'/C calc'!A0"),
        ("+SUM(1,2)", "'+SUM(1,2)"),
        ("-2+3", "'-2+3"),
        ("@SUM(1+1)*cmd|' /C calc'!A0", "'@SUM(1+1)*cmd|' /C calc'!A0"),
        ("\t=1+1", "'\t=1+1"),
        ("\r=1+1", "'\r=1+1"),
        ("  =HYPERLINK(\"http://evil\")", "'  =HYPERLINK(\"http://evil\")"),
        (-42, "'-42"),
        ("normal text", "normal text"),
        ("/users", "/users"),
        (200, 200),
        (True, True),
        (None, None),
    ],
)
def test_sanitize_csv_cell_neutralizes_formula_triggers(raw, expected) -> None:
    """Cells beginning with =, +, -, @, tab, or CR must be neutralized."""
    assert sanitize_csv_cell(raw) == expected


def test_prepare_csv_bytes_protects_payloads_and_includes_headers(tmp_path: Path) -> None:
    """Exported CSV must include headers and neutralize formula payloads."""
    store = RequestStore(tmp_path / "csv_injection.db")
    malicious = RequestEvent(
        client_ip="10.0.0.88",
        method="POST",
        path="/login",
        headers={"X-Eval-Case": "csv_test", "User-Agent": "@attacker"},
        body="=1+1",
        is_defined_endpoint=True,
        status_code=401,
    )
    process_request(malicious, store)

    df = pd.DataFrame(store.fetch_logs())
    df["client_ip"] = "+10.0.0.88"
    csv_bytes = prepare_csv_bytes(df, DISPLAY_COLUMNS)
    # UTF-8 BOM must be present for Excel compatibility.
    assert csv_bytes.startswith(b"\xef\xbb\xbf")

    text = csv_bytes.decode("utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(text)))
    assert len(rows) == 1
    row = rows[0]
    assert "headers" in row
    assert "csv_test" in row["headers"]
    assert row["client_ip"] == "'+10.0.0.88"
    assert row["body"] == "'=1+1"
    assert row["path"] == "/login"

