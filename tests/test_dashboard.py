"""Smoke tests ensuring dashboard-consumed API contracts stay intact (Person 3).

These tests guard against silent breakage when Person 2 renames columns or
changes the return schema of RequestStore query methods that dashboard/app.py
relies on at runtime.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from dashboard.app import (
    AUTO_TIMEZONE_OPTION,
    DISPLAY_COLUMNS,
    TIMEZONE_OPTIONS,
    compute_top_ips_df,
    compute_trend_df,
    extract_available_labels,
    filter_logs_df,
    format_logs_timestamps,
    format_utc_offset_label,
    list_allowed_databases,
    parse_timezone_query_param,
    prepare_csv_bytes,
    resolve_display_timezone,
    resolve_selected_db,
    resolve_time_window,
    resolve_trend_freq,
    sanitize_csv_cell,
)
from honeypot.models import RequestEvent
from honeypot.storage import RequestStore, process_request
from dashboard.app import profile_guidance
from honeypot.models import CustomerProfile, DetectionResult


def test_profile_filters_existing_mixed_alerts(tmp_path):
    store = RequestStore(tmp_path / "profile.db")
    event = RequestEvent(path="/users", method="GET")
    for labels in (["xss"], ["sqli", "xss"]):
        store.log_request(event, [DetectionResult(label=k, matched_rule=k, detail=k) for k in labels])
    guidance = profile_guidance(CustomerProfile(industry="finance", technology_stack=["PostgreSQL"]))
    assert guidance["sqli"] == "P1\n檢查資料庫存取紀錄，並確認查詢使用參數綁定。"
    labels = tuple(guidance)
    assert store.get_detection_summary(relevant_labels=labels) == {
        "total_requests": 2, "suspicious_requests": 1, "by_label": {"sqli": 1}
    }
    assert store.get_endpoint_stats(relevant_labels=labels)[0]["suspicious_requests"] == 1
    assert [r["labels"] for r in store.fetch_logs(relevant_labels=labels)] == ["sqli", ""]
    assert store.get_detection_summary()["by_label"]["xss"] == 2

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


@pytest.fixture(autouse=True)
def dashboard_config(tmp_path, monkeypatch):
    """Run dashboard tests independently of the operator's local profile."""
    path = tmp_path / "endpoints.yaml"
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("HONEYPOT_CONFIG", str(path))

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


def test_dashboard_does_not_use_unsafe_allow_html() -> None:
    """Guardrail: dashboard/app.py must never use unsafe_allow_html."""
    source = Path("dashboard/app.py").read_text(encoding="utf-8")
    assert "unsafe_allow_html" not in source


def test_dashboard_filter_and_aggregation_helpers(tmp_path: Path) -> None:
    """Verify trend, top IP, label extraction, and multi-field filtering helpers."""
    store = RequestStore(tmp_path / "helpers.db")
    process_request(
        RequestEvent(
            client_ip="10.0.0.1",
            method="GET",
            path="/users",
            is_defined_endpoint=True,
            status_code=200,
        ),
        store,
    )
    process_request(
        RequestEvent(
            client_ip="10.0.0.2",
            method="GET",
            path="/users",
            query_params={"id": "1 OR 1=1"},
            headers={"X-Eval-Case": "case_sqli"},
            is_defined_endpoint=True,
            status_code=200,
        ),
        store,
    )
    process_request(
        RequestEvent(
            client_ip="10.0.0.2",
            method="GET",
            path="/admin",
            query_params={"file": "../../etc/passwd"},
            is_defined_endpoint=True,
            status_code=403,
        ),
        store,
    )

    logs_df = pd.DataFrame(store.fetch_logs())

    assert extract_available_labels(logs_df) == ["path_traversal", "sqli"]

    trend = compute_trend_df(logs_df)
    assert int(trend["total_requests"].sum()) == 3
    assert int(trend["suspicious_requests"].sum()) == 2

    top_ips = compute_top_ips_df(logs_df)
    assert top_ips.index[0] == "10.0.0.2"
    assert int(top_ips.loc["10.0.0.2", "suspicious_requests"]) == 2
    assert int(top_ips.loc["10.0.0.1", "total_requests"]) == 1

    assert len(filter_logs_df(logs_df, status_filter="僅可疑請求")) == 2
    assert len(filter_logs_df(logs_df, status_filter="僅正常請求")) == 1
    assert len(filter_logs_df(logs_df, label_filter="sqli")) == 1
    assert len(filter_logs_df(logs_df, search_query="CASE_SQLI")) == 1
    assert len(filter_logs_df(logs_df, search_query="etc/passwd")) == 1


def test_streamlit_dashboard_renders_missing_empty_and_populated_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Smoke-test dashboard/app.py rendering via Streamlit AppTest."""
    app_path = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"

    missing_db = tmp_path / "does_not_exist.db"
    monkeypatch.setenv("HONEYPOT_DB", str(missing_db))
    at_missing = AppTest.from_file(app_path).run()
    assert not at_missing.exception
    assert at_missing.warning

    empty_db = tmp_path / "empty.db"
    RequestStore(empty_db)
    monkeypatch.setenv("HONEYPOT_DB", str(empty_db))
    at_empty = AppTest.from_file(app_path).run()
    assert not at_empty.exception
    assert [m.value for m in at_empty.metric] == ["0", "0", "0.0%", "0"]

    populated_db = tmp_path / "populated.db"
    store = RequestStore(populated_db)
    process_request(
        RequestEvent(client_ip="1.2.3.4", method="GET", path="/users", status_code=200),
        store,
    )
    process_request(
        RequestEvent(
            client_ip="5.6.7.8",
            method="GET",
            path="/users",
            query_params={"id": "1 OR 1=1"},
            status_code=200,
        ),
        store,
    )
    monkeypatch.setenv("HONEYPOT_DB", str(populated_db))
    at_pop = AppTest.from_file(app_path).run()
    assert not at_pop.exception
    assert [m.value for m in at_pop.metric] == ["2", "1", "50.0%", "2"]
    assert any("處置建議" in item.value for item in at_pop.markdown)
    assert any("sqli · P2\n檢查資料庫存取紀錄" in item.value for item in at_pop.text)

    # Sidebar uses selectbox for DB selection (no arbitrary filesystem text_input).
    assert len(at_pop.text_input) == 1

    # Interact with status filter selectbox (index 0 is sidebar DB selector).
    status_box = next(sb for sb in at_pop.selectbox if sb.label == "篩選條件")
    status_box.set_value("僅可疑請求").run()
    assert not at_pop.exception
    assert any("1 / 2" in c.value for c in at_pop.caption)


def test_list_allowed_databases_blocks_escapes_and_non_db_files(tmp_path: Path) -> None:
    """Allowlist must only expose safe DB files in data_dir plus configured_db."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    outside = tmp_path / "secret.db"
    outside.write_text("", encoding="utf-8")

    primary = data_dir / "honeypot.db"
    primary.write_text("", encoding="utf-8")
    eval_db = data_dir / "eval.db"
    eval_db.write_text("", encoding="utf-8")
    (data_dir / "notes.txt").write_text("ignore", encoding="utf-8")
    (data_dir / "dir.db").mkdir()
    (data_dir / "escape.db").symlink_to(outside)

    allowed = list_allowed_databases(data_dir=data_dir, configured_db=str(primary))
    names = [p.name for p in allowed]
    assert names == ["honeypot.db", "eval.db"]

    with pytest.raises(ValueError, match="allowlist"):
        resolve_selected_db("/etc/passwd", allowed)


def test_time_window_and_granularity_helpers(tmp_path: Path) -> None:
    """Verify time-range preset resolution, trend frequencies, and validation."""
    now = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)

    s1, e1 = resolve_time_window("最近 1 小時", now=now)
    assert s1 == now - timedelta(hours=1)
    assert e1 == now

    s7, e7 = resolve_time_window("最近 7 天", now=now)
    assert s7 == now - timedelta(days=7)
    assert e7 == now

    s_all, e_all = resolve_time_window("全部資料", now=now)
    assert s_all is None and e_all is None

    sc, ec = resolve_time_window(
        "自訂區間",
        custom_start=date(2026, 12, 1),
        custom_end=date(2026, 12, 3),
        now=now,
    )
    assert sc == datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    assert ec == datetime(2026, 12, 3, 23, 59, 59, 999999, tzinfo=timezone.utc)

    with pytest.raises(ValueError, match="開始日期"):
        resolve_time_window(
            "自訂區間",
            custom_start=date(2026, 12, 5),
            custom_end=date(2026, 12, 1),
            now=now,
        )

    assert resolve_trend_freq("自動", "最近 24 小時", None, None) == "min"
    assert resolve_trend_freq("自動", "最近 7 天", s7, e7) == "h"
    assert resolve_trend_freq("自動", "全部資料", None, None) == "D"
    assert resolve_trend_freq("自動", "自訂區間", sc, ec) == "h"
    assert resolve_trend_freq("每天", "最近 1 小時", s1, e1) == "D"

    store = RequestStore(tmp_path / "trend_freq.db")
    process_request(
        RequestEvent(
            timestamp=datetime(2026, 12, 5, 10, 15, tzinfo=timezone.utc),
            client_ip="1.1.1.1",
            method="GET",
            path="/users",
        ),
        store,
    )
    process_request(
        RequestEvent(
            timestamp=datetime(2026, 12, 5, 10, 45, tzinfo=timezone.utc),
            client_ip="1.1.1.2",
            method="GET",
            path="/users",
        ),
        store,
    )
    df = pd.DataFrame(store.fetch_logs())
    assert len(compute_trend_df(df, freq="min")) == 2
    assert len(compute_trend_df(df, freq="h")) == 1
    assert len(compute_trend_df(df, freq="D")) == 1


def test_streamlit_dashboard_time_range_filtering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dashboard defaults to 最近 7 天 and expands when switching to 全部資料."""
    app_path = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
    db_path = tmp_path / "history.db"
    store = RequestStore(db_path)

    now = datetime.now(timezone.utc)
    process_request(
        RequestEvent(
            timestamp=now - timedelta(days=10),
            client_ip="10.0.0.1",
            method="GET",
            path="/users",
            query_params={"id": "1 OR 1=1"},
            status_code=200,
        ),
        store,
    )
    process_request(
        RequestEvent(
            timestamp=now - timedelta(minutes=5),
            client_ip="10.0.0.2",
            method="GET",
            path="/users",
            status_code=200,
        ),
        store,
    )

    monkeypatch.setenv("HONEYPOT_DB", str(db_path))
    at = AppTest.from_file(app_path).run()
    assert not at.exception
    # Default is 最近 7 天: only the recent normal request is shown
    assert [m.value for m in at.metric] == ["1", "0", "0.0%", "1"]

    time_box = next(sb for sb in at.selectbox if sb.label == "時間區間")
    time_box.set_value("全部資料").run()
    assert not at.exception
    assert [m.value for m in at.metric] == ["2", "1", "50.0%", "2"]


def test_timezone_options_and_query_param_parsing() -> None:
    """Verify full UTC-12..UTC+14 option list and strict query param parsing."""
    assert TIMEZONE_OPTIONS[0] == AUTO_TIMEZONE_OPTION
    assert "UTC-12" in TIMEZONE_OPTIONS
    assert "UTC" in TIMEZONE_OPTIONS
    assert "UTC+8" in TIMEZONE_OPTIONS
    assert "UTC+14" in TIMEZONE_OPTIONS
    assert len(TIMEZONE_OPTIONS) == 28

    assert parse_timezone_query_param(None) == AUTO_TIMEZONE_OPTION
    assert parse_timezone_query_param("") == AUTO_TIMEZONE_OPTION
    assert parse_timezone_query_param("auto") == AUTO_TIMEZONE_OPTION
    assert parse_timezone_query_param("UTC") == "UTC"
    assert parse_timezone_query_param("UTC+0") == "UTC"
    assert parse_timezone_query_param("UTC-0") == "UTC"
    assert parse_timezone_query_param("UTC+8") == "UTC+8"
    assert parse_timezone_query_param("UTC 8") == "UTC+8"
    assert parse_timezone_query_param("utc-12") == "UTC-12"
    assert parse_timezone_query_param("UTC+14") == "UTC+14"
    assert parse_timezone_query_param("UTC+15") == AUTO_TIMEZONE_OPTION
    assert parse_timezone_query_param("UTC-13") == AUTO_TIMEZONE_OPTION
    assert parse_timezone_query_param("<script>alert(1)</script>") == AUTO_TIMEZONE_OPTION


def test_resolve_display_timezone_and_formatting() -> None:
    """Verify browser auto-detection, fallbacks, trend bucketing, and timestamp formatting."""
    tz_fixed, label_fixed = resolve_display_timezone("UTC+8")
    assert label_fixed == "UTC+8"
    assert tz_fixed.utcoffset(None) == timedelta(hours=8)

    with pytest.raises(ValueError, match="Unsupported timezone"):
        resolve_display_timezone("UTC+99")

    ref_utc = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
    tz_iana, label_iana = resolve_display_timezone(
        AUTO_TIMEZONE_OPTION,
        browser_timezone="Asia/Taipei",
        browser_offset_minutes=-480,
        now=ref_utc,
    )
    assert label_iana == "UTC+8 (Asia/Taipei)"
    assert ref_utc.astimezone(tz_iana).hour == 18

    # Invalid IANA falls back to browser_offset_minutes (supports half-hour offsets too).
    tz_off, label_off = resolve_display_timezone(
        AUTO_TIMEZONE_OPTION,
        browser_timezone="Invalid/Zone",
        browser_offset_minutes=-330,
        now=ref_utc,
    )
    assert label_off == "UTC+5:30"
    assert tz_off.utcoffset(None) == timedelta(hours=5, minutes=30)

    # Boolean, non-finite, directory, or overlong inputs fall back safely to UTC.
    tz_fallback, label_fallback = resolve_display_timezone(
        AUTO_TIMEZONE_OPTION,
        browser_timezone=None,
        browser_offset_minutes=True,  # type: ignore[arg-type]
    )
    assert tz_fallback == timezone.utc
    assert label_fallback == "UTC"

    for bad_tz in ("America", "posixrules", "../etc/passwd", "a" * 300):
        for bad_off in (float("nan"), float("inf"), float("-inf")):
            tz_bad, label_bad = resolve_display_timezone(
                AUTO_TIMEZONE_OPTION,
                browser_timezone=bad_tz,
                browser_offset_minutes=bad_off,
            )
            assert tz_bad == timezone.utc
            assert label_bad == "UTC"

    assert format_utc_offset_label(timedelta(hours=-5)) == "UTC-5"

    # Custom window in UTC+8 shifts midnight bounds back by 8 hours in UTC.
    utc8 = timezone(timedelta(hours=8))
    start_utc, end_utc = resolve_time_window(
        "自訂區間",
        custom_start=date(2026, 12, 5),
        custom_end=date(2026, 12, 5),
        now=ref_utc,
        display_tz=utc8,
    )
    assert start_utc == datetime(2026, 12, 4, 16, 0, 0, tzinfo=timezone.utc)
    assert end_utc == datetime(2026, 12, 5, 15, 59, 59, 999999, tzinfo=timezone.utc)

    # Crossing midnight in UTC+8 puts 20:00 UTC into next day's bucket.
    sample_df = pd.DataFrame(
        [
            {"id": 1, "timestamp": "2026-12-05T20:00:00+00:00", "is_suspicious": False},
            {"id": 2, "timestamp": "2026-12-05T10:15:30+00:00", "is_suspicious": True},
        ]
    )
    formatted = format_logs_timestamps(sample_df, display_tz=utc8)
    assert formatted.loc[0, "timestamp"] == "2026-12-06T04:00:00+08:00"
    assert formatted.loc[1, "timestamp"] == "2026-12-05T18:15:30+08:00"

    trend_utc8 = compute_trend_df(sample_df, freq="D", display_tz=utc8)
    assert [idx.strftime("%Y-%m-%d") for idx in trend_utc8.index] == [
        "2026-12-05",
        "2026-12-06",
    ]

    # NaT / None timestamps are handled safely without raising.
    nat_df = pd.DataFrame(
        [
            {"id": 1, "timestamp": None, "is_suspicious": False},
            {"id": 2, "timestamp": "2026-12-05T10:15:30+00:00", "is_suspicious": True},
        ]
    )
    nat_formatted = format_logs_timestamps(nat_df, display_tz=utc8)
    assert nat_formatted.loc[0, "timestamp"] == ""
    assert nat_formatted.loc[1, "timestamp"] == "2026-12-05T18:15:30+08:00"
    nat_trend = compute_trend_df(nat_df, freq="h", display_tz=utc8)
    assert int(nat_trend["total_requests"].sum()) == 1

    # DST transition hour must not raise ValueError when bucketing with ZoneInfo.
    from zoneinfo import ZoneInfo

    dst_df = pd.DataFrame(
        [
            {"id": 1, "timestamp": "2026-11-01T05:30:00+00:00", "is_suspicious": False},
            {"id": 2, "timestamp": "2026-11-01T06:30:00+00:00", "is_suspicious": False},
        ]
    )
    dst_trend = compute_trend_df(dst_df, freq="h", display_tz=ZoneInfo("America/New_York"))
    assert int(dst_trend["total_requests"].sum()) == 2


def test_streamlit_dashboard_timezone_selection_and_query_params(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sidebar timezone selectbox updates display and persists via st.query_params."""
    app_path = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
    db_path = tmp_path / "tz_test.db"
    store = RequestStore(db_path)
    process_request(
        RequestEvent(
            timestamp=datetime.now(timezone.utc) - timedelta(hours=1),
            client_ip="10.0.0.9",
            method="GET",
            path="/users",
            status_code=200,
        ),
        store,
    )

    monkeypatch.setenv("HONEYPOT_DB", str(db_path))
    at = AppTest.from_file(app_path).run()
    assert not at.exception

    tz_box = next(sb for sb in at.selectbox if sb.label == "顯示時區")
    assert tz_box.value == AUTO_TIMEZONE_OPTION

    tz_box.set_value("UTC+8").run()
    assert not at.exception
    assert at.query_params["tz"] == "UTC+8"
    assert any("UTC+8" in c.value for c in at.caption)
    assert any("UTC+8" in s.value for s in at.subheader)
    assert "+08:00" in at.dataframe[0].value.iloc[0]["timestamp"]

    # Switching back to auto clears the query parameter.
    tz_box = next(sb for sb in at.selectbox if sb.label == "顯示時區")
    tz_box.set_value(AUTO_TIMEZONE_OPTION).run()
    assert not at.exception
    assert "tz" not in at.query_params

    # Pre-populated query param restores selected timezone on fresh load.
    at_bookmarked = AppTest.from_file(app_path)
    at_bookmarked.query_params["tz"] = "UTC+8"
    at_bookmarked.run()
    assert not at_bookmarked.exception
    tz_box_restored = next(sb for sb in at_bookmarked.selectbox if sb.label == "顯示時區")
    assert tz_box_restored.value == "UTC+8"

    # Invalid query param safely defaults to auto and cleans up query_params.
    at_bad = AppTest.from_file(app_path)
    at_bad.query_params["tz"] = "INVALID_TZ"
    at_bad.run()
    assert not at_bad.exception
    tz_box_bad = next(sb for sb in at_bad.selectbox if sb.label == "顯示時區")
    assert tz_box_bad.value == AUTO_TIMEZONE_OPTION
    assert "tz" not in at_bad.query_params

    # Custom date range under UTC+8 renders without error.
    at_custom = AppTest.from_file(app_path)
    at_custom.query_params["tz"] = "UTC+8"
    at_custom.run()
    time_box = next(sb for sb in at_custom.selectbox if sb.label == "時間區間")
    time_box.set_value("自訂區間").run()
    assert not at_custom.exception
    assert any(di.label == "開始日期 (UTC+8)" for di in at_custom.date_input)
    assert any(di.label == "結束日期 (UTC+8)" for di in at_custom.date_input)


