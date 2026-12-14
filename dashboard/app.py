"""Streamlit dashboard for viewing honeypot intelligence and exporting CSV (Person 3)."""

from __future__ import annotations

import math
import os
import re
import sqlite3
import sys
from datetime import date, datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

import pandas as pd
import streamlit as st

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from honeypot.detector import ATTACK_CONTEXT
from honeypot.config_loader import load_config
from honeypot.intelligence import enrich_sources, export_intelligence
from honeypot.models import CustomerProfile
from yaml import YAMLError
from honeypot.storage import RequestStore

DEFAULT_DATA_DIR = _PROJECT_ROOT / "data"

# Capability tags can also describe stacks whose product names are absent here.
PROFILE_RULES = {
    "sqli": ("sql sqlite postgresql postgres mysql mariadb mssql", 2, "檢查資料庫存取紀錄，並確認查詢使用參數綁定。"),
    "xss": ("html javascript react vue angular streamlit", 2, "檢查網頁顯示使用者輸入的位置，確認已依輸出情境正確編碼。"),
    "command_injection": ("shell bash powershell subprocess", 1, "檢查程序執行紀錄，避免將請求內容直接拼入 shell 指令。"),
    "ssrf": ("outbound-http requests httpx webhook", 2, "檢查伺服器的對外連線紀錄，並限制應用程式可連線的目的地。"),
    "path_traversal": ("filesystem nginx apache", 2, "檢查檔案存取紀錄，並將可讀取的檔案限制在指定目錄內。"),
    "brute_force": ("auth login oauth oidc", 2, "檢查登入失敗紀錄，限制登入嘗試頻率，並啟用多因素驗證。"),
    "ai_suspicious": ("", 3, "AI 標記的請求可能誤判，請人工檢視內容後再決定是否處置。"),
    "enumeration": ("", 3, "檢查該來源嘗試過的路徑，確認是否有敏感檔案或未公開的服務。"),
    "scanner": ("", 3, "檢查來源 IP 存取過哪些路徑，並確認對外開放的服務是否都需要公開。"),
}


def profile_guidance(profile: CustomerProfile | None) -> dict[str, str]:
    guidance = {}
    for label, (tags, priority, action) in PROFILE_RULES.items():
        if profile is not None:
            if tags and set(tags.split()).isdisjoint(profile.technology_stack):
                continue
            if profile.industry.strip().casefold() in {"healthcare", "finance"} and label in {
                "sqli", "brute_force", "path_traversal"
            }:
                priority = 1
        guidance[label] = f"P{priority}\n{action}"
    return guidance
ALLOWED_DB_SUFFIXES = {".db", ".sqlite", ".sqlite3"}
DEFAULT_LOG_LIMIT = 5000
TIME_RANGE_PRESETS = [
    "最近 1 小時",
    "最近 24 小時",
    "最近 7 天",
    "最近 30 天",
    "自訂區間",
    "全部資料",
]
DEFAULT_TIME_RANGE_INDEX = 2  # 最近 7 天
TREND_GRANULARITY_OPTIONS = ["自動", "每分鐘", "每小時", "每天"]
AUTO_TIMEZONE_OPTION = "自動（跟隨瀏覽器）"
MIN_UTC_OFFSET_HOURS = -12
MAX_UTC_OFFSET_HOURS = 14
TIMEZONE_QUERY_PARAM = "tz"
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")
CSV_CONTROL_PREFIXES = ("\t", "\r")

DISPLAY_COLUMNS = [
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
]


def sanitize_csv_cell(value: Any) -> Any:
    """Prefix spreadsheet formula triggers so exported CSV cannot execute formulas."""
    if value is None:
        return value
    if isinstance(value, str):
        stripped = value.lstrip()
        if (
            value.startswith(CSV_FORMULA_PREFIXES)
            or value.startswith(CSV_CONTROL_PREFIXES)
            or stripped.startswith(CSV_FORMULA_PREFIXES)
        ):
            return f"'{value}"
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        text = str(value)
        if text.startswith("-"):
            return f"'{text}"
    return value


def sanitize_dataframe_for_csv(df: pd.DataFrame) -> pd.DataFrame:
    """Return a copy of df with every cell neutralized against CSV injection."""
    sanitized = df.copy()
    for col in sanitized.columns:
        sanitized[col] = sanitized[col].map(sanitize_csv_cell)
    return sanitized


def prepare_csv_bytes(df: pd.DataFrame, columns: list[str] | None = None) -> bytes:
    """Serialize DataFrame columns to UTF-8 BOM CSV bytes with formula protection."""
    selected = df[columns] if columns is not None else df
    export_df = sanitize_dataframe_for_csv(selected)
    return export_df.to_csv(index=False).encode("utf-8-sig")


def format_utc_offset_label(offset: timedelta) -> str:
    """Format a UTC offset timedelta as 'UTC', 'UTC+8', 'UTC-5', or 'UTC+5:30'."""
    total_minutes = round(offset.total_seconds() / 60)
    if total_minutes == 0:
        return "UTC"
    sign = "+" if total_minutes > 0 else "-"
    hours, minutes = divmod(abs(total_minutes), 60)
    if minutes == 0:
        return f"UTC{sign}{hours}"
    return f"UTC{sign}{hours}:{minutes:02d}"


_FIXED_TIMEZONE_MAP: dict[str, timezone] = {
    format_utc_offset_label(timedelta(hours=hour)): timezone(timedelta(hours=hour))
    for hour in range(MIN_UTC_OFFSET_HOURS, MAX_UTC_OFFSET_HOURS + 1)
}
TIMEZONE_OPTIONS: list[str] = [AUTO_TIMEZONE_OPTION, *_FIXED_TIMEZONE_MAP.keys()]
_UTC_QUERY_PATTERN = re.compile(r"^UTC(?:\s*([+-]|\s)\s*(\d{1,2}))?$")
_AVAILABLE_TIMEZONES: frozenset[str] = frozenset(available_timezones())


def parse_timezone_query_param(raw: str | None) -> str:
    """Validate and normalize a URL 'tz' query parameter against TIMEZONE_OPTIONS."""
    if not isinstance(raw, str):
        return AUTO_TIMEZONE_OPTION
    cleaned = raw.strip()
    if not cleaned or cleaned == AUTO_TIMEZONE_OPTION or cleaned.lower() == "auto":
        return AUTO_TIMEZONE_OPTION

    match = _UTC_QUERY_PATTERN.fullmatch(cleaned.upper())
    if not match:
        return AUTO_TIMEZONE_OPTION

    sign_token, hours_token = match.groups()
    if hours_token is None:
        return "UTC"

    hours = int(hours_token)
    if sign_token == "-":
        hours = -hours
    # Unescaped '+' in URL query strings may arrive decoded as a space.
    if MIN_UTC_OFFSET_HOURS <= hours <= MAX_UTC_OFFSET_HOURS:
        return format_utc_offset_label(timedelta(hours=hours))
    return AUTO_TIMEZONE_OPTION


def resolve_display_timezone(
    selected_option: str,
    browser_timezone: str | None = None,
    browser_offset_minutes: int | float | None = None,
    now: datetime | None = None,
) -> tuple[tzinfo, str]:
    """Resolve selected sidebar timezone option into (tzinfo, display_label)."""
    if selected_option != AUTO_TIMEZONE_OPTION:
        tz_obj = _FIXED_TIMEZONE_MAP.get(selected_option)
        if tz_obj is None:
            raise ValueError(f"Unsupported timezone option: {selected_option!r}")
        return tz_obj, selected_option

    if isinstance(browser_timezone, str):
        tz_name = browser_timezone.strip()
        if tz_name and tz_name in _AVAILABLE_TIMEZONES:
            try:
                zone = ZoneInfo(tz_name)
                ref_dt = (now or datetime.now(timezone.utc)).astimezone(zone)
                offset = ref_dt.utcoffset() or timedelta(0)
                return zone, f"{format_utc_offset_label(offset)} ({tz_name})"
            except (ZoneInfoNotFoundError, KeyError, ValueError, OSError):
                pass

    if (
        isinstance(browser_offset_minutes, (int, float))
        and not isinstance(browser_offset_minutes, bool)
        and math.isfinite(browser_offset_minutes)
    ):
        # Browser getTimezoneOffset() uses inverted sign (e.g. -480 for UTC+8).
        offset_minutes = -round(browser_offset_minutes)
        if MIN_UTC_OFFSET_HOURS * 60 <= offset_minutes <= MAX_UTC_OFFSET_HOURS * 60:
            offset = timedelta(minutes=offset_minutes)
            return timezone(offset), format_utc_offset_label(offset)

    return timezone.utc, "UTC"


def format_logs_timestamps(
    logs_df: pd.DataFrame,
    display_tz: tzinfo = timezone.utc,
) -> pd.DataFrame:
    """Return a copy of logs_df with ISO-8601 timestamps converted to display_tz."""
    if logs_df.empty or "timestamp" not in logs_df.columns:
        return logs_df.copy()
    formatted = logs_df.copy()
    parsed = pd.to_datetime(formatted["timestamp"], format="ISO8601", utc=True)
    converted = parsed.dt.tz_convert(display_tz)
    formatted["timestamp"] = converted.map(
        lambda ts: "" if pd.isna(ts) else ts.isoformat(timespec="seconds")
    )
    return formatted


def compute_trend_df(
    logs_df: pd.DataFrame,
    freq: str = "min",
    display_tz: tzinfo = timezone.utc,
) -> pd.DataFrame:
    """Aggregate total and suspicious request counts by time bucket in display_tz."""
    if freq not in {"min", "h", "D"}:
        raise ValueError(f"Unsupported trend frequency: {freq!r}")
    if logs_df.empty:
        return pd.DataFrame(columns=["total_requests", "suspicious_requests"])
    work = logs_df.copy()
    dt_series = pd.to_datetime(work["timestamp"], format="ISO8601", utc=True)
    # Strip tzinfo after converting to display_tz so floor() avoids DST ambiguity
    # and charts plot wall-clock hours in the selected timezone.
    work["bucket"] = dt_series.dt.tz_convert(display_tz).dt.tz_localize(None).dt.floor(freq)
    return (
        work.groupby("bucket")
        .agg(
            total_requests=("id", "count"),
            suspicious_requests=("is_suspicious", "sum"),
        )
        .sort_index()
    )


def resolve_time_window(
    preset: str,
    custom_start: date | None = None,
    custom_end: date | None = None,
    now: datetime | None = None,
    display_tz: tzinfo = timezone.utc,
) -> tuple[datetime | None, datetime | None]:
    """Convert a dashboard time-range preset into UTC (start_time, end_time) bounds."""
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    else:
        ref_now = ref_now.astimezone(timezone.utc)

    if preset == "最近 1 小時":
        return ref_now - timedelta(hours=1), ref_now
    if preset == "最近 24 小時":
        return ref_now - timedelta(hours=24), ref_now
    if preset == "最近 7 天":
        return ref_now - timedelta(days=7), ref_now
    if preset == "最近 30 天":
        return ref_now - timedelta(days=30), ref_now
    if preset == "全部資料":
        return None, None
    if preset == "自訂區間":
        local_today = ref_now.astimezone(display_tz).date()
        start_d = custom_start or local_today
        end_d = custom_end or local_today
        if start_d > end_d:
            raise ValueError("開始日期不能晚於結束日期")
        start_dt = datetime(
            start_d.year, start_d.month, start_d.day, 0, 0, 0, tzinfo=display_tz
        ).astimezone(timezone.utc)
        end_dt = datetime(
            end_d.year, end_d.month, end_d.day, 23, 59, 59, 999999, tzinfo=display_tz
        ).astimezone(timezone.utc)
        return start_dt, end_dt
    raise ValueError(f"Unsupported time range preset: {preset!r}")


def resolve_trend_freq(
    granularity: str,
    preset: str,
    start_time: datetime | None,
    end_time: datetime | None,
) -> str:
    """Resolve pandas floor frequency from user granularity or time-range preset."""
    mapping = {"每分鐘": "min", "每小時": "h", "每天": "D"}
    if granularity in mapping:
        return mapping[granularity]
    if granularity != "自動":
        raise ValueError(f"Unsupported trend granularity: {granularity!r}")
    if preset in {"最近 1 小時", "最近 24 小時"}:
        return "min"
    if preset == "最近 7 天":
        return "h"
    if preset in {"最近 30 天", "全部資料"}:
        return "D"
    if start_time is not None and end_time is not None:
        span = end_time - start_time
        if span <= timedelta(days=2):
            return "min"
        if span <= timedelta(days=14):
            return "h"
    return "D"


def compute_top_ips_df(logs_df: pd.DataFrame, top_n: int = 10) -> pd.DataFrame:
    """Aggregate total and suspicious request counts by client IP."""
    if logs_df.empty:
        return pd.DataFrame(columns=["total_requests", "suspicious_requests"])
    grouped = (
        logs_df.groupby("client_ip")
        .agg(
            total_requests=("id", "count"),
            suspicious_requests=("is_suspicious", "sum"),
        )
        .sort_values(by=["suspicious_requests", "total_requests"], ascending=[False, False])
        .head(top_n)
    )
    return grouped


def extract_available_labels(logs_df: pd.DataFrame) -> list[str]:
    """Return sorted distinct attack labels present in logs_df."""
    if logs_df.empty or "labels" not in logs_df.columns:
        return []
    labels: set[str] = set()
    for raw in logs_df["labels"].dropna():
        for token in str(raw).split(","):
            cleaned = token.strip()
            if cleaned:
                labels.add(cleaned)
    return sorted(labels)


def filter_logs_df(
    logs_df: pd.DataFrame,
    status_filter: str = "全部請求",
    label_filter: str = "全部類型",
    search_query: str = "",
) -> pd.DataFrame:
    """Filter request logs by suspicious status, exact attack label, and keyword."""
    if logs_df.empty:
        return logs_df.copy()

    filtered = logs_df.copy()
    if status_filter == "僅可疑請求":
        filtered = filtered[filtered["is_suspicious"]]
    elif status_filter == "僅正常請求":
        filtered = filtered[~filtered["is_suspicious"]]

    if label_filter != "全部類型":
        target = label_filter.strip()
        filtered = filtered[
            filtered["labels"].fillna("").map(
                lambda s: target in {tok.strip() for tok in str(s).split(",") if tok.strip()}
            )
        ]

    keyword = search_query.strip().lower()
    if keyword:
        searchable_cols = [
            col
            for col in ("client_ip", "path", "query_params", "headers", "body", "labels")
            if col in filtered.columns
        ]
        mask = pd.Series(False, index=filtered.index)
        for col in searchable_cols:
            mask = mask | filtered[col].fillna("").astype(str).str.lower().str.contains(
                keyword, regex=False
            )
        filtered = filtered[mask]

    return filtered


def _format_db_label(path: Path) -> str:
    """Format a DB path concisely relative to project root when possible."""
    try:
        return str(path.resolve().relative_to(_PROJECT_ROOT.resolve()))
    except ValueError:
        return str(path)


def list_allowed_databases(
    data_dir: Path = DEFAULT_DATA_DIR,
    configured_db: str | None = None,
) -> list[Path]:
    """Return allowlisted SQLite database paths from configured_db and data_dir.

    Only regular database files resolving inside data_dir (no symlink escapes)
    plus the operator-configured HONEYPOT_DB path are permitted.
    """
    candidates: list[Path] = []
    seen_resolved: set[Path] = set()

    env_db = (configured_db or "").strip()
    primary = Path(env_db) if env_db else (data_dir / "honeypot.db")
    if not primary.is_absolute():
        primary = _PROJECT_ROOT / primary
    primary_resolved = primary.resolve()
    candidates.append(primary)
    seen_resolved.add(primary_resolved)

    if data_dir.exists() and data_dir.is_dir():
        data_dir_resolved = data_dir.resolve()
        for entry in sorted(data_dir.iterdir()):
            if entry.suffix.lower() not in ALLOWED_DB_SUFFIXES:
                continue
            try:
                resolved = entry.resolve()
            except OSError:
                continue
            # Block symlinks inside data_dir that escape to arbitrary host paths.
            if not resolved.is_relative_to(data_dir_resolved):
                continue
            if not resolved.is_file():
                continue
            if resolved not in seen_resolved:
                candidates.append(entry)
                seen_resolved.add(resolved)

    return candidates


def resolve_selected_db(selected_label: str, allowed_paths: list[Path]) -> Path:
    """Resolve a user-selected label back to an allowlisted Path."""
    mapping = {_format_db_label(p): p for p in allowed_paths}
    if selected_label not in mapping:
        raise ValueError(f"Database selection is not in the allowlist: {selected_label!r}")
    return mapping[selected_label]


def main() -> None:
    """Render the Streamlit honeypot intelligence dashboard."""
    st.set_page_config(
        page_title="YAML API Honeypot Dashboard",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="collapsed",
    )

    st.title("🛡️ YAML-Driven API Honeypot — 情資儀表板")

    configured_db = os.environ.get("HONEYPOT_DB", "data/honeypot.db")
    allowed_dbs = list_allowed_databases(
        data_dir=DEFAULT_DATA_DIR,
        configured_db=configured_db,
    )
    db_labels = [_format_db_label(p) for p in allowed_dbs]

    now_utc = datetime.now(timezone.utc)

    with st.sidebar:
        st.header("設定")
        selected_label = st.selectbox(
            "選擇資料庫（僅限 data/ 與系統設定）",
            options=db_labels,
        )
        initial_tz_option = parse_timezone_query_param(
            st.query_params.get(TIMEZONE_QUERY_PARAM)
        )
        st.session_state.setdefault("display_timezone", initial_tz_option)
        selected_tz_option = st.selectbox(
            "顯示時區",
            options=TIMEZONE_OPTIONS,
            key="display_timezone",
        )
        if selected_tz_option == AUTO_TIMEZONE_OPTION:
            if TIMEZONE_QUERY_PARAM in st.query_params:
                st.query_params.pop(TIMEZONE_QUERY_PARAM, None)
        elif st.query_params.get(TIMEZONE_QUERY_PARAM) != selected_tz_option:
            st.query_params[TIMEZONE_QUERY_PARAM] = selected_tz_option

        display_tz, tz_label = resolve_display_timezone(
            selected_tz_option,
            browser_timezone=st.context.timezone,
            browser_offset_minutes=st.context.timezone_offset,
            now=now_utc,
        )
        st.caption(f"目前套用時區：{tz_label}")
        if st.button("重新整理資料"):
            st.rerun()

    db_path = resolve_selected_db(selected_label, allowed_dbs)
    if not db_path.exists():
        st.warning(f"找不到資料庫檔案：`{selected_label}`。請先啟動蜜罐伺服器並發送測試請求。")
        st.stop()
    if not db_path.is_file():
        st.error(f"所選路徑不是有效的資料庫檔案：`{selected_label}`。")
        st.stop()

    now_display = now_utc.astimezone(display_tz)
    t_col1, t_col2 = st.columns([2, 1])
    with t_col1:
        time_preset = st.selectbox(
            "時間區間",
            options=TIME_RANGE_PRESETS,
            index=DEFAULT_TIME_RANGE_INDEX,
        )
    with t_col2:
        trend_granularity = st.selectbox(
            "趨勢圖粒度",
            options=TREND_GRANULARITY_OPTIONS,
        )

    custom_start: date | None = None
    custom_end: date | None = None
    if time_preset == "自訂區間":
        d_col1, d_col2 = st.columns(2)
        with d_col1:
            custom_start = st.date_input(
                f"開始日期 ({tz_label})",
                value=now_display.date() - timedelta(days=7),
            )
        with d_col2:
            custom_end = st.date_input(
                f"結束日期 ({tz_label})",
                value=now_display.date(),
            )

    try:
        start_time, end_time = resolve_time_window(
            preset=time_preset,
            custom_start=custom_start,
            custom_end=custom_end,
            now=now_utc,
            display_tz=display_tz,
        )
    except ValueError as exc:
        st.warning(f"{exc}，請調整自訂時間區間。")
        st.stop()

    trend_freq = resolve_trend_freq(trend_granularity, time_preset, start_time, end_time)

    try:
        config = load_config(os.environ.get("HONEYPOT_CONFIG", _PROJECT_ROOT / "config/endpoints.yaml"))
    except (OSError, ValueError, YAMLError) as exc:
        st.error(f"無法讀取客戶設定：{exc}")
        st.stop()
    profile = config.customer_profile
    guidance = profile_guidance(profile)
    labels = tuple(guidance) if profile else None
    if profile:
        st.caption(f"客戶輪廓：{profile.industry} · {', '.join(profile.technology_stack)}。可疑統計僅計入相關告警。")
    try:
        store = RequestStore(db_path)
        summary = store.get_detection_summary(start_time=start_time, end_time=end_time, relevant_labels=labels)
        endpoint_stats = store.get_endpoint_stats(start_time=start_time, end_time=end_time, relevant_labels=labels)
        logs = store.fetch_logs(
            limit=DEFAULT_LOG_LIMIT,
            relevant_labels=labels,
            start_time=start_time,
            end_time=end_time,
        )
    except sqlite3.Error as exc:
        st.error(f"讀取 SQLite 資料庫失敗：{exc}")
        st.stop()

    if start_time is not None and end_time is not None:
        start_display = start_time.astimezone(display_tz)
        end_display = end_time.astimezone(display_tz)
        range_caption = (
            f"查詢範圍：{start_display.strftime('%Y-%m-%d %H:%M')} {tz_label} ～ "
            f"{end_display.strftime('%Y-%m-%d %H:%M')} {tz_label}"
        )
    else:
        range_caption = f"查詢範圍：全部歷史資料（顯示時區：{tz_label}）"
    if len(logs) == DEFAULT_LOG_LIMIT:
        range_caption += f"（明細與趨勢最多顯示最新 {DEFAULT_LOG_LIMIT} 筆）"
    st.caption(range_caption)

    logs_df = pd.DataFrame(logs) if logs else pd.DataFrame()

    total_req = summary["total_requests"]
    suspicious_req = summary["suspicious_requests"]
    suspicious_rate = (suspicious_req / total_req * 100.0) if total_req > 0 else 0.0
    unique_ips = int(logs_df["client_ip"].nunique()) if not logs_df.empty else 0

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("總請求數 (Total Requests)", total_req)
    col2.metric("可疑請求數 (Suspicious Requests)", suspicious_req)
    col3.metric("可疑比例 (Suspicious Rate)", f"{suspicious_rate:.1f}%")
    col4.metric("不重複來源 IP (Unique IPs)", unique_ips)

    st.divider()

    left_col, right_col = st.columns(2)

    with left_col:
        st.subheader("攻擊分類統計 (Attack Categories)")
        by_label = summary["by_label"]
        if by_label:
            label_df = pd.DataFrame(
                [{"攻擊類型": k, "偵測次數": v} for k, v in by_label.items()]
            ).set_index("攻擊類型")
            st.bar_chart(label_df)
            recommendations = sorted(by_label.keys() & guidance.keys(), key=guidance.__getitem__)
            if recommendations:
                st.markdown("#### 處置建議")
                for label in recommendations:
                    st.text(f"{label} · {guidance[label]}")
            for label in by_label:
                if label in ATTACK_CONTEXT:
                    st.caption(f"{label} · {ATTACK_CONTEXT[label]}")
        else:
            st.info("目前尚無偵測到的攻擊紀錄。")

    with right_col:
        st.subheader("熱門探測路徑 (Top Targeted Endpoints)")
        if endpoint_stats:
            ep_df = pd.DataFrame(endpoint_stats)
            ep_df["endpoint"] = ep_df["method"] + " " + ep_df["path"]
            st.bar_chart(ep_df.set_index("endpoint")[["total_requests", "suspicious_requests"]])
        else:
            st.info("目前尚無端點統計資料。")

    trend_col, ip_col = st.columns(2)

    with trend_col:
        st.subheader(f"請求時間趨勢 (Request Trend, {tz_label})")
        if not logs_df.empty:
            st.line_chart(
                compute_trend_df(logs_df, freq=trend_freq, display_tz=display_tz)
            )
        else:
            st.info("目前尚無時間趨勢資料。")

    with ip_col:
        st.subheader("熱門來源 IP (Top Client IPs)")
        if not logs_df.empty:
            st.bar_chart(compute_top_ips_df(logs_df))
        else:
            st.info("目前尚無來源 IP 統計資料。")

    st.divider()
    st.subheader("請求紀錄明細與 CSV 匯出")

    if not logs_df.empty:
        f_col1, f_col2, f_col3 = st.columns(3)
        with f_col1:
            filter_option = st.selectbox(
                "篩選條件",
                options=["全部請求", "僅可疑請求", "僅正常請求"],
            )
        with f_col2:
            label_options = ["全部類型", *extract_available_labels(logs_df)]
            label_option = st.selectbox("攻擊標籤篩選", options=label_options)
        with f_col3:
            search_query = st.text_input(
                "關鍵字搜尋",
                placeholder="搜尋 IP、路徑、參數、Headers 或 Body",
            )

        filtered_df = filter_logs_df(
            logs_df,
            status_filter=filter_option,
            label_filter=label_option,
            search_query=search_query,
        )
        display_df = format_logs_timestamps(filtered_df, display_tz=display_tz)
        st.caption(f"顯示 {len(display_df)} / {len(logs_df)} 筆紀錄（時區：{tz_label}）")

        st.dataframe(display_df[DISPLAY_COLUMNS], width="stretch", hide_index=True)

        csv_bytes = prepare_csv_bytes(display_df, DISPLAY_COLUMNS)
        st.download_button(
            label="下載 CSV 摘要",
            data=csv_bytes,
            file_name="honeypot_logs.csv",
            mime="text/csv",
        )
        st.subheader("來源 IP 情資與分享")
        if st.toggle("分析目前篩選範圍的公開 IP"):
            now = datetime.now(timezone.utc)
            sources, warnings = enrich_sources(filtered_df.to_dict("records"), DEFAULT_DATA_DIR, now)
            for message in warnings:
                st.warning(message)
            if sources:
                st.dataframe(pd.DataFrame([{
                    "來源 IP": row["ip"], "國家代碼": row["country"] or "未知",
                    "ASN": f"AS{row['asn']}" if row["asn"] else "未知",
                    "Feodo Tracker": {True: "已列名", False: "未列名", None: "未知"}[row["listed"]],
                    "請求數": row["count"], "可疑請求數": row["suspicious"],
                } for row in sources]), hide_index=True, width="stretch")
                blocklist, bundle = export_intelligence(sources, now)
                st.caption("防火牆清單只含 Feodo 已列名的來源。STIX 也包含本機標記可疑的來源觀測。")
                st.download_button("下載防火牆 IP 清單", blocklist, "blocklist.txt", "text/plain",
                                   disabled=not blocklist)
                st.download_button("下載 STIX 2.1", bundle, "intelligence.json", "application/json",
                                   disabled=not any(row["listed"] or row["suspicious"] for row in sources))
            else:
                st.info("目前篩選範圍沒有可分享的公開 IP。")
    else:
        st.info("尚無請求紀錄可顯示或匯出。")


if __name__ == "__main__":
    main()
