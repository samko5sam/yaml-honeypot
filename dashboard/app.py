"""Streamlit dashboard for viewing honeypot intelligence and exporting CSV (Person 3)."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from honeypot.storage import RequestStore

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


def main() -> None:
    """Render the Streamlit honeypot intelligence dashboard."""
    st.set_page_config(
        page_title="YAML API Honeypot Dashboard",
        page_icon="🛡️",
        layout="wide",
    )

    st.title("🛡️ YAML-Driven API Honeypot — 情資儀表板")

    default_db = os.environ.get("HONEYPOT_DB", "data/honeypot.db")
    with st.sidebar:
        st.header("設定")
        db_path = st.text_input("SQLite 資料庫路徑", value=default_db)
        if st.button("重新整理資料"):
            st.rerun()

    if not Path(db_path).exists():
        st.warning(f"找不到資料庫檔案：`{db_path}`。請先啟動蜜罐伺服器並發送測試請求。")
        st.stop()

    try:
        store = RequestStore(db_path)
        summary = store.get_detection_summary()
        endpoint_stats = store.get_endpoint_stats()
        logs = store.fetch_logs()
    except sqlite3.Error as exc:
        st.error(f"讀取 SQLite 資料庫失敗：{exc}")
        st.stop()

    total_req = summary["total_requests"]
    suspicious_req = summary["suspicious_requests"]
    suspicious_rate = (suspicious_req / total_req * 100.0) if total_req > 0 else 0.0

    col1, col2, col3 = st.columns(3)
    col1.metric("總請求數 (Total Requests)", total_req)
    col2.metric("可疑請求數 (Suspicious Requests)", suspicious_req)
    col3.metric("可疑比例 (Suspicious Rate)", f"{suspicious_rate:.1f}%")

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

    st.subheader("請求時間趨勢 (Request Trend)")
    if logs:
        logs_df = pd.DataFrame(logs)
        logs_df["dt"] = pd.to_datetime(logs_df["timestamp"], format="ISO8601", utc=True)
        logs_df["minute"] = logs_df["dt"].dt.floor("min")
        trend_df = (
            logs_df.groupby("minute")
            .agg(
                total_requests=("id", "count"),
                suspicious_requests=("is_suspicious", "sum"),
            )
            .sort_index()
        )
        st.line_chart(trend_df)
    else:
        logs_df = pd.DataFrame()
        st.info("目前尚無時間趨勢資料。")

    st.divider()
    st.subheader("請求紀錄明細與 CSV 匯出")

    if not logs_df.empty:
        filter_option = st.selectbox(
            "篩選條件",
            options=["全部請求", "僅可疑請求", "僅正常請求"],
        )
        filtered_df = logs_df.copy()
        if filter_option == "僅可疑請求":
            filtered_df = filtered_df[filtered_df["is_suspicious"]]
        elif filter_option == "僅正常請求":
            filtered_df = filtered_df[~filtered_df["is_suspicious"]]

        st.dataframe(filtered_df[DISPLAY_COLUMNS], width="stretch", hide_index=True)

        csv_bytes = prepare_csv_bytes(filtered_df, DISPLAY_COLUMNS)
        st.download_button(
            label="下載 CSV 摘要",
            data=csv_bytes,
            file_name="honeypot_logs.csv",
            mime="text/csv",
        )
    else:
        st.info("尚無請求紀錄可顯示或匯出。")


if __name__ == "__main__":
    main()
