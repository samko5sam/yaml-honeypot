"""SQLite persistence and analytics queries (Person 2)."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from honeypot.detector import analyze_request, is_login_attempt
from honeypot.models import DetectionConfig, DetectionResult, RequestEvent

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query_params TEXT NOT NULL,
    headers TEXT NOT NULL,
    body TEXT NOT NULL,
    is_defined_endpoint INTEGER NOT NULL,
    status_code INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL,
    label TEXT NOT NULL,
    matched_rule TEXT NOT NULL,
    detail TEXT NOT NULL,
    FOREIGN KEY (request_id) REFERENCES requests(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_requests_timestamp ON requests(timestamp);
CREATE INDEX IF NOT EXISTS idx_requests_ip_path ON requests(client_ip, path);
CREATE INDEX IF NOT EXISTS idx_detections_request_id ON detections(request_id);
CREATE INDEX IF NOT EXISTS idx_detections_label ON detections(label);
"""


class RequestStore:
    """SQLite-backed storage for honeypot requests and attack detections."""

    def __init__(self, db_path: str | Path = "data/honeypot.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.executescript(SCHEMA_SQL)

    def count_recent_logins(
        self,
        client_ip: str,
        login_path: str,
        window_seconds: int,
        now: datetime | None = None,
    ) -> int:
        """Count POST login attempts from client_ip within the sliding time window."""
        reference_time = now or datetime.now(timezone.utc)
        # Always compare in UTC so string ordering matches chronological ordering.
        reference_utc = reference_time.astimezone(timezone.utc)
        cutoff = (reference_utc - timedelta(seconds=window_seconds)).isoformat()
        normalized_path = login_path.rstrip("/") or "/"

        with closing(self._connect()) as conn, conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM requests
                WHERE client_ip = ?
                  AND method = 'POST'
                  AND rtrim(path, '/') = rtrim(?, '/')
                  AND timestamp >= ?
                """,
                (client_ip, normalized_path, cutoff),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def log_request(
        self,
        event: RequestEvent,
        detections: list[DetectionResult],
    ) -> int:
        """Persist a RequestEvent and its DetectionResults, returning request_id."""
        with closing(self._connect()) as conn, conn:
            cursor = conn.execute(
                """
                INSERT INTO requests (
                    timestamp, client_ip, method, path, query_params,
                    headers, body, is_defined_endpoint, status_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    # Normalize to UTC so time-window comparisons are consistent.
                    event.timestamp.astimezone(timezone.utc).isoformat(),
                    event.client_ip,
                    event.method,
                    event.path,
                    json.dumps(event.query_params, ensure_ascii=False),
                    json.dumps(event.headers, ensure_ascii=False),
                    event.body,
                    int(event.is_defined_endpoint),
                    event.status_code,
                ),
            )
            request_id = int(cursor.lastrowid)
            if detections:
                conn.executemany(
                    """
                    INSERT INTO detections (request_id, label, matched_rule, detail)
                    VALUES (?, ?, ?, ?)
                    """,
                    [
                        (request_id, det.label, det.matched_rule, det.detail)
                        for det in detections
                    ],
                )
        return request_id

    @staticmethod
    def _normalize_utc(dt: datetime) -> datetime:
        """Convert naive or offset datetimes into UTC."""
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    @classmethod
    def _build_time_filter(
        cls,
        start_time: datetime | None,
        end_time: datetime | None,
    ) -> tuple[str, list[str]]:
        """Build a parameterized WHERE clause for r.timestamp bounds."""
        start_utc = cls._normalize_utc(start_time) if start_time is not None else None
        end_utc = cls._normalize_utc(end_time) if end_time is not None else None
        if start_utc is not None and end_utc is not None and start_utc > end_utc:
            raise ValueError("start_time must be <= end_time")

        clauses: list[str] = []
        params: list[str] = []
        if start_utc is not None:
            clauses.append("r.timestamp >= ?")
            params.append(start_utc.isoformat())
        if end_utc is not None:
            clauses.append("r.timestamp <= ?")
            params.append(end_utc.isoformat())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, params

    def fetch_logs(
        self,
        limit: int | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch request logs joined with aggregated detection labels."""
        if limit is not None and limit <= 0:
            raise ValueError("limit must be > 0")

        where_sql, time_params = self._build_time_filter(start_time, end_time)
        query = f"""
            SELECT
                r.id,
                r.timestamp,
                r.client_ip,
                r.method,
                r.path,
                r.query_params,
                r.headers,
                r.body,
                r.is_defined_endpoint,
                r.status_code,
                COALESCE(GROUP_CONCAT(d.label, ','), '') AS labels,
                CASE WHEN COUNT(d.id) > 0 THEN 1 ELSE 0 END AS is_suspicious
            FROM requests r
            LEFT JOIN detections d ON d.request_id = r.id
            {where_sql}
            GROUP BY r.id
            ORDER BY r.id DESC
        """
        params: list[Any] = list(time_params)
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)

        with closing(self._connect()) as conn, conn:
            rows = conn.execute(query, tuple(params)).fetchall()

        return [
            {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "client_ip": row["client_ip"],
                "method": row["method"],
                "path": row["path"],
                "query_params": row["query_params"],
                "headers": row["headers"],
                "body": row["body"],
                "is_defined_endpoint": bool(row["is_defined_endpoint"]),
                "status_code": row["status_code"],
                "labels": row["labels"],
                "is_suspicious": bool(row["is_suspicious"]),
            }
            for row in rows
        ]

    def get_endpoint_stats(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Return request counts and suspicious counts grouped by path and method."""
        where_sql, params = self._build_time_filter(start_time, end_time)
        query = f"""
            SELECT
                r.path,
                r.method,
                COUNT(DISTINCT r.id) AS total_requests,
                COUNT(DISTINCT d.request_id) AS suspicious_requests
            FROM requests r
            LEFT JOIN detections d ON d.request_id = r.id
            {where_sql}
            GROUP BY r.path, r.method
            ORDER BY total_requests DESC, r.path ASC
        """
        with closing(self._connect()) as conn, conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        return [dict(row) for row in rows]

    def get_detection_summary(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> dict[str, Any]:
        """Return overall counts and breakdown by attack label."""
        where_sql, params = self._build_time_filter(start_time, end_time)
        totals_query = f"""
            SELECT
                COUNT(DISTINCT r.id) AS total_requests,
                COUNT(DISTINCT d.request_id) AS suspicious_requests
            FROM requests r
            LEFT JOIN detections d ON d.request_id = r.id
            {where_sql}
        """
        labels_query = f"""
            SELECT d.label, COUNT(*) AS count
            FROM detections d
            JOIN requests r ON r.id = d.request_id
            {where_sql}
            GROUP BY d.label
            ORDER BY count DESC
        """
        with closing(self._connect()) as conn, conn:
            totals = conn.execute(totals_query, tuple(params)).fetchone()
            label_rows = conn.execute(labels_query, tuple(params)).fetchall()

        return {
            "total_requests": int(totals["total_requests"]) if totals else 0,
            "suspicious_requests": int(totals["suspicious_requests"]) if totals else 0,
            "by_label": {row["label"]: int(row["count"]) for row in label_rows},
        }


# Serializes count-then-insert so concurrent requests cannot both observe the
# same login count (brute-force detection stays correct under to_thread).
_LOG_LOCK = threading.Lock()


def process_request(
    event: RequestEvent,
    store: RequestStore,
    config: DetectionConfig | None = None,
) -> list[DetectionResult]:
    """Detect suspicious patterns on an event and persist both request and detections."""
    cfg = config or DetectionConfig()
    with _LOG_LOCK:
        recent_logins = 0
        if is_login_attempt(event, cfg):
            recent_logins = store.count_recent_logins(
                client_ip=event.client_ip,
                login_path=cfg.login_path,
                window_seconds=cfg.login_window_seconds,
                now=event.timestamp,
            )

        detections = analyze_request(event, recent_login_count=recent_logins, config=cfg)
        store.log_request(event, detections)
    return detections
