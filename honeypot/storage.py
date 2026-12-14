"""SQLite persistence and analytics queries (Person 2)."""

from __future__ import annotations

import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from honeypot.detector import (
    LOGIN_THRESHOLD_RULE,
    analyze_request,
    detect_repeated_login,
    is_login_attempt,
)
from honeypot.models import DetectionConfig, DetectionResult, RequestEvent

_LOGIN_ALERT_POLICY = re.compile(r" within ([1-9][0-9]*)s \(threshold: ([1-9][0-9]*)\)\Z")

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
"""

INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_requests_timestamp ON requests(timestamp);
CREATE INDEX IF NOT EXISTS idx_requests_ip_path ON requests(client_ip, path);
CREATE INDEX IF NOT EXISTS idx_requests_ip_timestamp ON requests(client_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_detections_request_id ON detections(request_id);
CREATE INDEX IF NOT EXISTS idx_detections_label ON detections(label);
"""


def _shift_utc(reference: datetime, seconds: int) -> datetime:
    """Shift a UTC timestamp, capping the result at the supported datetime bounds."""
    try:
        return reference + timedelta(seconds=seconds)
    except OverflowError:
        boundary = datetime.min if seconds < 0 else datetime.max
        return boundary.replace(tzinfo=timezone.utc)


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
            try:
                conn.executescript(INDEX_SQL)
            except sqlite3.OperationalError as exc:
                # Archives can serve queries without newer indexes. The low byte
                # is the primary result code, including for extended read-only errors.
                if (exc.sqlite_errorcode & 0xFF) != sqlite3.SQLITE_READONLY:
                    raise

    def count_recent_logins(
        self,
        client_ip: str,
        login_path: str,
        window_seconds: int,
        now: datetime | None = None,
    ) -> int:
        """Count POST login attempts from client_ip within the sliding time window."""
        reference = self._normalize_utc(now) if now is not None else datetime.now(timezone.utc)
        with closing(self._connect()) as conn, conn:
            return self._count_login_attempts(conn, client_ip, login_path, window_seconds, reference)

    @staticmethod
    def _count_login_attempts(
        conn: sqlite3.Connection,
        client_ip: str,
        login_path: str,
        window_seconds: int,
        reference_utc: datetime,
        through_id: int | None = None,
    ) -> int:
        cutoff = _shift_utc(reference_utc, -window_seconds).isoformat()
        upper = reference_utc.isoformat()
        # Request IDs break ties between attempts with the same timestamp.
        row = conn.execute(
            """
            SELECT COUNT(*)
            FROM requests
            WHERE client_ip = ?
              AND method COLLATE NOCASE = 'POST'
              AND rtrim(path, '/') = rtrim(?, '/')
              AND timestamp BETWEEN ? AND ?
              AND (timestamp < ? OR id <= COALESCE(?, id))
            """,
            (client_ip, login_path, cutoff, upper, upper, through_id),
        ).fetchone()
        return int(row[0])

    def log_request(
        self,
        event: RequestEvent,
        detections: list[DetectionResult],
    ) -> int:
        """Persist a RequestEvent and its DetectionResults, returning request_id."""
        with closing(self._connect()) as conn, conn:
            request_id = self._insert_request(conn, event)
            self._insert_detections(conn, request_id, detections)
        return request_id

    def flag_enumeration(
        self, request_id: int, event: RequestEvent, config: DetectionConfig
    ) -> DetectionResult | None:
        """Label a source that tries many different undefined paths in a short time."""
        reference = self._normalize_utc(event.timestamp)
        cutoff = _shift_utc(reference, -config.enumeration_window_seconds)
        with closing(self._connect()) as conn, conn:
            count = conn.execute(
                """
                SELECT COUNT(DISTINCT rtrim(path, '/')) FROM requests
                WHERE client_ip = ? AND is_defined_endpoint = 0
                  AND path NOT IN ('/', '/favicon.ico', '/robots.txt')
                  AND timestamp BETWEEN ? AND ?
                """,
                (event.client_ip, cutoff.isoformat(), reference.isoformat()),
            ).fetchone()[0]
            if count < config.enumeration_threshold:
                return None
            match = DetectionResult(
                label="enumeration",
                matched_rule="many_undefined_paths",
                detail=(f"IP {event.client_ip} tried {count} undefined paths "
                        f"within {config.enumeration_window_seconds}s"),
            )
            self._insert_detections(conn, request_id, [match])
        return match

    def _insert_request(self, conn: sqlite3.Connection, event: RequestEvent) -> int:
        cursor = conn.execute(
            """
            INSERT INTO requests (
                timestamp, client_ip, method, path, query_params,
                headers, body, is_defined_endpoint, status_code
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self._normalize_utc(event.timestamp).isoformat(),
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
        return int(cursor.lastrowid)

    @staticmethod
    def _insert_detections(
        conn: sqlite3.Connection, request_id: int, detections: list[DetectionResult]
    ) -> None:
        if detections:
            conn.executemany(
                """
                INSERT INTO detections (request_id, label, matched_rule, detail)
                VALUES (?, ?, ?, ?)
                """,
                [(request_id, det.label, det.matched_rule, det.detail) for det in detections],
            )

    def _log_login_attempt(
        self, event: RequestEvent, detections: list[DetectionResult], config: DetectionConfig
    ) -> None:
        reference = self._normalize_utc(event.timestamp)
        with closing(self._connect()) as conn, conn:
            # Serialize the count and writes across every process using this database.
            conn.execute("BEGIN IMMEDIATE")
            request_id = self._insert_request(conn, event)
            attempt_count = self._count_login_attempts(
                conn,
                event.client_ip,
                config.login_path,
                config.login_window_seconds,
                reference,
                request_id,
            )
            match = detect_repeated_login(event.client_ip, attempt_count, config)
            if match is not None:
                detections.append(match)
            self._insert_detections(conn, request_id, detections)
            self._update_later_logins(conn, event.client_ip, reference, config)

    def _update_later_logins(
        self, conn: sqlite3.Connection, client_ip: str, reference: datetime, config: DetectionConfig
    ) -> None:
        # Existing alerts may use a longer window than the current configuration.
        latest = _shift_utc(reference, config.login_window_seconds)
        later = conn.execute(
            """
            SELECT r.id, r.timestamp, d.id AS detection_id, d.matched_rule, d.detail
            FROM requests r
            LEFT JOIN detections d ON d.request_id = r.id AND d.label = 'brute_force'
            WHERE r.client_ip = ?
              AND r.method COLLATE NOCASE = 'POST'
              AND rtrim(r.path, '/') = rtrim(?, '/')
              AND r.timestamp > ?
              AND (r.timestamp <= ? OR d.matched_rule = ?)
            """,
            (client_ip, config.login_path, reference.isoformat(), latest.isoformat(), LOGIN_THRESHOLD_RULE),
        ).fetchall()
        for row in later:
            timestamp = datetime.fromisoformat(row["timestamp"])
            alert_config = config
            if row["detection_id"] is not None:
                if row["matched_rule"] != LOGIN_THRESHOLD_RULE:
                    continue
                # Older databases store the rule settings in the generated alert detail.
                saved_policy = _LOGIN_ALERT_POLICY.search(row["detail"])
                if saved_policy is None:
                    continue
                window, threshold = map(int, saved_policy.groups())
                if reference < _shift_utc(timestamp, -window):
                    continue
                alert_config = config.model_copy(
                    update={"login_window_seconds": window, "login_threshold": threshold}
                )
            attempt_count = self._count_login_attempts(
                conn,
                client_ip,
                alert_config.login_path,
                alert_config.login_window_seconds,
                timestamp,
                row["id"],
            )
            match = detect_repeated_login(client_ip, attempt_count, alert_config)
            if match is None:
                continue
            if row["detection_id"] is None:
                self._insert_detections(conn, row["id"], [match])
            else:
                conn.execute(
                    "UPDATE detections SET detail = ? WHERE id = ?",
                    (match.detail, row["detection_id"]),
                )

    @staticmethod
    def _normalize_utc(dt: datetime) -> datetime:
        """Convert naive or offset datetimes into UTC."""
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    @classmethod
    def _time_bounds(
        cls,
        start_time: datetime | None,
        end_time: datetime | None,
    ) -> tuple[str, str]:
        """Return inclusive bounds for stored UTC timestamps, including open-ended ranges."""
        start_utc = (
            cls._normalize_utc(start_time)
            if start_time is not None
            else datetime.min.replace(tzinfo=timezone.utc)
        )
        end_utc = (
            cls._normalize_utc(end_time)
            if end_time is not None
            else datetime.max.replace(tzinfo=timezone.utc)
        )
        if start_utc > end_utc:
            raise ValueError("start_time must be <= end_time")
        return start_utc.isoformat(), end_utc.isoformat()

    def fetch_logs(
        self,
        limit: int | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        relevant_labels: tuple[str, ...] | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch request logs joined with aggregated detection labels."""
        if limit is not None and limit <= 0:
            raise ValueError("limit must be > 0")

        start, end = self._time_bounds(start_time, end_time)
        query = """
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
                AND (? IS NULL OR d.label IN (SELECT value FROM json_each(?)))
            WHERE r.timestamp BETWEEN ? AND ?
            GROUP BY r.id
            ORDER BY r.id DESC
            LIMIT ?
        """
        # SQLite uses a negative LIMIT for an unbounded result.
        max_rows = -1 if limit is None else limit
        labels = json.dumps(relevant_labels) if relevant_labels is not None else None
        with closing(self._connect()) as conn, conn:
            rows = conn.execute(query, (labels, labels, start, end, max_rows)).fetchall()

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
        relevant_labels: tuple[str, ...] | None = None,
    ) -> list[dict[str, Any]]:
        """Return request counts by method and path, ignoring trailing slashes."""
        bounds = self._time_bounds(start_time, end_time)
        query = """
            SELECT
                COALESCE(NULLIF(rtrim(r.path, '/'), ''), '/') AS path,
                upper(r.method) AS method,
                COUNT(DISTINCT r.id) AS total_requests,
                COUNT(DISTINCT d.request_id) AS suspicious_requests
            FROM requests r
            LEFT JOIN detections d ON d.request_id = r.id
                AND (? IS NULL OR d.label IN (SELECT value FROM json_each(?)))
            WHERE r.timestamp BETWEEN ? AND ?
            GROUP BY rtrim(r.path, '/'), upper(r.method)
            ORDER BY total_requests DESC, path ASC, method ASC
        """
        labels = json.dumps(relevant_labels) if relevant_labels is not None else None
        with closing(self._connect()) as conn, conn:
            rows = conn.execute(query, (labels, labels, *bounds)).fetchall()
        return [dict(row) for row in rows]

    def get_detection_summary(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        relevant_labels: tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        """Return overall counts and breakdown by attack label."""
        bounds = self._time_bounds(start_time, end_time)
        totals_query = """
            SELECT
                COUNT(DISTINCT r.id) AS total_requests,
                COUNT(DISTINCT d.request_id) AS suspicious_requests
            FROM requests r
            LEFT JOIN detections d ON d.request_id = r.id
                AND (? IS NULL OR d.label IN (SELECT value FROM json_each(?)))
            WHERE r.timestamp BETWEEN ? AND ?
        """
        labels_query = """
            SELECT d.label, COUNT(*) AS count
            FROM detections d
            JOIN requests r ON r.id = d.request_id
            WHERE r.timestamp BETWEEN ? AND ?
                AND (? IS NULL OR d.label IN (SELECT value FROM json_each(?)))
            GROUP BY d.label
            ORDER BY count DESC
        """
        labels = json.dumps(relevant_labels) if relevant_labels is not None else None
        with closing(self._connect()) as conn, conn:
            # Both dashboard queries must see the same committed requests.
            conn.execute("BEGIN")
            totals = conn.execute(totals_query, (labels, labels, *bounds)).fetchone()
            label_rows = conn.execute(labels_query, (*bounds, labels, labels)).fetchall()

        return {
            "total_requests": int(totals["total_requests"]) if totals else 0,
            "suspicious_requests": int(totals["suspicious_requests"]) if totals else 0,
            "by_label": {row["label"]: int(row["count"]) for row in label_rows},
        }


def process_request(
    event: RequestEvent,
    store: RequestStore,
    config: DetectionConfig | None = None,
) -> list[DetectionResult]:
    """Detect suspicious patterns on an event and persist both request and detections."""
    cfg = config or DetectionConfig()
    detections = analyze_request(event, config=cfg)
    if is_login_attempt(event, cfg):
        store._log_login_attempt(event, detections, cfg)
    else:
        request_id = store.log_request(event, detections)
        if not event.is_defined_endpoint:
            match = store.flag_enumeration(request_id, event, cfg)
            if match is not None:
                detections.append(match)
    return detections
