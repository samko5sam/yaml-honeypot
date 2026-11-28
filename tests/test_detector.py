"""Tests for rule-based attack detection and SQLite storage (Person 2)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from honeypot.detector import analyze_request
from honeypot.models import DetectionConfig, RequestEvent
from honeypot.storage import RequestStore, process_request


def test_detect_sqli_and_normal() -> None:
    sqli_event = RequestEvent(
        method="GET",
        path="/users",
        query_params={"id": "1 OR 1=1"},
        client_ip="10.0.0.1",
    )
    results = analyze_request(sqli_event)
    assert any(r.label == "sqli" for r in results)

    normal_event = RequestEvent(
        method="GET",
        path="/users",
        query_params={"role": "user"},
        client_ip="10.0.0.1",
    )
    assert analyze_request(normal_event) == []


def test_detect_path_traversal_raw_and_encoded() -> None:
    raw_event = RequestEvent(
        method="GET",
        path="/admin",
        query_params={"file": "../../etc/passwd"},
        client_ip="10.0.0.2",
    )
    assert any(r.label == "path_traversal" for r in analyze_request(raw_event))

    encoded_event = RequestEvent(
        method="GET",
        path="/files/..%2f..%2fetc%2fpasswd",
        client_ip="10.0.0.2",
    )
    assert any(r.label == "path_traversal" for r in analyze_request(encoded_event))


def test_brute_force_threshold_and_window(tmp_path: Path) -> None:
    store = RequestStore(tmp_path / "bf.db")
    cfg = DetectionConfig(login_path="/login", login_threshold=3, login_window_seconds=60)
    base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    for i in range(3):
        ev = RequestEvent(
            timestamp=base_time + timedelta(seconds=i),
            client_ip="10.0.0.50",
            method="POST",
            path="/login",
            body='{"username": "admin"}',
            is_defined_endpoint=True,
            status_code=401,
        )
        assert process_request(ev, store, cfg) == []

    # 4th attempt exceeds threshold of 3
    fourth = RequestEvent(
        timestamp=base_time + timedelta(seconds=10),
        client_ip="10.0.0.50",
        method="POST",
        path="/login",
        body='{"username": "admin"}',
        is_defined_endpoint=True,
        status_code=401,
    )
    detections = process_request(fourth, store, cfg)
    assert [d.label for d in detections] == ["brute_force"]

    summary = store.get_detection_summary()
    assert summary["total_requests"] == 4
    assert summary["suspicious_requests"] == 1
    assert summary["by_label"]["brute_force"] == 1
