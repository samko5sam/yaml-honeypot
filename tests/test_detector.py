"""Tests for rule-based attack detection and SQLite storage (Person 2)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from honeypot.detector import analyze_request
from honeypot.models import DetectionConfig, RequestEvent
from honeypot.storage import RequestStore, process_request


@pytest.mark.parametrize(("value", "agent", "expected"), [
    ("%3Cscript%3E", "", {"xss": "T1190"}),
    ("<img onerror=", "", {"xss": "T1190"}),
    ("sample; whoami", "", {"command_injection": "T1190"}),
    ("https://[::1]/sample", "Nikto/2", {"ssrf": "T1190", "scanner": "T1595"}),
    ("http://169.254.1.1/", "", {"ssrf": "T1190"}),
    ("http://[broken", "", {}),
    ("https://localhost.example.org/", "Mozilla/5.0", {}),
    ("nikto", "curl/8", {}),
    ("<scripture> sample; identity", "", {}),
    ("Order accepted; id is available", "", {}),
    ("<button data-onclick=disabled>", "", {}),
    ('<a title="example onclick=demo">', "", {}),
    ('<img title="profile" onload=', "", {"xss": "T1190"}),
    ("http://localhost:invalid/", "", {}),
    ("http://localhost:99999/", "", {}),
    ("", "Example-Nuclei-Viewer/1.0", {}),
])
def test_probe_context(value, agent, expected):
    event = RequestEvent(method="GET", path="/", query_params={"input": value},
                         headers={"User-Agent": agent})
    results = analyze_request(event)
    assert {item.label: item.detail.split(":")[0] for item in results} == expected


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


def test_storage_time_range_filtering(tmp_path: Path) -> None:
    """RequestStore queries must support parameterized start_time and end_time bounds."""
    store = RequestStore(tmp_path / "timerange.db")
    t_old = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    t_mid = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    t_new = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

    process_request(
        RequestEvent(
            timestamp=t_old,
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
            timestamp=t_mid,
            client_ip="10.0.0.2",
            method="GET",
            path="/admin",
            query_params={"file": "../../etc/passwd"},
            status_code=403,
        ),
        store,
    )
    process_request(
        RequestEvent(
            timestamp=t_new,
            client_ip="10.0.0.3",
            method="GET",
            path="/users",
            status_code=200,
        ),
        store,
    )

    # All records
    assert len(store.fetch_logs()) == 3

    # Start bound only (naive datetime treated as UTC)
    mid_naive = datetime(2026, 6, 1, 0, 0, 0)
    recent_logs = store.fetch_logs(start_time=mid_naive)
    assert len(recent_logs) == 2
    assert {row["client_ip"] for row in recent_logs} == {"10.0.0.2", "10.0.0.3"}

    # Bounded window matching only t_mid
    win_start = datetime(2026, 5, 1, 0, 0, 0, tzinfo=timezone.utc)
    win_end = datetime(2026, 7, 1, 0, 0, 0, tzinfo=timezone.utc)
    summary = store.get_detection_summary(start_time=win_start, end_time=win_end)
    assert summary["total_requests"] == 1
    assert summary["suspicious_requests"] == 1
    assert summary["by_label"] == {"path_traversal": 1}

    ep_stats = store.get_endpoint_stats(start_time=win_start, end_time=win_end)
    assert len(ep_stats) == 1
    assert ep_stats[0]["path"] == "/admin"
    assert ep_stats[0]["suspicious_requests"] == 1

    # Invalid bounds / limits rejected
    with pytest.raises(ValueError, match="start_time"):
        store.fetch_logs(start_time=t_new, end_time=t_old)
    with pytest.raises(ValueError, match="limit"):
        store.fetch_logs(limit=0)
