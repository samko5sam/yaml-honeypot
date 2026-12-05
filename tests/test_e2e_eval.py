"""End-to-end evaluation tests using labeled dataset (Person 3)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from scripts.evaluate import (
    evaluate_dataset,
    format_markdown_report,
    format_stress_markdown_report,
    main as evaluate_main,
    report_to_dict,
    run_stress_benchmark,
)


def test_e2e_evaluation_metrics() -> None:
    report = evaluate_dataset()
    assert report.total_sent == report.total_logged
    assert report.detection_rate == pytest.approx(1.0)
    assert report.false_positive_rate == pytest.approx(0.0)
    assert report.precision == pytest.approx(1.0)
    assert report.f1_score == pytest.approx(1.0)
    assert report.accuracy == pytest.approx(1.0)
    assert report.missed_cases == []
    assert report.false_alarm_cases == []


def test_repeated_eval_runs_isolate_by_run_id(tmp_path: Path) -> None:
    """Reusing the same persistent SQLite DB across runs must isolate X-Eval-Case rows."""
    db_path = tmp_path / "persistent_eval.db"
    dataset_v1 = tmp_path / "v1.json"
    dataset_v2 = tmp_path / "v2.json"

    # Both datasets intentionally reuse the exact same case name "shared_case"
    # with opposite payloads to prove X-Eval-Run prevents stale log matching.
    dataset_v1.write_text(
        json.dumps(
            [
                {
                    "name": "shared_case",
                    "method": "GET",
                    "path": "/users",
                    "params": {"id": "1 OR 1=1"},
                    "client_ip": "10.2.0.1",
                    "expected_label": "sqli",
                }
            ]
        ),
        encoding="utf-8",
    )
    dataset_v2.write_text(
        json.dumps(
            [
                {
                    "name": "shared_case",
                    "method": "GET",
                    "path": "/users",
                    "params": {"role": "user"},
                    "client_ip": "10.2.0.2",
                    "expected_label": "normal",
                }
            ]
        ),
        encoding="utf-8",
    )

    first = evaluate_dataset(dataset_path=dataset_v1, db_path=db_path)
    second = evaluate_dataset(dataset_path=dataset_v2, db_path=db_path)

    assert first.total_sent == 1
    assert first.total_logged == 1
    assert first.true_positives == 1
    assert first.detection_rate == pytest.approx(1.0)

    assert second.total_sent == 1
    assert second.total_logged == 1
    assert second.true_negatives == 1
    assert second.false_positive_rate == pytest.approx(0.0)


def test_evaluation_handles_custom_headers_raw_body_and_errors(tmp_path: Path) -> None:
    """Verify FN/FP accounting, custom headers/content support, and report formatting."""
    dataset_path = tmp_path / "custom_cases.json"
    dataset_path.write_text(
        json.dumps(
            [
                {
                    "name": "raw_sqli_hit",
                    "method": "POST",
                    "path": "/api/raw",
                    "headers": {"Content-Type": "text/plain"},
                    "content": "query=1 OR 1=1",
                    "client_ip": "10.1.1.1",
                    "expected_label": "sqli",
                },
                {
                    "name": "missed_attack",
                    "method": "GET",
                    "path": "/users",
                    "params": {"role": "guest"},
                    "client_ip": "10.1.1.2",
                    "expected_label": "sqli",
                },
                {
                    "name": "false_alarm_normal",
                    "method": "GET",
                    "path": "/users",
                    "params": {"id": "1 OR 1=1"},
                    "client_ip": "10.1.1.3",
                    "expected_label": "normal",
                },
                {
                    "name": "true_negative_normal",
                    "method": "GET",
                    "path": "/users",
                    "client_ip": "10.1.1.4",
                    "expected_label": "normal",
                },
            ]
        ),
        encoding="utf-8",
    )

    report = evaluate_dataset(dataset_path=dataset_path)
    assert report.total_sent == 4
    assert report.total_logged == 4
    assert report.true_positives == 1
    assert report.false_negatives == 1
    assert report.false_positives == 1
    assert report.true_negatives == 1
    assert report.detection_rate == pytest.approx(0.5)
    assert report.false_positive_rate == pytest.approx(0.5)
    assert report.precision == pytest.approx(0.5)
    assert report.f1_score == pytest.approx(0.5)
    assert len(report.missed_cases) == 1
    assert report.missed_cases[0]["name"] == "missed_attack"
    assert len(report.false_alarm_cases) == 1
    assert report.false_alarm_cases[0]["name"] == "false_alarm_normal"

    md = format_markdown_report(report, dataset_path=dataset_path)
    assert "Honeypot Detection Evaluation Report" in md
    assert "missed_attack" in md
    assert "false_alarm_normal" in md

    as_dict = report_to_dict(report)
    assert as_dict["true_positives"] == 1
    assert as_dict["per_category_stats"]["sqli"]["total"] == 2


def test_evaluate_cli_exports_json_and_markdown_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CLI --report-json and --report-md flags must write valid report artifacts."""
    json_out = tmp_path / "reports" / "eval.json"
    md_out = tmp_path / "reports" / "eval.md"
    db_out = tmp_path / "eval.db"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "scripts.evaluate",
            "--db",
            str(db_out),
            "--report-json",
            str(json_out),
            "--report-md",
            str(md_out),
        ],
    )
    evaluate_main()

    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["detection_rate"] == pytest.approx(1.0)
    assert parsed["false_positive_rate"] == pytest.approx(0.0)
    assert "Honeypot Detection Evaluation Report" in md_out.read_text(encoding="utf-8")


def test_reserved_headers_cannot_be_overridden_by_case_headers(tmp_path: Path) -> None:
    """Case headers with different casing must not override X-Eval-Run/Case or XFF."""
    dataset_path = tmp_path / "header_override.json"
    dataset_path.write_text(
        json.dumps(
            [
                {
                    "name": "header_override_case",
                    "method": "GET",
                    "path": "/users",
                    "headers": {
                        "X-Eval-Run": "spoofed-run",
                        "X-Eval-Case": "spoofed-case",
                        "x-forwarded-for": "9.9.9.9",
                        "X-Custom": "kept",
                    },
                    "client_ip": "10.3.0.1",
                    "expected_label": "normal",
                }
            ]
        ),
        encoding="utf-8",
    )
    db_path = tmp_path / "override.db"
    report = evaluate_dataset(dataset_path=dataset_path, db_path=db_path)
    assert report.total_sent == 1
    assert report.total_logged == 1
    assert report.true_negatives == 1

    from honeypot.storage import RequestStore

    logs = RequestStore(db_path).fetch_logs()
    assert len(logs) == 1
    assert logs[0]["client_ip"] == "10.3.0.1"
    saved_headers = json.loads(logs[0]["headers"])
    assert saved_headers["x-eval-case"] == "header_override_case"
    assert saved_headers["x-custom"] == "kept"


def test_evaluate_dataset_validation_and_base_url_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify duplicate case validation, base_url preconditions, and httpx live path."""
    dup_path = tmp_path / "dup.json"
    dup_path.write_text(
        json.dumps(
            [
                {"name": "dup", "method": "GET", "path": "/users", "expected_label": "normal"},
                {"name": "dup", "method": "GET", "path": "/admin", "expected_label": "normal"},
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate case name"):
        evaluate_dataset(dataset_path=dup_path)

    with pytest.raises(ValueError, match="db_path is required"):
        evaluate_dataset(base_url="http://localhost:8000", db_path=None)

    with pytest.raises(FileNotFoundError, match="Database file not found"):
        evaluate_dataset(base_url="http://localhost:8000", db_path=tmp_path / "missing.db")

    # Exercise the live base_url HTTP client path backed by an in-memory ASGI app.
    from fastapi.testclient import TestClient
    from honeypot.server import create_app
    from scripts.evaluate import _load_http_client_module

    http_client = _load_http_client_module()
    live_db = tmp_path / "live.db"
    app = create_app(config_path="config/endpoints.yaml", db_path=live_db, trust_xff=True)

    def _test_client_factory(*args, **kwargs):
        return TestClient(app, base_url=kwargs.get("base_url", "http://honeypot.local"))

    monkeypatch.setattr(http_client, "Client", _test_client_factory)

    mini_dataset = tmp_path / "mini.json"
    mini_dataset.write_text(
        json.dumps(
            [
                {
                    "name": "live_normal",
                    "method": "GET",
                    "path": "/users",
                    "client_ip": "10.4.0.1",
                    "expected_label": "normal",
                },
                {
                    "name": "live_sqli",
                    "method": "GET",
                    "path": "/users",
                    "params": {"id": "1 OR 1=1"},
                    "client_ip": "10.4.0.2",
                    "expected_label": "sqli",
                },
            ]
        ),
        encoding="utf-8",
    )

    live_report = evaluate_dataset(
        dataset_path=mini_dataset,
        db_path=live_db,
        base_url="http://honeypot.local",
    )
    assert live_report.total_sent == 2
    assert live_report.total_logged == 2
    assert live_report.detection_rate == pytest.approx(1.0)
    assert live_report.false_positive_rate == pytest.approx(0.0)


def test_markdown_report_omits_category_table_when_only_normal_cases(tmp_path: Path) -> None:
    """Markdown report should not emit an empty Per-Category Recall table."""
    normal_only = tmp_path / "normal_only.json"
    normal_only.write_text(
        json.dumps(
            [
                {
                    "name": "only_normal",
                    "method": "GET",
                    "path": "/users",
                    "client_ip": "10.5.0.1",
                    "expected_label": "normal",
                }
            ]
        ),
        encoding="utf-8",
    )
    report = evaluate_dataset(dataset_path=normal_only)
    md = format_markdown_report(report, dataset_path=normal_only)
    assert "## Per-Category Recall" not in md


def test_stress_benchmark_concurrent_persistence_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent stress benchmark must log every request with zero 5xx/exceptions."""
    with pytest.raises(ValueError, match="total_requests"):
        run_stress_benchmark(total_requests=0)
    with pytest.raises(ValueError, match="concurrency"):
        run_stress_benchmark(concurrency=0)
    with pytest.raises(ValueError, match="db_path is required"):
        run_stress_benchmark(base_url="http://localhost:8000", db_path=None)

    bench_db = tmp_path / "bench.db"
    report = run_stress_benchmark(
        total_requests=40,
        concurrency=8,
        db_path=bench_db,
    )
    assert report.total_requests == 40
    assert report.total_logged == 40
    assert report.concurrency == 8
    assert report.success_count == 40
    assert report.error_count == 0
    assert report.duration_seconds > 0
    assert report.requests_per_second > 0
    assert report.max_latency_ms >= report.p95_latency_ms >= 0

    md = format_stress_markdown_report(report)
    assert "Honeypot Stress Benchmark Report" in md

    json_out = tmp_path / "bench.json"
    md_out = tmp_path / "bench.md"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "scripts.evaluate",
            "--benchmark",
            "--total-requests",
            "20",
            "--concurrency",
            "4",
            "--db",
            str(bench_db),
            "--report-json",
            str(json_out),
            "--report-md",
            str(md_out),
        ],
    )
    evaluate_main()

    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["total_requests"] == 20
    assert parsed["total_logged"] == 20
    assert parsed["error_count"] == 0
    assert "Honeypot Stress Benchmark Report" in md_out.read_text(encoding="utf-8")
