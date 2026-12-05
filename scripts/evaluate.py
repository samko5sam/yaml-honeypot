"""Automated evaluation script for detection rate (TPR) and false positive rate (FPR) (Person 3)."""

from __future__ import annotations

import argparse
import json
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from honeypot.server import create_app
from honeypot.storage import RequestStore

# Marker headers embedded in every eval request so results can be matched to
# cases and isolated per run (header names are stored lowercased).
EVAL_MARKER_HEADER = "x-eval-case"
EVAL_RUN_HEADER = "x-eval-run"
_RESERVED_EVAL_HEADERS = {EVAL_MARKER_HEADER, EVAL_RUN_HEADER, "x-forwarded-for"}


@dataclass
class EvaluationReport:
    """Summary metrics and error breakdown from running the labeled dataset."""

    total_sent: int
    total_logged: int
    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int
    detection_rate: float
    false_positive_rate: float
    missed_cases: list[dict[str, Any]]
    false_alarm_cases: list[dict[str, Any]]
    per_category_recall: dict[str, float]
    precision: float = 0.0
    f1_score: float = 0.0
    accuracy: float = 0.0
    per_category_stats: dict[str, dict[str, Any]] = field(default_factory=dict)
    unlogged_cases: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0
    requests_per_second: float = 0.0


def _validate_cases(cases: Any) -> list[dict[str, Any]]:
    """Validate labeled dataset entries have non-empty unique case names."""
    if not isinstance(cases, list):
        raise ValueError("Evaluation dataset must be a JSON list of case objects")
    seen_names: set[str] = set()
    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            raise ValueError(f"Case at index {idx} must be a JSON object")
        name = str(case.get("name", "")).strip()
        if not name:
            raise ValueError(f"Case at index {idx} is missing a non-empty 'name'")
        if name in seen_names:
            raise ValueError(f"Duplicate case name in evaluation dataset: {name!r}")
        seen_names.add(name)
    return cases


def _send_case_request(
    client: Any,
    case: dict[str, Any],
    run_id: str,
) -> None:
    """Send one labeled evaluation request via TestClient or httpx.Client."""
    headers: dict[str, str] = {}
    raw_headers = case.get("headers")
    if isinstance(raw_headers, dict):
        # Strip case-insensitive variants of reserved headers so case data
        # cannot spoof X-Forwarded-For or overwrite eval tracking markers.
        headers.update(
            {
                str(k): str(v)
                for k, v in raw_headers.items()
                if str(k).lower() not in _RESERVED_EVAL_HEADERS
            }
        )
    headers["X-Forwarded-For"] = str(case.get("client_ip", "127.0.0.1"))
    headers[EVAL_MARKER_HEADER] = str(case["name"])
    headers[EVAL_RUN_HEADER] = run_id

    request_kwargs: dict[str, Any] = {
        "method": case["method"],
        "url": case["path"],
        "params": case.get("params"),
        "headers": headers,
    }
    if "json" in case and case["json"] is not None:
        request_kwargs["json"] = case["json"]
    elif "data" in case and case["data"] is not None:
        request_kwargs["data"] = case["data"]
    elif "content" in case and case["content"] is not None:
        request_kwargs["content"] = case["content"]

    client.request(**request_kwargs)


def _score_cases(
    cases: list[dict[str, Any]],
    logs_by_case: dict[str, dict[str, Any]],
    total_logged: int,
    elapsed: float,
) -> EvaluationReport:
    """Compute confusion matrix and derived metrics from matched logs."""
    tp = fn = fp = tn = 0
    missed_cases: list[dict[str, Any]] = []
    false_alarm_cases: list[dict[str, Any]] = []
    unlogged_cases: list[str] = []
    cat_totals: dict[str, int] = {}
    cat_hits: dict[str, int] = {}

    for case in cases:
        expected = case["expected_label"]
        log = logs_by_case.get(case["name"])

        if log is None:
            unlogged_cases.append(case["name"])
            if expected != "normal":
                fn += 1
                cat_totals[expected] = cat_totals.get(expected, 0) + 1
                missed_cases.append(
                    {"name": case["name"], "expected": expected, "actual_labels": None}
                )
            continue

        actual_labels = {tok for tok in log["labels"].split(",") if tok} if log["labels"] else set()

        if expected == "normal":
            if not actual_labels:
                tn += 1
            else:
                fp += 1
                false_alarm_cases.append(
                    {"name": case["name"], "actual_labels": sorted(actual_labels)}
                )
        else:
            cat_totals[expected] = cat_totals.get(expected, 0) + 1
            if expected in actual_labels:
                tp += 1
                cat_hits[expected] = cat_hits.get(expected, 0) + 1
            else:
                fn += 1
                missed_cases.append(
                    {
                        "name": case["name"],
                        "expected": expected,
                        "actual_labels": sorted(actual_labels),
                    }
                )

    positives = tp + fn
    negatives = tn + fp
    total_evaluated = positives + negatives
    tpr = (tp / positives) if positives else 0.0
    fpr = (fp / negatives) if negatives else 0.0
    precision = (tp / (tp + fp)) if (tp + fp) else 0.0
    f1 = (2 * precision * tpr / (precision + tpr)) if (precision + tpr) else 0.0
    accuracy = ((tp + tn) / total_evaluated) if total_evaluated else 0.0

    per_cat_recall = {
        cat: (cat_hits.get(cat, 0) / total) for cat, total in cat_totals.items()
    }
    per_cat_stats = {
        cat: {
            "tp": cat_hits.get(cat, 0),
            "fn": total - cat_hits.get(cat, 0),
            "total": total,
            "recall": per_cat_recall[cat],
        }
        for cat, total in cat_totals.items()
    }
    rps = (len(cases) / elapsed) if elapsed > 0 else 0.0

    return EvaluationReport(
        total_sent=len(cases),
        total_logged=total_logged,
        true_positives=tp,
        false_negatives=fn,
        false_positives=fp,
        true_negatives=tn,
        detection_rate=tpr,
        false_positive_rate=fpr,
        missed_cases=missed_cases,
        false_alarm_cases=false_alarm_cases,
        per_category_recall=per_cat_recall,
        precision=precision,
        f1_score=f1,
        accuracy=accuracy,
        per_category_stats=per_cat_stats,
        unlogged_cases=unlogged_cases,
        duration_seconds=elapsed,
        requests_per_second=rps,
    )


def evaluate_dataset(
    dataset_path: str | Path = "scripts/labeled_requests.json",
    config_path: str | Path = "config/endpoints.yaml",
    db_path: str | Path | None = None,
    base_url: str | None = None,
) -> EvaluationReport:
    """Send labeled requests through the honeypot and compute detection metrics.

    Log matching is isolated per invocation via X-Eval-Run. Note that when
    reusing a persistent DB within login_window_seconds, stateful brute-force
    counting in the honeypot still observes prior /login POSTs from the same IP.
    """
    raw_cases = json.loads(Path(dataset_path).read_text(encoding="utf-8"))
    cases = _validate_cases(raw_cases)
    if base_url is not None:
        if db_path is None:
            raise ValueError("db_path is required when evaluating against a live base_url")
        if not Path(db_path).exists():
            raise FileNotFoundError(f"Database file not found for live evaluation: {db_path}")

    run_id = uuid.uuid4().hex
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    if db_path is None:
        tmp_dir = tempfile.TemporaryDirectory()
        target_db = Path(tmp_dir.name) / "eval.db"
    else:
        target_db = Path(db_path)

    try:
        start = time.perf_counter()
        if base_url is None:
            # trust_xff=True simulates distributed source IPs in a controlled eval run.
            app = create_app(config_path=config_path, db_path=target_db, trust_xff=True)
            client = TestClient(app)
            for case in cases:
                _send_case_request(client, case, run_id)
        else:
            import httpx

            with httpx.Client(base_url=base_url, timeout=10.0) as client:
                for case in cases:
                    _send_case_request(client, case, run_id)
        elapsed = time.perf_counter() - start

        store = RequestStore(target_db)
        all_logs = list(reversed(store.fetch_logs()))

        run_logs: list[dict[str, Any]] = []
        logs_by_case: dict[str, dict[str, Any]] = {}
        for log in all_logs:
            try:
                parsed_headers = json.loads(log["headers"])
            except (TypeError, ValueError):
                parsed_headers = {}
            logged_headers = parsed_headers if isinstance(parsed_headers, dict) else {}
            if logged_headers.get(EVAL_RUN_HEADER) != run_id:
                continue
            run_logs.append(log)
            marker = logged_headers.get(EVAL_MARKER_HEADER)
            if marker and marker not in logs_by_case:
                logs_by_case[marker] = log

        return _score_cases(
            cases=cases,
            logs_by_case=logs_by_case,
            total_logged=len(run_logs),
            elapsed=elapsed,
        )
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()


def report_to_dict(report: EvaluationReport) -> dict[str, Any]:
    """Convert an EvaluationReport to a JSON-serializable dictionary."""
    return asdict(report)


def format_markdown_report(
    report: EvaluationReport,
    dataset_path: str | Path = "scripts/labeled_requests.json",
) -> str:
    """Format an EvaluationReport as a concise Markdown summary report."""
    lines = [
        "# Honeypot Detection Evaluation Report",
        "",
        f"- Dataset: `{dataset_path}`",
        f"- Sent / Logged: `{report.total_sent}` / `{report.total_logged}`",
        f"- Duration: `{report.duration_seconds:.3f}s` (`{report.requests_per_second:.1f} req/s`)",
        "",
        "## Overall Metrics",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| True Positives (TP) | {report.true_positives} |",
        f"| False Negatives (FN) | {report.false_negatives} |",
        f"| False Positives (FP) | {report.false_positives} |",
        f"| True Negatives (TN) | {report.true_negatives} |",
        f"| Detection Rate (TPR / Recall) | {report.detection_rate * 100:.2f}% |",
        f"| False Positive Rate (FPR) | {report.false_positive_rate * 100:.2f}% |",
        f"| Precision | {report.precision * 100:.2f}% |",
        f"| F1-Score | {report.f1_score * 100:.2f}% |",
        f"| Accuracy | {report.accuracy * 100:.2f}% |",
    ]
    if report.per_category_stats:
        lines.extend(
            [
                "",
                "## Per-Category Recall",
                "",
                "| Category | Detected (TP) | Total | Recall |",
                "| :--- | ---: | ---: | ---: |",
            ]
        )
        for cat, stats in report.per_category_stats.items():
            lines.append(
                f"| `{cat}` | {stats['tp']} | {stats['total']} | {stats['recall'] * 100:.2f}% |"
            )

    if report.unlogged_cases:
        lines.extend(["", "## Unlogged Cases", ""])
        for name in report.unlogged_cases:
            lines.append(f"- `{name}`")

    if report.missed_cases:
        lines.extend(["", "## Missed Cases (False Negatives)", ""])
        for item in report.missed_cases:
            lines.append(
                f"- `{item['name']}` (expected `{item['expected']}`, actual `{item['actual_labels']}`)"
            )

    if report.false_alarm_cases:
        lines.extend(["", "## False Alarms (False Positives)", ""])
        for item in report.false_alarm_cases:
            lines.append(f"- `{item['name']}` (actual `{item['actual_labels']}`)")

    lines.append("")
    return "\n".join(lines)


def main() -> None:
    """CLI entrypoint for dataset evaluation and report export."""
    parser = argparse.ArgumentParser(description="Evaluate honeypot detection performance.")
    parser.add_argument("--dataset", default="scripts/labeled_requests.json")
    parser.add_argument("--config", default="config/endpoints.yaml")
    parser.add_argument("--db", default=None, help="Optional SQLite DB path to persist eval logs.")
    parser.add_argument(
        "--base-url",
        default=None,
        help="Optional live server base URL (requires --db pointing to the server DB).",
    )
    parser.add_argument("--report-json", default=None, help="Optional path to write JSON report.")
    parser.add_argument("--report-md", default=None, help="Optional path to write Markdown report.")
    args = parser.parse_args()

    report = evaluate_dataset(
        dataset_path=args.dataset,
        config_path=args.config,
        db_path=args.db,
        base_url=args.base_url,
    )
    print(f"Sent: {report.total_sent} | Logged: {report.total_logged}")
    print(
        f"TP={report.true_positives}, FN={report.false_negatives}, "
        f"FP={report.false_positives}, TN={report.true_negatives}"
    )
    print(f"Detection Rate (TPR): {report.detection_rate * 100:.2f}%")
    print(f"False Positive Rate (FPR): {report.false_positive_rate * 100:.2f}%")
    print(
        f"Precision: {report.precision * 100:.2f}% | "
        f"F1: {report.f1_score * 100:.2f}% | "
        f"Accuracy: {report.accuracy * 100:.2f}%"
    )
    print("Per-category Recall:")
    for cat, recall in report.per_category_recall.items():
        print(f"  - {cat}: {recall * 100:.2f}%")
    if report.unlogged_cases:
        print("Unlogged cases:", report.unlogged_cases)
    if report.missed_cases:
        print("Missed cases (FN):", report.missed_cases)
    if report.false_alarm_cases:
        print("False alarms (FP):", report.false_alarm_cases)

    if args.report_json:
        out_json = Path(args.report_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps(report_to_dict(report), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    if args.report_md:
        out_md = Path(args.report_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(
            format_markdown_report(report, dataset_path=args.dataset),
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
