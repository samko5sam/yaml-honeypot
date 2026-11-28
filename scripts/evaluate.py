"""Automated evaluation script for detection rate (TPR) and false positive rate (FPR) (Person 3)."""

from __future__ import annotations

import argparse
import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from honeypot.server import create_app
from honeypot.storage import RequestStore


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


def evaluate_dataset(
    dataset_path: str | Path = "scripts/labeled_requests.json",
    config_path: str | Path = "config/endpoints.yaml",
    db_path: str | Path | None = None,
) -> EvaluationReport:
    """Send labeled requests through the honeypot and compute TPR / FPR."""
    cases = json.loads(Path(dataset_path).read_text(encoding="utf-8"))

    if db_path is None:
        tmp_dir = tempfile.TemporaryDirectory()
        target_db = Path(tmp_dir.name) / "eval.db"
    else:
        tmp_dir = None
        target_db = Path(db_path)

    try:
        app = create_app(config_path=config_path, db_path=target_db)
        client = TestClient(app)

        for case in cases:
            headers = {"X-Forwarded-For": case.get("client_ip", "127.0.0.1")}
            client.request(
                method=case["method"],
                url=case["path"],
                params=case.get("params"),
                json=case.get("json"),
                headers=headers,
            )

        store = RequestStore(target_db)
        logs = list(reversed(store.fetch_logs()))

        tp = fn = fp = tn = 0
        missed_cases: list[dict[str, Any]] = []
        false_alarm_cases: list[dict[str, Any]] = []
        cat_totals: dict[str, int] = {}
        cat_hits: dict[str, int] = {}

        for case, log in zip(cases, logs):
            expected = case["expected_label"]
            actual_labels = set(log["labels"].split(",")) if log["labels"] else set()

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
        tpr = (tp / positives) if positives else 0.0
        fpr = (fp / negatives) if negatives else 0.0
        per_cat = {
            cat: (cat_hits.get(cat, 0) / total) for cat, total in cat_totals.items()
        }

        return EvaluationReport(
            total_sent=len(cases),
            total_logged=len(logs),
            true_positives=tp,
            false_negatives=fn,
            false_positives=fp,
            true_negatives=tn,
            detection_rate=tpr,
            false_positive_rate=fpr,
            missed_cases=missed_cases,
            false_alarm_cases=false_alarm_cases,
            per_category_recall=per_cat,
        )
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate honeypot detection performance.")
    parser.add_argument("--dataset", default="scripts/labeled_requests.json")
    parser.add_argument("--config", default="config/endpoints.yaml")
    parser.add_argument("--db", default=None, help="Optional SQLite DB path to persist eval logs.")
    args = parser.parse_args()

    report = evaluate_dataset(
        dataset_path=args.dataset,
        config_path=args.config,
        db_path=args.db,
    )
    print(f"Sent: {report.total_sent} | Logged: {report.total_logged}")
    print(
        f"TP={report.true_positives}, FN={report.false_negatives}, "
        f"FP={report.false_positives}, TN={report.true_negatives}"
    )
    print(f"Detection Rate (TPR): {report.detection_rate * 100:.2f}%")
    print(f"False Positive Rate (FPR): {report.false_positive_rate * 100:.2f}%")
    print("Per-category Recall:")
    for cat, recall in report.per_category_recall.items():
        print(f"  - {cat}: {recall * 100:.2f}%")
    if report.missed_cases:
        print("Missed cases (FN):", report.missed_cases)
    if report.false_alarm_cases:
        print("False alarms (FP):", report.false_alarm_cases)


if __name__ == "__main__":
    main()
