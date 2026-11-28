"""End-to-end evaluation test using labeled dataset (Person 3)."""

import pytest

from scripts.evaluate import evaluate_dataset


def test_e2e_evaluation_metrics() -> None:
    report = evaluate_dataset()
    assert report.total_sent == report.total_logged
    assert report.detection_rate == pytest.approx(1.0)
    assert report.false_positive_rate == pytest.approx(0.0)
    assert report.missed_cases == []
    assert report.false_alarm_cases == []
