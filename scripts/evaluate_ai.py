"""Compare rules only against rules plus Claude on a labeled dataset.

Usage: python -m scripts.evaluate_ai path/to/holdout.json
Same format as labeled_requests.json; any expected_label other than "normal"
counts as an attack. Each case is judged alone (no brute-force counting).
"""

import json
import sys
from pathlib import Path

import anthropic

from honeypot.ai_review import build_payload, classify
from honeypot.detector import analyze_request
from honeypot.models import RequestEvent


def main() -> None:
    cases = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    client = anthropic.Anthropic()
    totals = {True: 0, False: 0}
    flagged = {"rules": {True: 0, False: 0}, "rules+AI": {True: 0, False: 0}}
    for case in cases:
        attack = case["expected_label"] != "normal"
        headers = {k.lower(): v for k, v in case.get("headers", {}).items()}
        body = json.dumps(case["json"]) if case.get("json") is not None else (
            case.get("data") or case.get("content") or "")
        if not isinstance(body, str):
            body = json.dumps(body)
        params = case.get("params") or {}
        event = RequestEvent(method=case["method"], path=case["path"], headers=headers,
                             query_params=params, body=body)
        by_rules = bool(analyze_request(event))
        combined = by_rules or classify(
            client, build_payload(event.method, event.path, params, headers, body))["suspicious"]
        totals[attack] += 1
        flagged["rules"][attack] += by_rules
        flagged["rules+AI"][attack] += combined
        if combined != attack:
            print("wrong:", case["name"])
    for name, hits in flagged.items():
        print(f"{name:9} detected {hits[True]}/{totals[True]} attacks, "
              f"false positives {hits[False]}/{totals[False]} normal")


if __name__ == "__main__":
    main()
