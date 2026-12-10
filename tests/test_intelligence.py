import gzip
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from honeypot.intelligence import enrich_sources, export_intelligence
from honeypot.models import RequestEvent
from honeypot.storage import RequestStore, process_request


NOW = datetime(2026, 1, 2, tzinfo=timezone.utc)


def log(ip, suspicious=False, when=NOW):
    return {"client_ip": ip, "is_suspicious": suspicious, "timestamp": when.isoformat()}


def feeds(directory, when=NOW):
    # Synthetic feed entries for local tests only.
    with gzip.open(directory / "ip2asn-combined.tsv.gz", "wt") as feed:
        feed.write("1.1.1.0\t1.1.1.255\t64512\tTW\tExample\n")
        feed.write("2606:4700::\t2606:4700::ffff\t64513\tUS\tExample\n")
    path = directory / "ipblocklist.txt"
    path.write_text("# test fixture\n1.1.1.1\n")
    os.utime(path, (when.timestamp(), when.timestamp()))


def test_enrichment_and_exports(tmp_path):
    feeds(tmp_path)
    earlier = NOW - timedelta(hours=1)
    logs = [log("::ffff:1.1.1.1"), log("1.1.1.1", when=earlier), log("2606:4700::ffff", True),
            log("8.8.8.8"), log("127.0.0.1", True), log("invalid", True), log("ff0e::1", True)]
    rows, warnings = enrich_sources(logs, tmp_path, NOW)
    assert not warnings
    assert len(rows) == 3
    assert (rows[0]["count"], rows[0]["country"], rows[0]["asn"], rows[0]["listed"]) == (2, "TW", 64512, True)
    assert rows[1]["country"] == "US" and rows[1]["listed"] is False
    blocklist, bundle = export_intelligence(rows, NOW)
    assert blocklist == "1.1.1.1\n"
    objects = json.loads(bundle)["objects"]
    assert len(objects) == 5
    ids = {item["id"] for item in objects}
    observations = [item for item in objects if item["type"] == "observed-data"]
    assert all(set(item["object_refs"]) <= ids for item in observations)
    assert observations[0]["number_observed"] == 2 and observations[0]["x_asn"] == 64512
    assert observations[0]["first_observed"] < observations[0]["last_observed"]
    indicator, = [item for item in objects if item["type"] == "indicator"]
    assert indicator["pattern"] == "[ipv4-addr:value = '1.1.1.1']"
    assert indicator["valid_until"] > indicator["valid_from"]


@pytest.mark.parametrize("mode", ["missing", "stale", "invalid", "empty"])
def test_unavailable_reputation_never_creates_indicator(tmp_path, mode):
    if mode != "missing":
        feeds(tmp_path, NOW - timedelta(days=1) if mode == "stale" else NOW)
        if mode in {"invalid", "empty"}:
            path = tmp_path / "ipblocklist.txt"
            path.write_text("1.1.1.1\ninvalid" if mode == "invalid" else "")
            os.utime(path, (NOW.timestamp(), NOW.timestamp()))
    rows, warnings = enrich_sources([log("1.1.1.1", True)], tmp_path, NOW)
    assert warnings and rows[0]["listed"] is None
    blocklist, bundle = export_intelligence(rows, NOW)
    assert not blocklist
    assert {item["type"] for item in json.loads(bundle)["objects"]} == {"ipv4-addr", "observed-data"}


def test_dashboard_intelligence_toggle(tmp_path, monkeypatch):
    feeds(tmp_path, datetime.now(timezone.utc))
    monkeypatch.setattr("honeypot.intelligence.enrich_sources",
                        lambda logs, directory, now: enrich_sources(logs, tmp_path, now))
    db = tmp_path / "intelligence.db"
    process_request(RequestEvent(method="GET", path="/", client_ip="1.1.1.1"), RequestStore(db))
    monkeypatch.setenv("HONEYPOT_DB", str(db))
    app_path = Path(__file__).resolve().parents[1] / "dashboard/app.py"
    app = AppTest.from_file(app_path, default_timeout=15).run()
    app.toggle[0].set_value(True).run()
    assert not app.exception
    assert any("來源 IP" in table.value.columns for table in app.dataframe)
    labels = {button.label for button in app.get("download_button")}
    assert {"下載防火牆 IP 清單", "下載 STIX 2.1"} <= labels


def test_invalid_timestamp_and_site_local_source(tmp_path):
    feeds(tmp_path)
    logs = [dict(log("1.1.1.1"), timestamp="invalid"), log("fec0::123"),
            dict(log("1.1.1.1"), timestamp="2026-01-02T00:00:00")]
    rows, warnings = enrich_sources(logs, tmp_path, NOW)
    assert len(warnings) == 1
    assert len(rows) == 1 and rows[0]["count"] == 1 and rows[0]["first"] == NOW


def test_export_at_reputation_expiry(tmp_path):
    feeds(tmp_path)
    rows, _ = enrich_sources([log("1.1.1.1", True)], tmp_path, NOW)
    blocklist, bundle = export_intelligence(rows, NOW + timedelta(hours=24))
    assert blocklist == ""
    assert {obj["type"] for obj in json.loads(bundle)["objects"]} == {"observed-data", "ipv4-addr"}
