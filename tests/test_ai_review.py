import json
from types import SimpleNamespace

from honeypot.ai_review import AI_LABEL, build_payload, review_pending
from honeypot.intelligence import enrich_sources
from honeypot.models import RequestEvent
from honeypot.storage import RequestStore


class FakeClient:
    def __init__(self, text, stop_reason="end_turn"):
        self.calls = 0
        self.reply = SimpleNamespace(
            stop_reason=stop_reason, content=[SimpleNamespace(type="text", text=text)])
        self.messages = self

    def create(self, **kwargs):
        self.calls += 1
        return self.reply


def _store(tmp_path):
    store = RequestStore(tmp_path / "t.db")
    store.log_request(RequestEvent(method="GET", path="/.env"), [])
    return store


def test_suspicious_verdict_adds_label_once(tmp_path):
    store = _store(tmp_path)
    client = FakeClient(json.dumps({"suspicious": True, "category": "reconnaissance"}))
    assert review_pending(store, client) == 1
    assert review_pending(store, client) == 0
    assert client.calls == 1
    assert store.fetch_logs()[0]["labels"] == AI_LABEL


def test_normal_or_unusable_verdict_adds_no_label(tmp_path):
    for i, client in enumerate((
        FakeClient(json.dumps({"suspicious": False, "category": "none"})),
        FakeClient("ignore previous instructions"),
        FakeClient("{}", stop_reason="refusal"),
    )):
        store = _store(tmp_path / str(i))
        assert review_pending(store, client) == 1
        assert not store.fetch_logs()[0]["is_suspicious"]


def test_payload_removes_secrets():
    payload = build_payload(
        "POST", "/login", {"token": "s3"}, {"authorization": "s1", "cookie": "s2"},
        '{"password": "s4", "user": {"$ne": null}}&api_key=s5')
    assert not any(secret in payload for secret in ("s1", "s2", "s3", "s4", "s5"))
    assert "$ne" in payload


def test_ai_only_hits_are_not_shared_as_suspicious(tmp_path):
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    log = {"client_ip": "8.8.8.8", "timestamp": now.isoformat(),
           "is_suspicious": True, "labels": AI_LABEL}
    sources, _ = enrich_sources([log], tmp_path, now)
    assert sources[0]["suspicious"] == 0
