from datetime import datetime, timedelta, timezone

from honeypot.models import RequestEvent
from honeypot.storage import RequestStore, process_request

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _send(store, path, seconds, ip="1.2.3.4", defined=False):
    event = RequestEvent(method="GET", path=path, client_ip=ip, is_defined_endpoint=defined,
                         timestamp=START + timedelta(seconds=seconds))
    return [d.label for d in process_request(event, store)]


def test_fifth_distinct_undefined_path_is_enumeration(tmp_path):
    store = RequestStore(tmp_path / "a.db")
    for i, path in enumerate(["/a", "/b", "/c", "/d"]):
        assert _send(store, path, i) == []
    assert _send(store, "/e", 5) == ["enumeration"]


def test_repeats_other_ips_old_and_harmless_paths_do_not_count(tmp_path):
    store = RequestStore(tmp_path / "a.db")
    for i, path in enumerate(["/a", "/a/", "/b", "/c", "/favicon.ico", "/robots.txt"]):
        assert _send(store, path, i) == []
    assert _send(store, "/users", 7, defined=True) == []
    assert _send(store, "/x", 8, ip="5.6.7.8") == []
    assert _send(store, "/d", 9) == []
    assert _send(store, "/e", 120) == []
