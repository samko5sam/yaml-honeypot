"""Tests for YAML config loading and dynamic FastAPI endpoints (Person 1)."""

from pathlib import Path

from fastapi.testclient import TestClient

from honeypot.server import create_app
from honeypot.storage import RequestStore
import json
import sqlite3


def test_default_yaml_endpoints_and_fallback(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    app = create_app(config_path="config/endpoints.yaml", db_path=db_path)
    client = TestClient(app)

    res_users = client.get("/users")
    assert res_users.status_code == 200
    assert "users" in res_users.json()

    res_login = client.post("/login", json={"username": "alice", "password": "123"})
    assert res_login.status_code == 401
    assert res_login.json() == {"error": "Invalid credentials"}

    res_admin = client.get("/admin")
    assert res_admin.status_code == 403

    res_unknown = client.get("/does-not-exist")
    assert res_unknown.status_code == 404
    assert res_unknown.json() == {"error": "Endpoint not found"}

    store = RequestStore(db_path)
    logs = store.fetch_logs()
    assert len(logs) == 4
    defined_flags = [log["is_defined_endpoint"] for log in logs]
    assert defined_flags.count(True) == 3
    assert defined_flags.count(False) == 1


def test_custom_yaml_changes_endpoints_without_code_change(tmp_path: Path) -> None:
    custom_yaml = tmp_path / "custom.yaml"
    custom_yaml.write_text(
        """
fallback:
  status_code: 418
  response:
    msg: "custom fallback"
endpoints:
  - path: "/v2/secret"
    method: "POST"
    status_code: 202
    response:
      accepted: true
""",
        encoding="utf-8",
    )
    db_path = tmp_path / "custom.db"
    app = create_app(config_path=custom_yaml, db_path=db_path)
    client = TestClient(app)

    res_custom = client.post("/v2/secret", json={"hello": "world"})
    assert res_custom.status_code == 202
    assert res_custom.json() == {"accepted": True}

    res_old = client.get("/users")
    assert res_old.status_code == 418
    assert res_old.json() == {"msg": "custom fallback"}


def test_xff_not_trusted_by_default(tmp_path: Path) -> None:
    """Rotating spoofed X-Forwarded-For must not evade brute-force detection."""
    db_path = tmp_path / "xff.db"
    app = create_app(config_path="config/endpoints.yaml", db_path=db_path)
    client = TestClient(app)

    for i in range(10):
        res = client.post(
            "/login",
            json={"username": "admin", "password": "x"},
            headers={"X-Forwarded-For": f"1.2.3.{i}"},
        )
        assert res.status_code == 401

    store = RequestStore(db_path)
    summary = store.get_detection_summary()
    # All attempts come from the same real IP: attempts beyond the default
    # threshold of 5 are flagged even though the attacker rotates spoofed XFF.
    assert summary["suspicious_requests"] == 5
    assert summary["by_label"]["brute_force"] == 5
    logs = store.fetch_logs()
    # All requests are attributed to the real socket client, not spoofed IPs.
    assert {log["client_ip"] for log in logs} == {"testclient"}


def test_xff_honored_when_explicitly_enabled(tmp_path: Path) -> None:
    db_path = tmp_path / "xff_trusted.db"
    app = create_app(config_path="config/endpoints.yaml", db_path=db_path, trust_xff=True)
    client = TestClient(app)

    for i in range(10):
        client.post(
            "/login",
            json={"username": "admin", "password": "x"},
            headers={"X-Forwarded-For": f"1.2.3.{i}"},
        )

    store = RequestStore(db_path)
    logs = store.fetch_logs()
    assert {log["client_ip"] for log in logs} == {f"1.2.3.{i}" for i in range(10)}
    # Each simulated IP only sent one attempt: no brute-force flag expected.
    assert store.get_detection_summary()["suspicious_requests"] == 0


def test_wrong_method_on_defined_endpoint_returns_405(tmp_path: Path) -> None:
    db_path = tmp_path / "method.db"
    app = create_app(config_path="config/endpoints.yaml", db_path=db_path)
    client = TestClient(app)

    res = client.post("/users")  # /users is defined as GET-only
    assert res.status_code == 405
    assert res.json() == {"error": "Method not allowed"}
    assert res.headers["allow"] == "GET"

    store = RequestStore(db_path)
    logs = store.fetch_logs()
    assert len(logs) == 1
    assert logs[0]["is_defined_endpoint"] is True
    assert logs[0]["status_code"] == 405

def test_query_parameters_do_not_override_config(tmp_path: Path) -> None:
    db_path = tmp_path / "query_params.db"
    app = create_app(
        config_path="config/endpoints.yaml",
        db_path=db_path,
    )
    client = TestClient(app)
    params = {"_status_code": "201", "_response": "unexpected message"}

    res = client.get("/users", params=params)

    #Verify that the query parameters do not override the configured response
    assert res.status_code == 200
    assert "users" in res.json()

    #Verify that the query parameters are still collected
    store = RequestStore(db_path)
    logs = store.fetch_logs()
    assert len(logs) == 1
    assert json.loads(logs[0]["query_params"]) == params
    assert logs[0]["status_code"] == 200

def test_oversized_request_body_is_rejected(tmp_path: Path) -> None:
    db_path = tmp_path / "large_body.db"
    app = create_app(
        config_path="config/endpoints.yaml",
        db_path=db_path,
    )
    client = TestClient(app)

    large_body = b"x" * (1024 * 1024 + 1)

    res = client.post(
        "/login",
        content=large_body,
        headers={"Content-Type": "text/plain"},
    )

    assert res.status_code == 413
    #Verify that oversized requests are rejected and recorded
    assert res.json() == {"error": "Request body too large"}

    store = RequestStore(db_path)
    logs = store.fetch_logs()

    assert len(logs) == 1
    assert logs[0]["status_code"] == 413
    assert logs[0]["body"] == "[Oversized request body omitted]"

def test_database_failure_does_not_break_response(
    tmp_path: Path, monkeypatch, caplog
) -> None:
    db_path = tmp_path / "db_failure.db"
    app = create_app(
        config_path="config/endpoints.yaml",
        db_path=db_path,
    )
    client = TestClient(app, raise_server_exceptions=False)

    def failing_process_request(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(
        "honeypot.server.process_request",
        failing_process_request,
    )

    res = client.get("/users")

    assert res.status_code == 200
    assert "users" in res.json()
    assert "Failed to process or store request" in caplog.text

def test_trailing_slash_consistency(tmp_path: Path) -> None:
    db_path = tmp_path / "trailing_slash.db"
    app = create_app(
        config_path="config/endpoints.yaml",
        db_path=db_path,
    )
    client = TestClient(app)

    res_normal = client.get("/users")
    res_slash = client.get("/users/")

    assert res_normal.status_code == 200
    assert res_slash.status_code == 200
    assert res_normal.json() == res_slash.json()

    assert client.post("/login/").status_code == 401
    assert client.post("/users/").status_code == 405
    assert client.get("/unknown/").status_code == 404

#check body size

def test_configurable_request_body_limit(tmp_path: Path) -> None:
    custom_yaml = tmp_path / "custom.yaml"

    custom_yaml.write_text(
        """
server:
  max_body_size: 16

endpoints:
  - path: "/login"
    method: "POST"
    status_code: 401
    response:
      error: "Invalid credentials"
""",
        encoding="utf-8",
    )

    db_path = tmp_path / "body_limit.db"
    app = create_app(config_path=custom_yaml, db_path=db_path)
    client = TestClient(app)

    # Below the configured limit
    assert client.post("/login", content=b"x" * 15).status_code == 401

    # Exactly at the configured limit
    assert client.post("/login", content=b"x" * 16).status_code == 401

    # Above the configured limit
    assert client.post("/login", content=b"x" * 17).status_code == 413