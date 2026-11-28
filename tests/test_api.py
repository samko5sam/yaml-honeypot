"""Tests for YAML config loading and dynamic FastAPI endpoints (Person 1)."""

from pathlib import Path

from fastapi.testclient import TestClient

from honeypot.server import create_app
from honeypot.storage import RequestStore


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
