"""Tests for stateful decoy sessions (Person 1 shared interface change)."""

from base64 import urlsafe_b64decode
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from honeypot.models import EndpointConfig
from honeypot.server import create_app
from honeypot.session import SessionStore

CONFIG = """
server:
  headers:
    Server: "nginx/1.24.0"
    X-Now: "$NOW"
session:
  ttl_seconds: 60
  cookie_name: "sid"
  token_format: "jwt"
  issuer: "test-sso"
endpoints:
  - path: "/login"
    method: "POST"
    status_code: 401
    response:
      error: "Invalid credentials"
    login:
      credentials:
        - username: "admin"
          password: "s3cret"
          role: "admin"
        - username: "editor"
          password: "editor"
          role: "editor"
      success_status_code: 200
      success_response:
        token: "$SESSION_TOKEN"
        who: "$USERNAME"
        role: "$ROLE"
  - path: "/private"
    method: "GET"
    status_code: 200
    response:
      level: "public"
    requires_auth: true
    unauthorized_status_code: 401
    unauthorized_response:
      error: "Authentication required"
    authenticated_response:
      level: "private"
      who: "$USERNAME"
  - path: "/personalized"
    method: "GET"
    status_code: 200
    response:
      view: "public"
    authenticated_response:
      view: "private"
      who: "$USERNAME"
  - path: "/admin-only"
    method: "GET"
    status_code: 200
    response:
      panel: true
      who: "$USERNAME"
    headers:
      X-Node: "api-01.internal"
    requires_auth: true
    roles: ["admin"]
    forbidden_response:
      error: "Insufficient privileges"
  - path: "/login-limited"
    method: "POST"
    status_code: 401
    response:
      error: "Too many attempts"
    login:
      credentials:
        - username: "admin"
          password: "s3cret"
      failure_status_code: 429
  - path: "/users/me"
    method: "GET"
    status_code: 200
    response:
      username: "$USERNAME"
      role: "$ROLE"
      ip: "$CLIENT_IP"
      now: "$NOW"
    requires_auth: true
  - path: "/role-only"
    method: "GET"
    status_code: 200
    response:
      ok: true
    roles: ["admin"]
"""


def _app(tmp_path: Path) -> TestClient:
    config = tmp_path / "session.yaml"
    config.write_text(CONFIG, encoding="utf-8")
    return TestClient(create_app(config_path=config, db_path=tmp_path / "session.db"))


def _login(client: TestClient, username: str = "admin", password: str = "s3cret") -> str:
    res = client.post("/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return res.json()["token"]


def _jwt_claims(token: str) -> dict:
    claims = token.split(".")[1]
    return json.loads(urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))


def test_login_issues_token_and_cookie(tmp_path: Path) -> None:
    client = _app(tmp_path)
    res = client.post("/login", json={"username": "admin", "password": "s3cret"})
    assert res.status_code == 200
    assert res.json()["who"] == "admin"
    assert res.json()["role"] == "admin"
    assert res.json()["token"]
    assert "sid=" in res.headers["set-cookie"]
    assert "HttpOnly" in res.headers["set-cookie"]


def test_jwt_shaped_token_carries_decoy_claims(tmp_path: Path) -> None:
    client = _app(tmp_path)
    token = _login(client)
    header, _, signature = token.split(".")
    assert json.loads(urlsafe_b64decode(header + "=="))["typ"] == "JWT"
    claims = _jwt_claims(token)
    assert (claims["iss"], claims["username"], claims["role"]) == ("test-sso", "admin", "admin")
    assert claims["exp"] > claims["iat"]
    assert signature  # random decoy signature, not a real MAC


def test_wrong_credentials_keep_the_configured_failure(tmp_path: Path) -> None:
    client = _app(tmp_path)
    res = client.post("/login", json={"username": "admin", "password": "wrong"})
    assert res.status_code == 401
    assert res.json() == {"error": "Invalid credentials"}
    assert "set-cookie" not in res.headers


def test_form_encoded_login_also_works(tmp_path: Path) -> None:
    client = _app(tmp_path)
    res = client.post("/login", data={"user": "admin", "pwd": "s3cret"})
    assert res.status_code == 200
    assert res.json()["who"] == "admin"


def test_protected_endpoint_requires_a_session(tmp_path: Path) -> None:
    client = _app(tmp_path)
    res = client.get("/private")
    assert res.status_code == 401
    assert res.json() == {"error": "Authentication required"}


def test_cookie_carries_the_session(tmp_path: Path) -> None:
    client = _app(tmp_path)
    _login(client)  # TestClient keeps the cookie automatically
    res = client.get("/private")
    assert res.status_code == 200
    assert res.json() == {"level": "private", "who": "admin"}


def test_bearer_token_and_body_token_are_accepted(tmp_path: Path) -> None:
    client = _app(tmp_path)
    token = _login(client)
    client.cookies.clear()

    res = client.get("/private", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200

    client.cookies.clear()
    res = client.request("GET", "/private", json={"token": token})
    assert res.status_code == 200


def test_invalid_token_is_rejected(tmp_path: Path) -> None:
    client = _app(tmp_path)
    res = client.get("/private", headers={"Authorization": "Bearer made-up"})
    assert res.status_code == 401


def test_authenticated_response_without_requires_auth(tmp_path: Path) -> None:
    client = _app(tmp_path)
    assert client.get("/personalized").json() == {"view": "public"}
    _login(client)
    assert client.get("/personalized").json() == {"view": "private", "who": "admin"}


def test_role_gate_forbids_and_allows(tmp_path: Path) -> None:
    client = _app(tmp_path)
    _login(client, "editor", "editor")
    res = client.get("/admin-only")
    assert res.status_code == 403
    assert res.json() == {"error": "Insufficient privileges"}

    _login(client)  # admin replaces the cookie
    res = client.get("/admin-only")
    assert res.status_code == 200
    assert res.json() == {"panel": True, "who": "admin"}


def test_configured_headers_are_sent(tmp_path: Path) -> None:
    client = _app(tmp_path)
    res = client.get("/personalized")
    assert res.headers["server"] == "nginx/1.24.0"
    assert res.headers["x-now"].endswith("+00:00")
    assert res.headers["x-request-id"]

    _login(client)
    res = client.get("/admin-only")
    assert res.headers["x-node"] == "api-01.internal"


def test_roles_alone_still_require_auth(tmp_path: Path) -> None:
    client = _app(tmp_path)
    assert client.get("/role-only").status_code == 401
    _login(client, "editor", "editor")
    assert client.get("/role-only").status_code == 403
    _login(client)
    assert client.get("/role-only").status_code == 200


def test_api_key_and_raw_authorization_are_tokens(tmp_path: Path) -> None:
    client = _app(tmp_path)
    token = _login(client)
    for headers in ({"X-API-Key": token}, {"Authorization": token}):
        client.cookies.clear()
        assert client.get("/private", headers=headers).status_code == 200


def test_template_values_expose_session_context(tmp_path: Path) -> None:
    client = _app(tmp_path)
    _login(client)
    data = client.get("/users/me").json()
    assert data["username"] == "admin"
    assert data["role"] == "admin"
    assert data["ip"] == "testclient"
    assert data["now"].endswith("+00:00")


def test_non_ascii_credentials_are_rejected_and_logged(tmp_path: Path) -> None:
    client = _app(tmp_path)
    for fields in ({"username": "管理員", "password": "x"},
                   {"username": "admin", "password": "密碼"}):
        res = client.post("/login", json=fields)
        assert res.status_code == 401
    assert len(client.app.state.request_store.fetch_logs()) == 2


def test_deeply_nested_json_body_does_not_crash(tmp_path: Path) -> None:
    client = _app(tmp_path)
    body = "[" * 100_000 + "]" * 100_000
    res = client.post("/login", content=body, headers={"Content-Type": "application/json"})
    assert res.status_code == 401
    assert len(client.app.state.request_store.fetch_logs()) == 1


def test_non_bearer_authorization_does_not_shadow_cookie(tmp_path: Path) -> None:
    client = _app(tmp_path)
    _login(client)
    res = client.get("/private", headers={"Authorization": "Basic dXNlcjpwYXNz"})
    assert res.status_code == 200


def test_failure_status_code_override(tmp_path: Path) -> None:
    client = _app(tmp_path)
    assert client.post("/login-limited", json={"username": "admin", "password": "x"}).status_code == 429
    assert client.post("/login-limited", json={"username": "admin", "password": "s3cret"}).status_code == 200


def test_expired_session_over_http(tmp_path: Path) -> None:
    client = _app(tmp_path)
    token = _login(client)
    client.app.state.session_store._sessions[token].expires_at = 0
    assert client.get("/private").status_code == 401


def test_explicit_empty_success_response_is_honored(tmp_path: Path) -> None:
    config = tmp_path / "empty.yaml"
    config.write_text(
        """
endpoints:
  - path: "/login"
    method: "POST"
    status_code: 401
    response: {error: "nope"}
    login:
      credentials: [{username: "admin", password: "admin"}]
      success_response: {}
""",
        encoding="utf-8",
    )
    client = TestClient(create_app(config_path=config, db_path=tmp_path / "empty.db"))
    res = client.post("/login", json={"username": "admin", "password": "admin"})
    assert res.status_code == 200
    assert res.json() == {}


def test_default_config_login_unlocks_admin(tmp_path: Path) -> None:
    app = create_app(config_path="config/endpoints.yaml", db_path=tmp_path / "default.db")
    client = TestClient(app)
    assert client.get("/admin").status_code == 403
    assert client.post("/login", json={"username": "admin", "password": "admin"}).status_code == 200
    res = client.get("/admin")
    assert res.status_code == 200
    assert res.json()["signed_in_as"] == "admin"


def test_session_store_expires_and_stays_bounded() -> None:
    expired = SessionStore(ttl_seconds=0)
    assert expired.validate(expired.issue("admin").token) is None

    store = SessionStore(ttl_seconds=60, max_sessions=2)
    first, second, third = store.issue("a"), store.issue("b"), store.issue("c")
    assert store.validate(first.token) is None  # oldest evicted
    assert store.validate(second.token) is not None
    assert store.validate(third.token) is not None


def test_login_endpoint_cannot_require_auth() -> None:
    with pytest.raises(ValidationError):
        EndpointConfig(
            path="/login",
            login={"credentials": [{"username": "a", "password": "b"}]},
            requires_auth=True,
        )
    with pytest.raises(ValidationError):
        EndpointConfig(
            path="/login",
            login={"credentials": [{"username": "a", "password": "b"}]},
            roles=["admin"],
        )
