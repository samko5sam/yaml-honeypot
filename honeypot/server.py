"""FastAPI honeypot server driven by YAML configuration (Person 1)."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from honeypot.ai_respond import build_responder
from honeypot.config_loader import load_config
from honeypot.models import (
    SUPPORTED_METHODS,
    Credential,
    EndpointConfig,
    LoginConfig,
    RequestEvent,
)
from honeypot.session import Session, SessionStore
from honeypot.storage import RequestStore, process_request


_PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = _PROJECT_ROOT / "config" / "endpoints.yaml"
DEFAULT_DB_PATH = _PROJECT_ROOT / "data" / "honeypot.db"

TRUST_XFF_ENV = "HONEYPOT_TRUST_XFF"

DEFAULT_LOGIN_SUCCESS: dict[str, Any] = {
    "message": "Login successful",
    "token": "$SESSION_TOKEN",
    "user": {"username": "$USERNAME"},
}

logger = logging.getLogger(__name__)

def _env_truthy(name: str) -> bool:
    """Read a boolean-style environment variable."""
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _normalize_path(path: str) -> str:
    """Normalize a path for comparison (trailing slash-insensitive)."""
    return path.rstrip("/") or "/"


def _extract_client_ip(request: Request, trust_forwarded_for: bool) -> str:
    """Resolve client IP.

    By default only the real socket IP is trusted: X-Forwarded-For is
    attacker-controlled and would let a client spoof identities to evade
    brute-force detection and poison the collected intelligence. Only honor
    the header when explicitly enabled (deployment behind a reverse proxy).
    """
    socket_ip = request.client.host if request.client and request.client.host else "unknown"
    if trust_forwarded_for:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return socket_ip


def _substitute(value: Any, mapping: dict[str, str]) -> Any:
    """Replace placeholders such as $SESSION_TOKEN in a configured payload."""
    if isinstance(value, dict):
        return {key: _substitute(item, mapping) for key, item in value.items()}
    if isinstance(value, list):
        return [_substitute(item, mapping) for item in value]
    if isinstance(value, str):
        for placeholder, replacement in mapping.items():
            value = value.replace(placeholder, replacement)
    return value


def _parse_fields(body_text: str) -> dict[str, Any]:
    """Best-effort extraction of submitted fields from JSON or form bodies."""
    if not body_text:
        return {}
    try:
        data = json.loads(body_text)
    except (ValueError, RecursionError):
        # Deeply nested JSON is attacker-controlled and can exhaust the stack.
        data = None
    if isinstance(data, dict):
        return data
    try:
        parsed = parse_qs(body_text, keep_blank_values=True)
    except ValueError:  # pragma: no cover - parse_qs rarely raises
        return {}
    return {key: values[0] for key, values in parsed.items() if values}


def _build_response(
    payload: Any,
    status_code: int,
    headers: dict[str, str] | None = None,
) -> Response:
    """Return JSONResponse for structured payloads or PlainTextResponse for strings."""
    if isinstance(payload, (dict, list)):
        return JSONResponse(content=payload, status_code=status_code, headers=headers)
    return PlainTextResponse(content=str(payload), status_code=status_code, headers=headers)


def create_app(
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    db_path: str | Path = DEFAULT_DB_PATH,
    trust_xff: bool | None = None,
) -> FastAPI:
    """Create and configure the FastAPI honeypot application from YAML."""
    config = load_config(config_path)
    store = RequestStore(db_path)
    honor_xff = _env_truthy(TRUST_XFF_ENV) if trust_xff is None else trust_xff

    defined_methods: dict[str, set[str]] = {}
    for endpoint in config.endpoints:
        defined_methods.setdefault(_normalize_path(endpoint.path), set()).add(
            endpoint.method
        )

    app = FastAPI(
        title="YAML-Driven API Honeypot",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.honeypot_config = config
    app.state.request_store = store
    sessions = SessionStore(
        config.session.ttl_seconds,
        config.session.max_sessions,
        token_format=config.session.token_format,
        issuer=config.session.issuer,
    )
    app.state.session_store = sessions
    profile = config.customer_profile
    responder = build_responder(store, profile.industry if profile else "general")

    def template_values(request: Request, session: Session | None = None) -> dict[str, str]:
        """Values available as $PLACEHOLDERS in configured payloads and headers."""
        values = {
            "$CLIENT_IP": _extract_client_ip(request, honor_xff),
            "$REQUEST_ID": getattr(request.state, "request_id", uuid4().hex),
            "$NOW": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        if session is not None:
            values.update({
                "$SESSION_TOKEN": session.token,
                "$USERNAME": session.username,
                "$ROLE": session.role,
                "$SESSION_EXPIRES": datetime.fromtimestamp(
                    session.expires_at, timezone.utc
                ).isoformat(timespec="seconds"),
            })
        return values

    @app.middleware("http")
    async def add_configured_headers(request: Request, call_next):
        """Make every response carry the configured server fingerprint."""
        request.state.request_id = uuid4().hex
        response = await call_next(request)
        for name, value in config.server.headers.items():
            response.headers[name] = _substitute(value, template_values(request))
        response.headers.setdefault("X-Request-Id", request.state.request_id)
        return response

    def extract_tokens(request: Request, body_text: str) -> list[str]:
        """Session token candidates, most explicit source first."""
        tokens: list[str] = []
        authorization = request.headers.get("authorization", "").strip()
        if authorization:
            scheme, _, value = authorization.partition(" ")
            if scheme.lower() == "bearer" and value.strip():
                tokens.append(value.strip()[:512])
            elif " " not in authorization:
                tokens.append(authorization[:512])  # raw token without a scheme
        cookie = request.cookies.get(config.session.cookie_name)
        if cookie:
            tokens.append(cookie[:512])
        api_key = request.headers.get("x-api-key", "").strip()
        if api_key:
            tokens.append(api_key[:512])
        fields = _parse_fields(body_text)
        for name in ("token", "access_token", "session"):
            value = fields.get(name)
            if isinstance(value, str) and value:
                tokens.append(value[:512])
        return tokens

    def current_session(request: Request, body_text: str) -> Session | None:
        """First candidate token that maps to a live session wins."""
        for token in extract_tokens(request, body_text):
            session = sessions.validate(token)
            if session is not None:
                return session
        return None

    def session_cookie(token: str) -> str:
        parts = [f"{config.session.cookie_name}={token}", "Path=/", "HttpOnly", "SameSite=Lax"]
        if config.session.cookie_secure:
            parts.append("Secure")
        return "; ".join(parts)

    def matched_credential(fields: dict[str, Any], login: LoginConfig) -> Credential | None:
        """Return the configured credential when the submitted pair matches."""
        username = next((value for name in login.username_fields
                         if isinstance((value := fields.get(name)), str) and value), None)
        password = next((value for name in login.password_fields
                         if isinstance((value := fields.get(name)), str) and value), None)
        if not username or not password:
            return None
        for credential in login.credentials:
            # compare_digest rejects non-ASCII str, so compare encoded bytes.
            if (hmac.compare_digest(username.encode(), credential.username.encode())
                    and hmac.compare_digest(password.encode(), credential.password.encode())):
                return credential
        return None

    async def read_body(request: Request) -> tuple[str, bool]:
        """Read the body once; return (text, too_large)."""
        raw_body = bytearray()
        async for chunk in request.stream():
            if len(raw_body) + len(chunk) > config.server.max_body_size:
                return "", True
            raw_body.extend(chunk)
        return raw_body.decode("utf-8", errors="replace"), False

    async def handle_and_respond(
        request: Request,
        status_code: int,
        payload: Any,
        is_defined: bool,
        headers: dict[str, str] | None = None,
        body_text: str | None = None,
        body_too_large: bool = False,
    ) -> Response:
        if body_text is None:
            body_text, body_too_large = await read_body(request)

        if body_too_large:
            status_code = 413
            payload = {"error": "Request body too large"}
            headers = None
            body_text = "[Oversized request body omitted]"
        raw_path = request.scope.get("raw_path")
        path_str = (
            raw_path.decode("utf-8", errors="replace")
            if isinstance(raw_path, (bytes, bytearray)) and raw_path
            else request.url.path
        )

        event = RequestEvent(
            timestamp=datetime.now(timezone.utc),
            client_ip=_extract_client_ip(request, honor_xff),
            method=request.method.upper(),
            path=path_str,
            query_params=dict(request.query_params),
            headers=dict(request.headers),
            body=body_text,
            is_defined_endpoint=is_defined,
            status_code=status_code,
        )
        # Offload blocking SQLite work so the event loop stays responsive;
        # process_request is internally locked to keep counting atomic.
        try:
            await asyncio.to_thread(process_request, event, store, config.detection)
        except sqlite3.Error: 
            logger.exception("Failed to process or store request")

        return _build_response(payload, status_code, headers)


    def make_endpoint_handler(endpoint: EndpointConfig):
        """Create a handler that applies one endpoint's login/session rules."""

        async def endpoint_handler(request: Request) -> Response:
            body_text, body_too_large = await read_body(request)
            status_code = endpoint.status_code
            payload: Any = endpoint.response
            headers: dict[str, str] | None = None
            values = template_values(request)
            if not body_too_large:
                session = current_session(request, body_text)
                if session is not None:
                    values = template_values(request, session)
                if endpoint.login is not None:
                    credential = matched_credential(_parse_fields(body_text), endpoint.login)
                    if credential is not None:
                        issued = sessions.issue(credential.username, credential.role)
                        values = template_values(request, issued)
                        status_code = endpoint.login.success_status_code
                        payload = (endpoint.login.success_response
                                   if endpoint.login.success_response is not None
                                   else DEFAULT_LOGIN_SUCCESS)
                        headers = {"Set-Cookie": session_cookie(issued.token)}
                    elif endpoint.login.failure_status_code is not None:
                        status_code = endpoint.login.failure_status_code
                elif (endpoint.requires_auth or endpoint.roles) and session is None:
                    status_code = endpoint.unauthorized_status_code
                    payload = endpoint.unauthorized_response
                elif endpoint.roles and session.role not in endpoint.roles:
                    status_code = endpoint.forbidden_status_code
                    payload = endpoint.forbidden_response
                elif session is not None:
                    payload = (endpoint.authenticated_response
                               if endpoint.authenticated_response is not None
                               else endpoint.response)
                payload = _substitute(payload, values)
                headers = {**_substitute(endpoint.headers, values), **(headers or {})} or None
            return await handle_and_respond(
                request=request,
                status_code=status_code,
                payload=payload,
                is_defined=True,
                headers=headers,
                body_text=body_text,
                body_too_large=body_too_large,
            )

        return endpoint_handler

    for endpoint in config.endpoints:
        path = _normalize_path(endpoint.path)
        handler = make_endpoint_handler(endpoint)


        app.add_api_route(
            path,
            handler,
            methods=[endpoint.method],
        )

        if path != "/":
            app.add_api_route(
                path + "/",
                handler,
                methods=[endpoint.method],
            )

    @app.api_route("/{full_path:path}", methods=sorted(SUPPORTED_METHODS))
    async def fallback_handler(request: Request, full_path: str) -> Response:  # noqa: ARG001
        normalized = _normalize_path(f"/{full_path}")
        body_text, body_too_large = await read_body(request)
        allowed = defined_methods.get(normalized)
        if allowed and request.method.upper() not in allowed:
            # Known decoy path hit with the wrong method: 405 instead of
            # pretending the endpoint does not exist (fallback 404).
            return await handle_and_respond(
                request=request,
                status_code=405,
                payload={"error": "Method not allowed"},
                is_defined=True,
                headers={"Allow": ", ".join(sorted(allowed))},
                body_text=body_text,
                body_too_large=body_too_large,
            )
        if responder is not None and not body_too_large:
            authenticated = current_session(request, body_text) is not None
            generated = await asyncio.to_thread(
                responder.respond, request.method, normalized, authenticated
            )
            if generated is not None:
                return await handle_and_respond(
                    request=request,
                    status_code=generated[0],
                    payload=generated[1],
                    is_defined=False,
                    body_text=body_text,
                    body_too_large=body_too_large,
                )
        return await handle_and_respond(
            request=request,
            status_code=config.fallback.status_code,
            payload=config.fallback.response,
            is_defined=False,
            body_text=body_text,
            body_too_large=body_too_large,
        )

    return app


def get_default_app() -> FastAPI:
    """Entrypoint for `uvicorn honeypot.server:app` using environment variables."""
    config_path = os.environ.get("HONEYPOT_CONFIG", str(DEFAULT_CONFIG_PATH))
    db_path = os.environ.get("HONEYPOT_DB", str(DEFAULT_DB_PATH))
    return create_app(config_path=config_path, db_path=db_path)


app = get_default_app()
