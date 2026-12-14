"""FastAPI honeypot server driven by YAML configuration (Person 1)."""

from __future__ import annotations

import asyncio
import os
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from honeypot.ai_respond import build_responder
from honeypot.config_loader import load_config
from honeypot.models import SUPPORTED_METHODS, RequestEvent
from honeypot.storage import RequestStore, process_request


_PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = _PROJECT_ROOT / "config" / "endpoints.yaml"
DEFAULT_DB_PATH = _PROJECT_ROOT / "data" / "honeypot.db"

TRUST_XFF_ENV = "HONEYPOT_TRUST_XFF"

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
    profile = config.customer_profile
    responder = build_responder(store, profile.industry if profile else "general")

    async def handle_and_respond(
        request: Request,
        status_code: int,
        payload: Any,
        is_defined: bool,
        headers: dict[str, str] | None = None,
    ) -> Response:
        #raw_body = await request.body()
        #body_text = raw_body.decode("utf-8", errors="replace")
        raw_body = bytearray()
        body_too_large = False

        async for chunk in request.stream():
            if len(raw_body) + len(chunk) > config.server.max_body_size:
                body_too_large = True
                break

            raw_body.extend(chunk)

        if body_too_large:
            status_code = 413
            payload = {"error": "Request body too large"}
            headers = None
            body_text = "[Oversized request body omitted]"
        else:
            body_text = raw_body.decode("utf-8", errors="replace")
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


    def make_endpoint_handler(status_code: int, payload: Any):
        """Create a handler with its own endpoint configuration."""

        async def endpoint_handler(request: Request) -> Response:
            return await handle_and_respond(
                request=request,
                status_code=status_code,
                payload=payload,
                is_defined=True,
            )
        return endpoint_handler

    for endpoint in config.endpoints:
        path = _normalize_path(endpoint.path)
        handler = make_endpoint_handler(endpoint.status_code, endpoint.response)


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
            )
        if responder is not None:
            generated = await asyncio.to_thread(responder.respond, request.method, normalized)
            if generated is not None:
                return await handle_and_respond(
                    request=request,
                    status_code=generated[0],
                    payload=generated[1],
                    is_defined=False,
                )
        return await handle_and_respond(
            request=request,
            status_code=config.fallback.status_code,
            payload=config.fallback.response,
            is_defined=False,
        )

    return app


def get_default_app() -> FastAPI:
    """Entrypoint for `uvicorn honeypot.server:app` using environment variables."""
    config_path = os.environ.get("HONEYPOT_CONFIG", str(DEFAULT_CONFIG_PATH))
    db_path = os.environ.get("HONEYPOT_DB", str(DEFAULT_DB_PATH))
    return create_app(config_path=config_path, db_path=db_path)


app = get_default_app()
