"""FastAPI honeypot server driven by YAML configuration (Person 1)."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from honeypot.config_loader import load_config
from honeypot.models import SUPPORTED_METHODS, RequestEvent
from honeypot.storage import RequestStore, process_request


def _extract_client_ip(request: Request) -> str:
    """Resolve client IP, honoring X-Forwarded-For if present."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _build_response(payload: Any, status_code: int) -> Response:
    """Return JSONResponse for structured payloads or PlainTextResponse for strings."""
    if isinstance(payload, (dict, list)):
        return JSONResponse(content=payload, status_code=status_code)
    return PlainTextResponse(content=str(payload), status_code=status_code)


def create_app(
    config_path: str | Path = "config/endpoints.yaml",
    db_path: str | Path = "data/honeypot.db",
) -> FastAPI:
    """Create and configure the FastAPI honeypot application from YAML."""
    config = load_config(config_path)
    store = RequestStore(db_path)

    app = FastAPI(
        title="YAML-Driven API Honeypot",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.honeypot_config = config
    app.state.request_store = store

    async def handle_and_respond(
        request: Request,
        status_code: int,
        payload: Any,
        is_defined: bool,
    ) -> Response:
        raw_body = await request.body()
        body_text = raw_body.decode("utf-8", errors="replace")
        raw_path = request.scope.get("raw_path")
        path_str = (
            raw_path.decode("utf-8", errors="replace")
            if isinstance(raw_path, (bytes, bytearray)) and raw_path
            else request.url.path
        )

        event = RequestEvent(
            timestamp=datetime.now(timezone.utc),
            client_ip=_extract_client_ip(request),
            method=request.method.upper(),
            path=path_str,
            query_params=dict(request.query_params),
            headers=dict(request.headers),
            body=body_text,
            is_defined_endpoint=is_defined,
            status_code=status_code,
        )
        process_request(event, store, config.detection)
        return _build_response(payload, status_code)

    for endpoint in config.endpoints:
        async def endpoint_handler(
            request: Request,
            _status_code: int = endpoint.status_code,
            _response: Any = endpoint.response,
        ) -> Response:
            return await handle_and_respond(
                request=request,
                status_code=_status_code,
                payload=_response,
                is_defined=True,
            )

        app.add_api_route(
            endpoint.path,
            endpoint_handler,
            methods=[endpoint.method],
        )

    @app.api_route("/{full_path:path}", methods=sorted(SUPPORTED_METHODS))
    async def fallback_handler(request: Request, full_path: str) -> Response:  # noqa: ARG001
        return await handle_and_respond(
            request=request,
            status_code=config.fallback.status_code,
            payload=config.fallback.response,
            is_defined=False,
        )

    return app


def get_default_app() -> FastAPI:
    """Entrypoint for `uvicorn honeypot.server:app` using environment variables."""
    config_path = os.environ.get("HONEYPOT_CONFIG", "config/endpoints.yaml")
    db_path = os.environ.get("HONEYPOT_DB", "data/honeypot.db")
    return create_app(config_path=config_path, db_path=db_path)


app = get_default_app()
