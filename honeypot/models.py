"""Shared data models and interface contracts for the API honeypot."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

SUPPORTED_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}

ResponsePayload = dict[str, Any] | list[Any] | str


class Credential(BaseModel):
    """One decoy username/password pair that makes a fake login succeed."""

    username: str = Field(min_length=1)
    password: str = Field(min_length=1)
    role: str = Field(default="user", min_length=1)


class LoginConfig(BaseModel):
    """Makes an endpoint behave like a login form that can issue a session."""

    credentials: list[Credential] = Field(default_factory=list)
    username_fields: list[str] = Field(default_factory=lambda: ["username", "user", "email"])
    password_fields: list[str] = Field(default_factory=lambda: ["password", "pass", "pwd"])
    success_status_code: int = Field(default=200, ge=100, le=599)
    success_response: ResponsePayload | None = None
    failure_status_code: int | None = Field(default=None, ge=100, le=599)


class SessionConfig(BaseModel):
    """Settings for the in-memory decoy sessions issued after a fake login."""

    ttl_seconds: int = Field(default=1800, gt=0)
    max_sessions: int = Field(default=1000, gt=0)
    cookie_name: str = Field(default="session", min_length=1)
    cookie_secure: bool = False
    token_format: Literal["opaque", "jwt"] = "opaque"
    issuer: str = Field(default="api", min_length=1)


class EndpointConfig(BaseModel):
    """Configuration for a single decoy API endpoint defined in YAML."""

    path: str
    method: str = "GET"
    status_code: int = Field(default=200, ge=100, le=599)
    response: ResponsePayload = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    login: LoginConfig | None = None
    requires_auth: bool = False
    roles: list[str] | None = None
    unauthorized_status_code: int = Field(default=401, ge=100, le=599)
    unauthorized_response: ResponsePayload = Field(
        default_factory=lambda: {"error": "Authentication required"}
    )
    forbidden_status_code: int = Field(default=403, ge=100, le=599)
    forbidden_response: ResponsePayload = Field(
        default_factory=lambda: {"error": "Insufficient privileges"}
    )
    authenticated_response: ResponsePayload | None = None

    @field_validator("path")
    @classmethod
    def ensure_leading_slash(cls, value: str) -> str:
        """Ensure endpoint paths always start with '/'."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Endpoint path cannot be empty")
        if not cleaned.startswith("/"):
            return f"/{cleaned}"
        return cleaned

    @field_validator("method")
    @classmethod
    def normalize_method(cls, value: str) -> str:
        """Normalize and validate HTTP method."""
        upper = value.strip().upper()
        if upper not in SUPPORTED_METHODS:
            raise ValueError(f"Unsupported HTTP method: {value}")
        return upper

    @model_validator(mode="after")
    def check_auth_options(self) -> "EndpointConfig":
        """Reject ambiguous combinations of login and auth requirements."""
        if self.login is not None and (self.requires_auth or self.roles):
            raise ValueError("An endpoint cannot be both a login and require auth")
        return self


class FallbackConfig(BaseModel):
    """Response configuration for undefined endpoints."""

    status_code: int = Field(default=404, ge=100, le=599)
    response: dict[str, Any] | list[Any] | str = Field(
        default_factory=lambda: {"error": "Endpoint not found"}
    )


class DetectionConfig(BaseModel):
    """Thresholds and settings for rule-based attack detection."""

    login_path: str = "/login"
    login_threshold: int = Field(default=5, gt=0)
    login_window_seconds: int = Field(default=60, gt=0)
    enumeration_threshold: int = Field(default=5, gt=1)
    enumeration_window_seconds: int = Field(default=60, gt=0)

class ServerConfig(BaseModel):
    """Configuraton for honeypot server settings"""
    max_body_size: int = Field(default=1024 * 1024, gt=0)  # Default to 1 MB
    headers: dict[str, str] = Field(default_factory=dict)


class CustomerProfile(BaseModel):
    industry: str = Field(min_length=1, pattern=r"\S")
    technology_stack: list[str] = Field(min_length=1)

    @field_validator("technology_stack")
    @classmethod
    def clean_stack(cls, values: list[str]) -> list[str]:
        cleaned = [value.strip().casefold() for value in values]
        if "" in cleaned:
            raise ValueError("Technology names must contain text")
        return list(dict.fromkeys(cleaned))


class HoneypotConfig(BaseModel):
    """Top-level configuration parsed from endpoints YAML."""

    customer_profile: CustomerProfile | None = None
    server: ServerConfig = Field(default_factory=ServerConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    session: SessionConfig = Field(default_factory=SessionConfig)
    fallback: FallbackConfig = Field(default_factory=FallbackConfig)
    endpoints: list[EndpointConfig] = Field(default_factory=list)

    @field_validator("endpoints")
    @classmethod
    def validate_unique_endpoints(cls, endpoints: list[EndpointConfig]) -> list[EndpointConfig]:
        """Ensure no duplicate endpoint paths and methods exist."""
        seen = set()
        for endpoint in endpoints:
            key = (endpoint.path.rstrip("/") or "/", endpoint.method)
            if key in seen:
                raise ValueError(f"Duplicate endpoint: {endpoint.method} [{endpoint.path}]")
            seen.add(key)
        return endpoints


class RequestEvent(BaseModel):
    """Normalized incoming HTTP request passed from Server to Logger/Detector."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    client_ip: str = "unknown"
    method: str
    path: str
    query_params: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    is_defined_endpoint: bool = False
    status_code: int = 404

    @field_validator("timestamp")
    @classmethod
    def ensure_timezone_aware(cls, value: datetime) -> datetime:
        """Treat naive timestamps as UTC so storage comparisons stay consistent."""
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value


class DetectionResult(BaseModel):
    """Single rule-based detection match for a RequestEvent."""

    label: str
    matched_rule: str
    detail: str
