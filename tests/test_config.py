
"""Tests for honeypot configuration validation (Person 1)."""

import pytest
from pydantic import ValidationError

from honeypot.models import (
    EndpointConfig,
    FallbackConfig,
    DetectionConfig,
    HoneypotConfig,
    ServerConfig
)


def test_invalid_endpoint_status_code():
    with pytest.raises(ValidationError):
        EndpointConfig(path="/users", status_code=999)


def test_optional_customer_profile():
    assert HoneypotConfig().customer_profile is None
    profile = {"industry": "finance", "technology_stack": [" PostgreSQL ", "postgresql"]}
    assert HoneypotConfig(customer_profile=profile).customer_profile.technology_stack == ["postgresql"]
    with pytest.raises(ValidationError):
        HoneypotConfig(customer_profile={**profile, "technology_stack": [" "]})


def test_empty_endpoint_path():
    with pytest.raises(ValidationError):
        EndpointConfig(path="")


def test_invalid_fallback_status_code():
    with pytest.raises(ValidationError):
        FallbackConfig(status_code=-1)


def test_negative_login_threshold():
    with pytest.raises(ValidationError):
        DetectionConfig(login_threshold=-5)


def test_invalid_login_window():
    with pytest.raises(ValidationError):
        DetectionConfig(login_window_seconds=0)


def test_duplicate_endpoints():
    with pytest.raises(ValidationError):
        HoneypotConfig(endpoints=[
            EndpointConfig(path="/users", method="GET"),
            EndpointConfig(path="/users", method="GET"),
        ])

def test_duplicate_endpoints_with_trailing_slash():
    with pytest.raises(ValidationError):
        HoneypotConfig(endpoints=[
            EndpointConfig(path="/users", method="GET"),
            EndpointConfig(path="/users/", method="GET"),
        ])

@pytest.mark.parametrize("size", [0, -1])
def test_invalid_max_body_size(size):
    with pytest.raises(ValidationError):
        ServerConfig(max_body_size=size)


def test_default_max_body_size():
    config = HoneypotConfig()
    assert config.server.max_body_size == 1024 * 1024
