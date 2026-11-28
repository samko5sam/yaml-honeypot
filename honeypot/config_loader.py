"""YAML configuration loader for the API honeypot (Person 1)."""

from __future__ import annotations

from pathlib import Path

import yaml

from honeypot.models import HoneypotConfig


def load_config(config_path: str | Path) -> HoneypotConfig:
    """Load and validate a honeypot YAML configuration file."""
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")

    with path.open("r", encoding="utf-8") as f:
        raw_data = yaml.safe_load(f) or {}

    return HoneypotConfig.model_validate(raw_data)
