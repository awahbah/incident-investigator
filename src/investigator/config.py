"""Configuration loader for Incident Investigator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_config(path: Path | str) -> dict[str, Any]:
    """Load and validate the YAML configuration file.

    Args:
        path: Path to the YAML config file.

    Returns:
        Parsed configuration dictionary.

    Raises:
        FileNotFoundError: If the config file does not exist.
        ValueError: If the config file is empty or malformed.
    """
    config_path = Path(path)

    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    raw = config_path.read_text()
    if not raw.strip():
        raise ValueError(f"Configuration file is empty: {config_path}")

    config = yaml.safe_load(raw)

    if not isinstance(config, dict):
        raise ValueError(f"Configuration must be a YAML mapping, got {type(config).__name__}")

    return config
