"""Paths and defaults."""

from __future__ import annotations

import os
from pathlib import Path

DATA_ENV = "ANDROID_SECURITY_LAB_DATA"


def data_dir() -> Path:
    """$ANDROID_SECURITY_LAB_DATA, else the repository's git-ignored data/ directory."""
    override = os.environ.get(DATA_ENV)
    return Path(override) if override else Path(__file__).resolve().parents[3] / "data"


def targets_db() -> Path:
    return data_dir() / "targets.sqlite"
