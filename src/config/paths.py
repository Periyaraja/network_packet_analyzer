"""Cross-platform local workspace path resolution for Periyaraja's personal lab."""

from __future__ import annotations

import os
import platform
from pathlib import Path


def get_npa_home() -> Path:
    """Return the local directory storing SQLite state, profiles, and reports.

    Respects `NPA_HOME` if set (useful for tests and portable installations).
    Never uploads data externally.
    """
    override = os.environ.get("NPA_HOME", "").strip()
    if override:
        base = Path(override).expanduser()
    elif platform.system() == "Windows":
        appdata = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        base = Path(appdata) / "npa" if appdata else Path.home() / ".npa"
    else:
        xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
        base = (Path(xdg_data) / "npa") if xdg_data else (Path.home() / ".local" / "share" / "npa")
    base.mkdir(parents=True, exist_ok=True)
    return base


def get_workspace_db_path() -> Path:
    return get_npa_home() / "workspace.db"


def get_reports_dir() -> Path:
    path = get_npa_home() / "reports"
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_captures_dir() -> Path:
    path = get_npa_home() / "captures"
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_logs_dir() -> Path:
    path = get_npa_home() / "logs"
    path.mkdir(parents=True, exist_ok=True)
    return path
