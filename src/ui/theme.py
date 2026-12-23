"""Restrained dark monospace palette with full NO_COLOR / SSH / plain-TTY support."""

from __future__ import annotations

import os
import sys

# Restrained security-workstation palette
COLOR_BG = "#0f1419"
COLOR_SURFACE = "#151b23"
COLOR_BORDER = "#2a3441"
COLOR_TEXT = "#d8dee9"
COLOR_MUTED = "#7e8a9a"
COLOR_OK = "#4ade80"       # restrained green
COLOR_WARN = "#fbbf24"     # restrained amber
COLOR_CRIT = "#f87171"     # restrained red
COLOR_INFO = "#93c5fd"     # muted steel blue


def color_enabled(no_color_flag: bool = False) -> bool:
    """Respect --no-color, NO_COLOR env var, TERM=dumb, and non-TTY output."""
    if no_color_flag:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    return bool(sys.stdout.isatty())


def has_rich() -> bool:
    try:
        import rich  # noqa: F401
        return True
    except ImportError:
        return False


def severity_tag(severity: str) -> str:
    sev = severity.lower()
    if sev == "high":
        return "HIGH"
    if sev == "medium":
        return "MED "
    if sev == "low":
        return "LOW "
    return "INFO"


def severity_rich_style(severity: str) -> str:
    sev = severity.lower()
    if sev == "high":
        return f"bold {COLOR_CRIT}"
    if sev == "medium":
        return COLOR_WARN
    if sev == "low":
        return COLOR_OK
    return COLOR_MUTED
