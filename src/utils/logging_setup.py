"""Structured logging setup that stays safe in both CLI and TUI modes."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

_CONFIGURED = False


def get_logger(name: str = "npa") -> logging.Logger:
    return logging.getLogger(name)


def configure_logging(
    level: str = "WARNING",
    log_file: Path | None = None,
    stderr: bool = True,
) -> logging.Logger:
    """Configure root `npa` logger without polluting TUI screen output when stderr=False."""
    global _CONFIGURED
    logger = logging.getLogger("npa")
    numeric = getattr(logging, level.upper(), logging.WARNING)
    logger.setLevel(numeric)

    if _CONFIGURED:
        logger.handlers.clear()

    formatter = logging.Formatter(
        fmt="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )

    if stderr:
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setFormatter(formatter)
        logger.addHandler(stream_handler)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    if not logger.handlers:
        logger.addHandler(logging.NullHandler())

    logger.propagate = False
    _CONFIGURED = True
    return logger
