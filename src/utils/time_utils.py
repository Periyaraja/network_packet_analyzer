"""Timestamp formatting and duration utilities."""

from __future__ import annotations

from datetime import datetime, timezone


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with second precision."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def epoch_to_iso(timestamp: float | None) -> str:
    """Convert Unix epoch seconds to a UTC ISO-8601 string with millisecond precision."""
    if timestamp is None:
        return "unknown"
    try:
        dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (OSError, OverflowError, ValueError):
        return "invalid"


def format_duration(seconds: float | None) -> str:
    """Format a duration in seconds into a concise human-readable string."""
    if seconds is None or seconds < 0:
        return "n/a"
    if seconds < 1.0:
        return f"{seconds * 1000:.1f} ms"
    if seconds < 60.0:
        return f"{seconds:.2f} s"
    minutes, rem = divmod(seconds, 60.0)
    if minutes < 60.0:
        return f"{int(minutes)}m {rem:.1f}s"
    hours, minutes = divmod(minutes, 60.0)
    return f"{int(hours)}h {int(minutes)}m {rem:.0f}s"


def format_bytes(count: int) -> str:
    """Format a byte count using binary IEC units."""
    value = float(max(0, count))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{int(count)} B"
