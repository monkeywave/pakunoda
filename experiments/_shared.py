"""Shared utilities for experiment scripts."""
from __future__ import annotations

from datetime import datetime, timezone


def tex_escape(s: str) -> str:
    """Escape LaTeX special characters."""
    return s.replace("_", r"\_").replace("&", r"\&").replace("%", r"\%")


def utc_timestamp() -> str:
    """Return current UTC time as ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()
