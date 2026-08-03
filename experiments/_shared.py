"""Shared utilities for experiment scripts."""
from __future__ import annotations

from datetime import datetime, timezone


def tex_escape(s: str) -> str:
    """Escape LaTeX special characters."""
    return s.replace("_", r"\_").replace("&", r"\&").replace("%", r"\%")


def utc_timestamp() -> str:
    """Return current UTC time as ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def cause_annotation(detail: str) -> str:
    """Render a plugin failure cause as a bracketed suffix, or '' when absent.

    Shared by the coverage runner's progress line and the ablation failure report
    so a cell is annotated identically in both and the two can be grepped against
    each other.
    """
    return f" [{detail}]" if detail else ""
