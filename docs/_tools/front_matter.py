"""Read the YAML front matter of a docs page without a YAML dependency.

Pages carry flat keys only (``kernel_ref: v6.12``, ``arch: [x86_64]``, and block
lists for ``source:``/``tests:``), so a line parser is enough and keeps the docs
checks inside the dev extra's dependencies.
"""

from __future__ import annotations

FENCE = "---"


def front_matter_block(markdown: str) -> list[str]:
    """The lines between the opening and closing ``---``, or ``[]`` without front matter."""
    lines = markdown.splitlines()
    if not lines or lines[0].strip() != FENCE:
        return []
    for index, line in enumerate(lines[1:], start=1):
        if line.strip() == FENCE:
            return lines[1:index]
    return []


def _strip_comment(line: str) -> str:
    return line.split(" #", 1)[0].rstrip()


def _inline_list(value: str) -> list[str]:
    inner = value.strip()[1:-1]
    return [item.strip().strip("'\"") for item in inner.split(",") if item.strip()]


def front_matter_lists(markdown: str) -> dict[str, list[str]]:
    """Every front-matter key as a list of values (scalars become one-item lists)."""
    result: dict[str, list[str]] = {}
    key: str | None = None
    for raw in front_matter_block(markdown):
        line = _strip_comment(raw).strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("- ") and key is not None:
            result[key].append(line[2:].strip().strip("'\""))
            continue
        key, _, value = (part.strip() for part in line.partition(":"))
        if value.startswith("["):
            result[key] = _inline_list(value)
        else:
            result[key] = [value.strip("'\"")] if value else []
    return result
