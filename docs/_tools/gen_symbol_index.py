"""Render the symbol table of ``docs/no-kallsyms/symbols/index.md``.

The page is hand-written except for the table between the ``symbol-table``
marker comments, which this script owns. Rows come from
``inventory.expected_symbol_pages()``; each row links its page and takes the
Technique and Architectures cells from that page's front-matter ``technique:``
and ``arch:`` lists. The technique family has no registry in the code, so the
page itself declares it; a page without either list fails the render (and so
``--check`` and ``tests/docs``).

Usage: ``python docs/_tools/gen_symbol_index.py [--check]``.
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from _generated import generated_banner, run
from front_matter import front_matter_lists
from inventory import SYMBOL_PAGE_DIR, expected_symbol_pages

if TYPE_CHECKING:
    from pathlib import Path

INDEX_PAGE = SYMBOL_PAGE_DIR / "index.md"
TABLE_START = "<!-- symbol-table:start -->"
TABLE_END = "<!-- symbol-table:end -->"
HEADER = ("| Page | Symbols covered | Technique | Architectures |", "|---|---|---|---|")


def front_matter_cell(page: Path, key: str) -> str:
    """The page's front-matter *key* list, comma-joined; a page without one is drift."""
    values = front_matter_lists(page.read_text(encoding="utf-8")).get(key)
    if not values:
        raise ValueError(f"{page} has no front-matter {key}: list")
    return ", ".join(values)


def page_architectures(page: Path) -> str:
    """The page's front-matter ``arch:`` list, comma-joined."""
    return front_matter_cell(page, "arch")


def page_technique(page: Path) -> str:
    """The page's front-matter ``technique:`` list (its technique families), comma-joined."""
    return front_matter_cell(page, "technique")


def symbol_row(slug: str, names: set[str]) -> str:
    """One table row: the linked page, its member symbols, technique and architectures."""
    members = ", ".join(f"`{name}`" for name in sorted(names))
    page = SYMBOL_PAGE_DIR / f"{slug}.md"
    technique, architectures = page_technique(page), page_architectures(page)
    return f"| [`{slug}`]({slug}.md) | {members} | {technique} | {architectures} |"


def render_table() -> str:
    """The generated block between the markers, banner included."""
    rows = (symbol_row(slug, names) for slug, names in expected_symbol_pages().items())
    banner = generated_banner(__file__)
    return banner + "\n".join((*HEADER, *rows)) + "\n"


def splice(text: str, table: str) -> str:
    """*text* with everything between the table markers replaced by *table*."""
    start = text.index(TABLE_START) + len(TABLE_START)
    end = text.index(TABLE_END)
    return text[:start] + "\n" + table + text[end:]


def render() -> dict[Path, str]:
    return {INDEX_PAGE: splice(INDEX_PAGE.read_text(encoding="utf-8"), render_table())}


if __name__ == "__main__":
    sys.exit(run(render, __doc__ or ""))
