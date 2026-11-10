"""The library docs quote the public API; these keep the quotes equal to the code."""

from __future__ import annotations

import ast
import re

import inventory

import pakunoda
from pakunoda import errors
from pakunoda.config import PUBLIC_CONFIG_FIELDS

LIBRARY = inventory.DOCS_ROOT / "library"


def _read(relative: str) -> str:
    return (LIBRARY / relative).read_text(encoding="utf-8")


def test_stability_page_quotes_the_package_all() -> None:
    match = re.search(r"`pakunoda\.__all__` is `(\[.*?\])`", _read("stability.md"), re.DOTALL)
    assert match is not None
    assert ast.literal_eval(match.group(1)) == pakunoda.__all__


def test_config_page_lists_the_public_fields() -> None:
    section = _read("api/config.md").split("## Fields for callers", 1)[1]
    first_cells = re.findall(r"^\| (`[^|]+`) \|", section, re.MULTILINE)
    documented = {name for cell in first_cells for name in re.findall(r"`(\w+)`", cell)}
    assert documented - {"Field"} == PUBLIC_CONFIG_FIELDS


def test_errors_page_documents_every_exception() -> None:
    members = re.findall(r"^        - (\w+)$", _read("api/errors.md"), re.MULTILINE)
    assert sorted(members) == errors.__all__
