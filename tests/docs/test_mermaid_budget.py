"""Mermaid charts on the docs site stay within the size budget (offline)."""

from __future__ import annotations

from pathlib import Path

import inventory
import mermaid_budget
import pytest
from mermaid_budget import CONFIG_HEADER, measure

PENDING_FILE = inventory.DOCS_ROOT / "_tools" / "mermaid_pending.txt"


def _pending() -> frozenset[str]:
    lines = PENDING_FILE.read_text(encoding="utf-8").splitlines()
    return frozenset(line.strip() for line in lines if line.strip() and not line.startswith("#"))


def _site_pages_with_charts() -> list[Path]:
    return sorted(
        page
        for page in inventory.DOCS_ROOT.rglob("*.md")
        if "_tools" not in page.relative_to(inventory.DOCS_ROOT).parts
        and mermaid_budget.charts_in(page)
    )


def _slug(page: Path) -> str:
    return page.relative_to(inventory.DOCS_ROOT).as_posix()


@pytest.mark.parametrize("page", _site_pages_with_charts(), ids=_slug)
def test_chart_fits_budget_unless_pending(page: Path) -> None:
    problems = [
        f"line {chart.line}: {problem}"
        for chart in mermaid_budget.charts_in(page)
        for problem in chart.violations()
    ]
    if _slug(page) in _pending():
        assert problems, f"{_slug(page)} now fits: remove it from {PENDING_FILE.name}"
    else:
        assert not problems, problems


def test_pending_list_names_only_existing_pages() -> None:
    missing = [slug for slug in _pending() if not (inventory.DOCS_ROOT / slug).is_file()]
    assert not missing


def _chart(source: str) -> mermaid_budget.Chart:
    return measure(Path("page.md"), 1, source)


def test_small_chart_with_header_fits() -> None:
    body = "flowchart LR\n    A{read ok?} -->|yes| B(named)\n    A -->|no| X[declined]\n"
    chart = _chart(f"{CONFIG_HEADER}\n{body}")
    assert (chart.nodes, chart.diamonds, chart.violations()) == (3, 1, [])


def test_missing_header_is_a_violation() -> None:
    problems = _chart("flowchart TD\n    A --> B\n").violations()
    assert problems == ["missing the shared config: header"]


def test_long_diamond_label_and_too_many_nodes_are_reported() -> None:
    edges = "\n".join(f"    N{i} --> N{i + 1}" for i in range(9))
    diamond = "    D{BTF describes task_struct.cred?}"
    chart = _chart(f"{CONFIG_HEADER}\nflowchart TD\n{diamond}\n{edges}\n")
    assert chart.nodes == 11
    assert chart.longest_diamond_label == len("BTF describes task_struct.cred?")
    assert len(chart.violations()) == 2


def test_edge_labels_and_html_are_not_nodes() -> None:
    body = 'flowchart TD\n    A["two<br/>lines"] -- some text --> B\n    B -.->|maybe| C\n'
    chart = _chart(f"{CONFIG_HEADER}\n{body}")
    assert chart.nodes == 3


def test_sequence_diagrams_are_not_budgeted() -> None:
    assert _chart("sequenceDiagram\n    A->>B: hello\n").violations() == []
