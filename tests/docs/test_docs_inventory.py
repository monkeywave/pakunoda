"""The documentation site stays in step with the code it documents (offline)."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import gen_cli_reference
import gen_layout_tables
import gen_symbol_index
import gen_thresholds
import inventory
import pytest
from _generated import stale_pages
from front_matter import front_matter_lists

from pakunoda.arch.registry import registered_archs
from pakunoda.core.layout_claims import CRED_ID_MEMBERS
from pakunoda.symbol_synthesis.symbol_sets import COMPLETION_TARGETS

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from pathlib import Path

#: Internal notes kept out of the site; they are not held to the site's rules.
PRIVATE_PAGES = frozenset(
    {"g_tasks.md", "cold_cache_benchmark_guide.md", "GROUND_TRUTH_HARNESS.md"}
)
FORBIDDEN_TOKENS = ("/Users/", "~/Downloads", "ownCloud", "illegal-cat")
#: The page templates, whose front matter a new page is copied from.
TEMPLATE_DIR = inventory.DOCS_ROOT / "_tools" / "templates"
POPULATION_SOURCE = (
    inventory.REPO_ROOT / "src" / "pakunoda" / "recovery" / "layout" / "population.py"
)


def _site_pages() -> list[Path]:
    return sorted(
        path
        for path in inventory.DOCS_ROOT.rglob("*.md")
        if "_tools" not in path.relative_to(inventory.DOCS_ROOT).parts
        and path.relative_to(inventory.DOCS_ROOT).as_posix() not in PRIVATE_PAGES
    )


def _item_pages() -> list[Path]:
    return [
        path
        for directory in (inventory.SYMBOL_PAGE_DIR, inventory.FIELD_PAGE_DIR)
        for path in inventory.existing_pages(directory)
    ]


# -- site against code -------------------------------------------------------


@pytest.mark.parametrize(
    ("expected_pages", "directory"),
    [
        (inventory.expected_symbol_pages, inventory.SYMBOL_PAGE_DIR),
        (inventory.expected_field_pages, inventory.FIELD_PAGE_DIR),
    ],
    ids=["symbols", "fields"],
)
def test_item_pages_match_the_inventory(
    expected_pages: Callable[[], Mapping[str, object]], directory: Path
) -> None:
    expected, existing = set(expected_pages()), inventory.existing_slugs(directory)
    assert not expected - existing, f"missing pages: {sorted(expected - existing)}"
    assert not existing - expected, f"pages for unknown items: {sorted(existing - expected)}"


@pytest.mark.parametrize("page", _item_pages(), ids=lambda p: p.name)
def test_front_matter_paths_exist(page: Path) -> None:
    lists = front_matter_lists(page.read_text(encoding="utf-8"))
    paths = lists.get("source", []) + lists.get("tests", [])
    missing = [path for path in paths if not (inventory.REPO_ROOT / path).exists()]
    assert not missing, missing


@pytest.mark.parametrize(
    "page", inventory.existing_pages(inventory.SYMBOL_PAGE_DIR), ids=lambda p: p.name
)
def test_symbol_pages_declare_a_technique(page: Path) -> None:
    assert front_matter_lists(page.read_text(encoding="utf-8")).get("technique"), page.name


@pytest.mark.parametrize(
    "page", _item_pages() + sorted(TEMPLATE_DIR.glob("*.md")), ids=lambda p: p.name
)
def test_front_matter_arch_names_registered_architectures(page: Path) -> None:
    """``arch:`` spells `ArchDefinition.name` (``x86_32``, never ``i386``)."""
    names = {arch.name for arch in registered_archs()}
    arches = front_matter_lists(page.read_text(encoding="utf-8")).get("arch", [])
    assert set(arches) <= names, f"unknown arch: {sorted(set(arches) - names)}"


@pytest.mark.parametrize(
    "generator",
    [gen_cli_reference, gen_layout_tables, gen_symbol_index, gen_thresholds],
    ids=lambda m: m.__name__,
)
def test_generated_pages_are_fresh(generator: object) -> None:
    stale = stale_pages(generator.render())  # type: ignore[attr-defined]
    assert not stale, f"re-run docs/_tools/{generator.__name__}.py: {stale}"  # type: ignore[attr-defined]


@pytest.mark.parametrize("page", _site_pages(), ids=lambda p: p.name)
def test_page_leaks_no_local_path(page: Path) -> None:
    text = page.read_text(encoding="utf-8")
    assert not [token for token in FORBIDDEN_TOKENS if token in text]


# -- inventory ---------------------------------------------------------------


def test_symbol_pages_cover_every_recovered_symbol_exactly_once() -> None:
    covered = [name for names in inventory.expected_symbol_pages().values() for name in names]
    assert sorted(covered) == sorted(inventory.all_recovered_symbols())


def test_completion_targets_are_all_documented() -> None:
    assert COMPLETION_TARGETS.issubset(inventory.all_recovered_symbols())


def test_family_members_are_recovered_symbols() -> None:
    for slug, names in inventory.SYMBOL_FAMILIES.items():
        assert names <= inventory.all_recovered_symbols(), slug


def test_sys_call_table_family_carries_its_compat_twins() -> None:
    family = inventory.expected_symbol_pages()["sys_call_table"]
    assert {"sys_call_table", "ia32_sys_call_table", "x32_sys_call_table"} <= family


def test_derived_rules_link_to_symbol_pages() -> None:
    assert set(inventory.DERIVED_RULE_SYMBOLS.values()) <= set(inventory.expected_symbol_pages())


def test_derived_symbols_need_no_hand_entry() -> None:
    assert inventory.DERIVED_SYMBOLS.issubset(inventory.all_recovered_symbols())
    assert not inventory.DERIVED_SYMBOLS & inventory.SYMBOL_EXTRAS


def test_ordinal_rule_members_each_get_a_page() -> None:
    pages = inventory.expected_field_pages()
    for member in ("real_cred", "cred", "real_parent", "parent", "group_leader", "mmlist"):
        struct = "mm_struct" if member == "mmlist" else "task_struct"
        assert f"{struct}.{member}" in pages


def test_rule_members_prefers_ordinal_names() -> None:
    rule = next(r for r in inventory.ANCHOR_RULES if r.member == "group_leader")
    assert inventory.rule_members(rule) == ("real_parent", "parent", "group_leader")


def test_population_fields_match_population_claims() -> None:
    literal = set(re.findall(r'_claim\(\s*"(\w+)",\s*"(\w+)"', POPULATION_SOURCE.read_text()))
    declared = set(inventory.POPULATION_FIELDS)
    # `_promote_anchors` re-claims anchor-leg fields once the ring agrees.
    documented = {(page.struct, page.member) for page in inventory.expected_field_pages().values()}
    assert literal <= documented
    assert declared - literal <= {("cred", name) for name in CRED_ID_MEMBERS}


def test_field_legs() -> None:
    pages = inventory.expected_field_pages()
    assert pages["task_struct.comm"].leg == "anchor"
    assert pages["task_struct.pid"].leg == "population"
    assert pages["task_struct.__size"].leg == "size"


@pytest.mark.parametrize(
    ("struct", "member", "emitted"),
    [
        ("task_struct", "pid", True),
        ("task_struct", "__size", True),
        ("task_struct", "sched_class", False),
        ("cred", "euid", True),
        ("cred", "user_ns", False),
        ("cred", "__size", True),
        ("list_head", "prev", True),
        ("nsproxy", "net_ns", False),
        ("nsproxy", "__size", False),
    ],
)
def test_is_emitted_to_isf(struct: str, member: str, emitted: bool) -> None:
    assert inventory.is_emitted_to_isf(struct, member) is emitted


def test_existing_slugs_ignores_index(tmp_path: Path) -> None:
    for name in ("index.md", "init_mm.md", "task_struct.pid.md", "notes.txt"):
        (tmp_path / name).write_text("x")
    assert inventory.existing_slugs(tmp_path) == {"init_mm", "task_struct.pid"}
    assert inventory.existing_slugs(tmp_path / "absent") == set()
