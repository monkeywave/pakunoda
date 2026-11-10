"""The expected per-item documentation pages, derived from Pakunoda's own registries.

One source of truth for the docs generators and for ``tests/docs``: a page under
``docs/no-kallsyms/symbols/`` or ``docs/no-btf/fields/`` must name something the
code recovers, and everything the code recovers must have a page.

* Symbol pages come from `symbol_sets.COMPLETION_TARGETS`, the layout leg's
  `derived.DERIVED_RULES` names and `SYMBOL_EXTRAS` (names recovered after the
  merge or by the init_task finder). Members of one `SYMBOL_FAMILIES` entry share
  a page (derived from the families' ``docs_slug``); every other name gets its own.
* Field pages come from `rules.ANCHOR_RULES` (each ordinal-named member is its
  own page), the population pins (`POPULATION_FIELDS`) and `SIZE_FIELDS`.

Slugs are file stems: ``<symbol>`` or ``<family>`` for symbols, ``<struct>.<member>``
for fields.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pakunoda.generators.vmcoreinfo_types import EMITTED_LAYOUT_MEMBERS, EMITTED_SIZED_STRUCTS
from pakunoda.recovery.fingerprints import NEVER_ASSIGNED_SIGNATURES
from pakunoda.recovery.layout.derived import DERIVED_RULES
from pakunoda.recovery.layout.population import POPULATION_PINS, STRIDE_STRUCT
from pakunoda.recovery.layout.rules import ANCHOR_RULES, AnchorRule
from pakunoda.symbol_synthesis.families import FAMILIES
from pakunoda.symbol_synthesis.symbol_sets import COMPLETION_TARGETS

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_ROOT = REPO_ROOT / "docs"
SYMBOL_PAGE_DIR = DOCS_ROOT / "no-kallsyms" / "symbols"
FIELD_PAGE_DIR = DOCS_ROOT / "no-btf" / "fields"

#: Recovered outside the synthesis' completion targets and the derived rules: the
#: post-merge text-bound tiers, the banner and the init_task finder. (The other
#: recovered extras — page-table root, IDT, vDSO bound, ftrace module maps — are
#: completion targets already.)
SYMBOL_EXTRAS: frozenset[str] = frozenset({"_text", "_etext", "linux_banner", "init_task"})


def _synthesis_shared_pages() -> dict[str, frozenset[str]]:
    """``{docs_slug: names}`` from the synthesis' own `FAMILIES` rows that share a page."""
    pages: dict[str, frozenset[str]] = {}
    for family in FAMILIES:
        if family.docs_slug is not None:
            pages[family.docs_slug] = pages.get(family.docs_slug, frozenset()) | family.names
    return pages


#: Shared-page members no synthesis family declares: the compat syscall tables
#: (signature recovery) and the tracepoint-table carve bounds.
NON_SYNTHESIS_PAGE_MEMBERS: dict[str, frozenset[str]] = {
    "sys_call_table": frozenset(signature.symbol for signature in NEVER_ASSIGNED_SIGNATURES),
    "tracepoints_ptrs": frozenset({"__start___tracepoints_ptrs", "__stop___tracepoints_ptrs"}),
}


def _merge_pages(*sources: dict[str, frozenset[str]]) -> dict[str, frozenset[str]]:
    merged: dict[str, frozenset[str]] = {}
    for source in sources:
        for slug, names in source.items():
            merged[slug] = merged.get(slug, frozenset()) | names
    return merged


#: Names recovered together, documented on one page each: the synthesis families'
#: ``docs_slug`` groups plus `NON_SYNTHESIS_PAGE_MEMBERS`. Members outside the
#: completion targets are recovered symbols too; see `all_recovered_symbols`.
SYMBOL_FAMILIES: dict[str, frozenset[str]] = _merge_pages(
    _synthesis_shared_pages(), NON_SYNTHESIS_PAGE_MEMBERS
)

#: The population pins' fields (`population.POPULATION_PINS`): identified by an
#: invariant across the live task ring rather than a static anchor.
POPULATION_FIELDS: tuple[tuple[str, str], ...] = tuple(
    field for pin in POPULATION_PINS for field in pin.fields
)

#: Pseudo-member naming a struct's size claim (``sizes.py`` bound, population stride).
SIZE_MEMBER = "__size"
SIZE_FIELDS: tuple[tuple[str, str], ...] = ((STRIDE_STRUCT, SIZE_MEMBER),)

#: Layout-leg derived rules (`derived.DERIVED_RULES`, by rule letter) name symbols,
#: not fields, so they link to symbol pages instead of having field pages.
DERIVED_RULE_SYMBOLS: dict[str, str] = {
    rule.rule_id: rule.name for rule in sorted(DERIVED_RULES, key=lambda rule: rule.rule_id)
}

#: The symbols the derived rules recover; each is documented like any other.
DERIVED_SYMBOLS: frozenset[str] = frozenset(DERIVED_RULE_SYMBOLS.values())


@dataclass(frozen=True)
class FieldPage:
    """What the docs need to know about one recovered field."""

    struct: str
    member: str
    leg: str

    @property
    def slug(self) -> str:
        return f"{self.struct}.{self.member}"

    @property
    def emitted_to_isf(self) -> bool:
        return is_emitted_to_isf(self.struct, self.member)


def all_recovered_symbols() -> frozenset[str]:
    """Every symbol name that should be documented somewhere."""
    families = frozenset().union(*SYMBOL_FAMILIES.values())
    return COMPLETION_TARGETS | DERIVED_SYMBOLS | SYMBOL_EXTRAS | families


def expected_symbol_pages() -> dict[str, set[str]]:
    """``{slug: member names}`` for every expected no-kallsyms symbol page."""
    pages = {slug: set(names) for slug, names in SYMBOL_FAMILIES.items()}
    grouped = set().union(*SYMBOL_FAMILIES.values())
    for name in all_recovered_symbols() - grouped:
        pages[name] = {name}
    return dict(sorted(pages.items()))


def rule_members(rule: AnchorRule) -> tuple[str, ...]:
    """The members one anchor rule claims: its ordinal names, else its own member."""
    named = tuple(name for name in rule.ordinal or () if name is not None)
    return named or (rule.member,)


def is_emitted_to_isf(struct: str, member: str) -> bool:
    """True when the layout emitter writes this field into the ISF, not only run metadata.

    Read off the emitter's own `EMITTED_LAYOUT_MEMBERS` and `EMITTED_SIZED_STRUCTS`.
    """
    if member == SIZE_MEMBER:
        return struct in EMITTED_SIZED_STRUCTS
    return (struct, member) in EMITTED_LAYOUT_MEMBERS


def _field_sources() -> dict[tuple[str, str], str]:
    sources: dict[tuple[str, str], str] = {}
    for rule in ANCHOR_RULES:
        for member in rule_members(rule):
            sources.setdefault((rule.struct, member), "anchor")
    for field in POPULATION_FIELDS:
        sources.setdefault(field, "population")
    for field in SIZE_FIELDS:
        sources.setdefault(field, "size")
    return sources


def expected_field_pages() -> dict[str, FieldPage]:
    """``{slug: FieldPage}`` for every expected no-BTF field page."""
    pages = (FieldPage(struct, member, leg) for (struct, member), leg in _field_sources().items())
    return {page.slug: page for page in sorted(pages, key=lambda p: p.slug)}


def existing_pages(directory: Path) -> list[Path]:
    """The item pages in *directory*, sorted (``index.md`` excluded)."""
    if not directory.is_dir():
        return []
    return sorted(path for path in directory.glob("*.md") if path.stem != "index")


def existing_slugs(directory: Path) -> set[str]:
    """The page stems present in *directory* (``index.md`` excluded)."""
    return {path.stem for path in existing_pages(directory)}


if __name__ == "__main__":
    symbols, fields = expected_symbol_pages(), expected_field_pages()
    print(f"{len(symbols)} symbol pages")
    for slug, names in symbols.items():
        print(f"  {slug}: {', '.join(sorted(names))}")
    print(f"{len(fields)} field pages")
    for slug, page in fields.items():
        print(f"  {slug} [{page.leg}{', isf' if page.emitted_to_isf else ''}]")
