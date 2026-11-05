"""The expected per-item documentation pages, derived from Pakunoda's own registries.

One source of truth for the docs generators and for ``tests/docs``: a page under
``docs/no-kallsyms/symbols/`` or ``docs/no-btf/fields/`` must name something the
code recovers, and everything the code recovers must have a page.

* Symbol pages come from `symbol_sets.COMPLETION_TARGETS` plus `SYMBOL_EXTRAS`
  (names recovered after the merge or by the init_task / layout legs). Members of
  one `SYMBOL_FAMILIES` entry share a page; every other name gets its own.
* Field pages come from `rules.ANCHOR_RULES` (each ordinal-named member is its
  own page), the population pins (`POPULATION_FIELDS`) and `SIZE_FIELDS`.

Slugs are file stems: ``<symbol>`` or ``<family>`` for symbols, ``<struct>.<member>``
for fields.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pakunoda.core.layout_claims import CRED_ID_MEMBERS
from pakunoda.generators.vmcoreinfo_types import _TASK_MEMBER_TYPES
from pakunoda.recovery.fingerprints import NEVER_ASSIGNED_SIGNATURES
from pakunoda.recovery.ftrace_ops import FTRACE_PAIR
from pakunoda.recovery.layout.rules import ANCHOR_RULES, AnchorRule
from pakunoda.recovery.mount_hash import MOUNT_HASHTABLE, MOUNTPOINT_HASHTABLE
from pakunoda.recovery.proc_net import SEQ_AFINFO_SYMBOLS, SEQ_OPS_SYMBOLS
from pakunoda.symbol_synthesis.symbol_sets import (
    COMPLETION_TARGETS,
    SCHED_CLASS_SYMBOLS,
    TIMEKEEPING_SYMBOLS,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_ROOT = REPO_ROOT / "docs"
SYMBOL_PAGE_DIR = DOCS_ROOT / "no-kallsyms" / "symbols"
FIELD_PAGE_DIR = DOCS_ROOT / "no-btf" / "fields"

#: Recovered outside the synthesis' completion targets: the post-merge text-bound
#: tiers, the banner and page-table root, the init_task finder, the layout leg's
#: kthreadd hop, the tracepoint-table carve and the compat syscall tables.
SYMBOL_EXTRAS: frozenset[str] = frozenset(
    {
        "_text",
        "_etext",
        "linux_banner",
        "swapper_pg_dir",
        "kthreadd",
        "idt_table",
        "vdso_mapping",
        "init_task",
        "ftrace_mod_maps",
    }
)

#: Names recovered together, documented on one page each. Members outside the
#: completion targets (the ftrace pair, the tracepoint-table bounds, the compat
#: syscall tables) are recovered symbols too; see `all_recovered_symbols`.
SYMBOL_FAMILIES: dict[str, frozenset[str]] = {
    "sched_classes": SCHED_CLASS_SYMBOLS,
    "proc_net_seq": frozenset(SEQ_AFINFO_SYMBOLS) | frozenset(SEQ_OPS_SYMBOLS),
    "ftrace_ops": frozenset(FTRACE_PAIR),
    "sys_call_table": frozenset({"sys_call_table"})
    | frozenset(signature.symbol for signature in NEVER_ASSIGNED_SIGNATURES),
    "log_buf": frozenset({"log_buf", "log_buf_len"}),
    "mount_hash": frozenset({MOUNT_HASHTABLE, MOUNTPOINT_HASHTABLE}),
    "sockfs_ops": frozenset({"socket_file_ops", "sockfs_dentry_operations"}),
    "timekeeping": TIMEKEEPING_SYMBOLS,
    "tracepoints_ptrs": frozenset({"__start___tracepoints_ptrs", "__stop___tracepoints_ptrs"}),
}

#: The population pins (``recovery/layout/population.py`` ``_pin_*``): fields
#: identified by an invariant across the live task ring rather than a static anchor.
POPULATION_FIELDS: tuple[tuple[str, str], ...] = (
    ("task_struct", "pid"),
    ("task_struct", "tgid"),
    ("task_struct", "mm"),
    ("task_struct", "active_mm"),
    ("task_struct", "flags"),
    *(("cred", name) for name in CRED_ID_MEMBERS),
)

#: Pseudo-member naming a struct's size claim (``sizes.py`` bound, population stride).
SIZE_MEMBER = "__size"
SIZE_FIELDS: tuple[tuple[str, str], ...] = (("task_struct", SIZE_MEMBER),)

#: Layout-leg derived rules (``recovery/layout/derived.py`` C/D/E'/F) name symbols,
#: not fields, so they link to symbol pages instead of having field pages.
DERIVED_RULE_SYMBOLS: dict[str, str] = {
    "C": "init_cred",
    "D": "kthreadd",
    "E'": "init_files",
    "F": "init_mm",
}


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
    return COMPLETION_TARGETS | SYMBOL_EXTRAS | frozenset().union(*SYMBOL_FAMILIES.values())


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
    """True when the layout emitter writes this field into the ISF, not only run metadata."""
    if struct == "task_struct":
        return member in _TASK_MEMBER_TYPES or member == SIZE_MEMBER
    return struct == "cred" and member in CRED_ID_MEMBERS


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
