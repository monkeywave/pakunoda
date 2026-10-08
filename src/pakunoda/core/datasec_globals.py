"""Whole-image BTF DATASECs as a symbol source, anchored on already-known names.

pahole >= 1.28 can emit (behind its non-default ``global_var`` feature) a
``BTF_KIND_DATASEC`` for every ELF data section of vmlinux -- ``.data``,
``.bss``, ``.rodata``, ``.data..ro_after_init``, ... -- listing every global
variable in it at an offset *relative to the section start*.  No shipped kernel
enables this today; default builds emit only ``.data..percpu``, which pipeline
step 5.4e already handles.  When it does appear, it names every global even
under ``CONFIG_KALLSYMS_ALL=n``, which is why it is worth being ready for.

The offsets are useless until the section base is known, and BTF does not carry
it.  This module recovers each base from names the symbol table already holds:
each known variable ``v`` in section ``S`` proposes ``base(S) = addr(v) -
offset(v)``.  A base is accepted only when at least `MIN_AGREEING_ANCHORS`
distinct anchors propose exactly the same value *and no known variable proposes
a different one*; a single disagreement refuses the whole section, because one
wrong base mislabels every variable in it.

Pure: takes mappings, returns values, reads no memory.  The section objects are
typed structurally (`SectionVariables`) so ``core`` need not import
``parsers``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from collections.abc import Mapping, Set

#: The per-CPU section, handled by its own tier (pipeline step 5.4e) because its
#: offsets are what an ISF stores verbatim, not something to rebase.
PERCPU_SECTION_NAME = ".data..percpu"

#: Distinct anchors that must agree before a base is believed.  One anchor can
#: always be made consistent with itself; two independent ones agreeing to the
#: byte is the smallest coincidence that means something.
MIN_AGREEING_ANCHORS = 2

#: Linker-script markers sitting at the start of a section whose name does not
#: follow the ``__start_<name>`` convention.
_SECTION_START_MARKERS: dict[str, str] = {".data": "_sdata", ".bss": "__bss_start"}


class SectionVariables(Protocol):
    """What this module reads from a DATASEC: variable name -> section offset."""

    @property
    def variables(self) -> Mapping[str, int]: ...


@dataclass(frozen=True)
class DatasecAnchoring:
    """The verdict on one section's base: accepted with its anchors, or refused."""

    section: str
    base: int | None
    anchors: tuple[str, ...]
    refusal: str = ""

    @property
    def accepted(self) -> bool:
        return self.base is not None

    def as_record(self, adopted_count: int = 0) -> dict[str, object]:
        """The JSON-ready provenance entry for this section."""
        if self.base is None:
            return {"refusal": self.refusal, "anchors": list(self.anchors)}
        return {
            "base": self.base,
            "anchors": list(self.anchors),
            "adopted_count": adopted_count,
        }


def section_start_marker(section: str) -> str:
    """The linker symbol marking *section*'s first byte.

    ``_sdata`` and ``__bss_start`` by name; otherwise ``__start_`` plus the
    section name with its leading dots dropped and inner dots made underscores
    (``.rodata`` -> ``__start_rodata``).
    """
    if section in _SECTION_START_MARKERS:
        return _SECTION_START_MARKERS[section]
    return "__start_" + section.lstrip(".").replace(".", "_")


def candidate_datasecs(
    datasecs: Mapping[str, SectionVariables],
) -> dict[str, SectionVariables]:
    """Every non-per-CPU DATASEC that lists at least one variable.

    Empty on every default-built kernel, which is what lets the caller skip
    the tier at the cost of this one pass over a handful of section names.
    """
    return {
        name: section
        for name, section in datasecs.items()
        if name != PERCPU_SECTION_NAME and section.variables
    }


def _proposals(
    section: str,
    variables: Mapping[str, int],
    known: Mapping[str, int],
    excluded: Set[str],
) -> dict[str, int]:
    """Anchor name -> the base it proposes, marker included."""
    proposals = {
        name: known[name] - offset
        for name, offset in variables.items()
        if name in known and name not in excluded
    }
    marker = section_start_marker(section)
    if marker in known:
        proposals[marker] = known[marker]
    return proposals


def _judge(section: str, proposals: Mapping[str, int]) -> DatasecAnchoring:
    """Accept the one base every proposal agrees on, or refuse with the reason."""
    anchors = tuple(sorted(proposals))
    bases = set(proposals.values())
    if len(bases) > 1:
        conflict = ", ".join(f"{n}->{proposals[n]:#x}" for n in anchors)
        return DatasecAnchoring(section, None, anchors, f"anchors disagree: {conflict}")
    if len(anchors) < MIN_AGREEING_ANCHORS:
        reason = f"{len(anchors)} anchor(s), need {MIN_AGREEING_ANCHORS}"
        return DatasecAnchoring(section, None, anchors, reason)
    return DatasecAnchoring(section, bases.pop(), anchors)


def anchor_datasec_bases(
    datasecs: Mapping[str, SectionVariables],
    known: Mapping[str, int],
    *,
    ambiguous: Mapping[str, Set[str]] | None = None,
) -> dict[str, DatasecAnchoring]:
    """Judge a base for every candidate section from the *known* link-frame table.

    *ambiguous* maps a section to names it lists more than once; those can
    neither anchor nor be adopted, since the offset kept for them may belong to
    a different definition than the one *known* names.
    """
    ambiguous = ambiguous or {}
    verdicts: dict[str, DatasecAnchoring] = {}
    for name, section in candidate_datasecs(datasecs).items():
        excluded = ambiguous.get(name, frozenset())
        proposals = _proposals(name, section.variables, known, excluded)
        verdicts[name] = _judge(name, proposals)
    return verdicts


def adopt_datasec_globals(
    datasecs: Mapping[str, SectionVariables],
    bases: Mapping[str, DatasecAnchoring],
    known: Mapping[str, int] | None = None,
    *,
    ambiguous: Mapping[str, Set[str]] | None = None,
) -> dict[str, int]:
    """Name -> link VA for every variable of every accepted section.

    Skips names already in *known* (the caller only fills gaps), names a section
    lists more than once, and names two accepted sections place differently.
    """
    known = known or {}
    ambiguous = ambiguous or {}
    placed: dict[str, int] = {}
    contested: set[str] = set()
    for name, verdict in bases.items():
        if verdict.base is None or name not in datasecs:
            continue
        excluded = ambiguous.get(name, frozenset())
        for var, offset in datasecs[name].variables.items():
            if var in known or var in excluded:
                continue
            address = verdict.base + offset
            if placed.setdefault(var, address) != address:
                contested.add(var)
    return {var: addr for var, addr in placed.items() if var not in contested}


def adopted_counts(
    bases: Mapping[str, DatasecAnchoring],
    datasecs: Mapping[str, SectionVariables],
    adopted: Set[str],
) -> dict[str, int]:
    """How many of *adopted* each accepted section contributed."""
    return {
        name: sum(1 for var in datasecs[name].variables if var in adopted)
        for name, verdict in bases.items()
        if verdict.accepted and name in datasecs
    }
