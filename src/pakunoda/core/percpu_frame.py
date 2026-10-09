"""Which frame a per-CPU symbol is emitted in, and the base that frame needs.

Two sources name per-CPU variables by their byte offset into ``.data..percpu``:
the BTF DATASEC and the per-CPU half of the ``__ksymtab`` carve. Whether that
offset is already the value a profile carries is an architecture fact
(`ArchDefinition.percpu_symbols_zero_based`): on x86_64 it is, and everywhere
else the value is ``__per_cpu_start`` (link frame) plus the offset.

The base is not something BTF can supply, so this module *establishes* it from
the symbol table already assembled, from two kinds of evidence:

- a declared ``__per_cpu_start`` that is a kernel VA, and
- every per-CPU variable the table already places at a kernel VA -- on arm64
  the ``__ksymtab`` carve supplies 19 to 22 of these even under
  ``CONFIG_KALLSYMS=n``, because a per-CPU ``EXPORT_SYMBOL`` there is an
  ordinary address -- each implying ``base = VA - offset``.

The rule is deliberately strict, because the alternative to refusing is a
profile with two frames for one section (A6): all evidence must name one base,
there must be at least `MIN_EVIDENCE` pieces of it, and the base must be
page-aligned, since the generic ``PERCPU_SECTION`` macro aligns the section to
``PAGE_SIZE``. A refusal emits nothing, never offsets.

Pure: no dump access, no pipeline imports.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pakunoda.core.symbol_invariants import AddressClass

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.base import ArchDefinition

#: The linker symbol that opens ``.data..percpu`` (``PERCPU_INPUT``).
PERCPU_START_SYMBOL = "__per_cpu_start"

#: Fewest independent pieces of evidence a base needs. Two, so a single
#: witness -- one name collision between a BTF variable and an unrelated
#: kernel symbol -- can never set the frame on its own. Every arm64 corpus dump
#: has 19 or more, so the floor costs nothing measured.
MIN_EVIDENCE = 2


@dataclass(frozen=True)
class PercpuLinkBase:
    """The established ``__per_cpu_start``, or why none could be.

    *base* is None exactly when *refusal* is set. *declared* is the table's own
    ``__per_cpu_start`` when it was a kernel VA; *witnesses* maps each per-CPU
    variable already placed at a kernel VA to the base it implies.
    """

    base: int | None
    declared: int | None
    witnesses: Mapping[str, int] = field(default_factory=dict)
    refusal: str | None = None

    def as_record(self) -> dict[str, Any]:
        """The JSON-ready form a ``PipelineResult.metadata`` key stores."""
        return {
            "convention": "link-va",
            "base": None if self.base is None else hex(self.base),
            "declared": None if self.declared is None else hex(self.declared),
            "witnesses": len(self.witnesses),
            "refusal": self.refusal,
        }


def _placed_at_kernel_va(
    name: str,
    symbols: Mapping[str, int],
    classes: Mapping[str, AddressClass] | None,
    arch: ArchDefinition,
) -> int | None:
    """*name*'s value when the table holds it as a kernel VA, else None."""
    value = symbols.get(name)
    if value is None or not arch.is_kernel_va(value):
        return None
    if classes is not None and classes.get(name) is AddressClass.PERCPU_OFFSET:
        return None
    return value


def percpu_witness_bases(
    symbols: Mapping[str, int],
    classes: Mapping[str, AddressClass] | None,
    offsets: Mapping[str, int],
    arch: ArchDefinition,
) -> dict[str, int]:
    """``{name: VA - offset}`` for every *offsets* name already at a kernel VA."""
    witnesses: dict[str, int] = {}
    for name, offset in offsets.items():
        if name == PERCPU_START_SYMBOL:
            continue
        value = _placed_at_kernel_va(name, symbols, classes, arch)
        if value is not None:
            witnesses[name] = value - offset
    return witnesses


def _refusal(
    declared: int | None, witnesses: Mapping[str, int], arch: ArchDefinition
) -> str | None:
    """Why the evidence does not establish one base, or None when it does."""
    bases = set(witnesses.values()) | ({declared} if declared is not None else set())
    evidence = len(witnesses) + (declared is not None)
    if not bases:
        return (
            f"no {PERCPU_START_SYMBOL} and no per-CPU variable placed at a "
            "kernel VA to derive one from"
        )
    if len(bases) > 1:
        named = ", ".join(hex(b) for b in sorted(bases)[:4])
        return f"evidence names {len(bases)} different bases: {named}"
    if evidence < MIN_EVIDENCE:
        return f"only {evidence} piece of evidence; {MIN_EVIDENCE} required"
    (base,) = bases
    if base % arch.page_size:
        return f"base {base:#x} is not {arch.page_size:#x}-aligned"
    return None


def establish_percpu_link_base(
    symbols: Mapping[str, int],
    classes: Mapping[str, AddressClass] | None,
    offsets: Mapping[str, int],
    arch: ArchDefinition,
) -> PercpuLinkBase:
    """Establish ``__per_cpu_start`` in the table's frame, or say why not.

    *offsets* is ``{name: offset into .data..percpu}`` -- the BTF DATASEC's
    variables. See the module docstring for the rule.
    """
    declared = _placed_at_kernel_va(PERCPU_START_SYMBOL, symbols, classes, arch)
    witnesses = percpu_witness_bases(symbols, classes, offsets, arch)
    refusal = _refusal(declared, witnesses, arch)
    base = None
    if refusal is None:
        base = declared if declared is not None else next(iter(witnesses.values()))
    return PercpuLinkBase(base, declared, witnesses, refusal)


def rebase_percpu_offsets(offsets: Mapping[str, int], base: int) -> dict[str, int]:
    """Section offsets moved into the link frame: ``base + offset`` each."""
    return {name: base + offset for name, offset in offsets.items()}
