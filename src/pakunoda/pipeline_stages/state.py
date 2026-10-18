"""Frozen hand-off records between `Pipeline._execute`'s stages.

Each record is what one stage gives the next, named, instead of a growing set
of locals in one long method. They are frozen *bindings*: the dicts a
`SymbolTable` holds are still merged into in place by every tier, because the
emitted ISF's symbol order is their insertion order and
``result.metadata[SYMBOL_ALIASES_KEY]`` publishes `SymbolTable.aliased` by
reference. A stage that rebinds a field (the de-shift replaces ``symbols``)
does so with `dataclasses.replace`, never by mutating the record.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.scan_result import ScanResult
    from pakunoda.core.symbol_invariants import AddressClass
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFDataSec, BTFTypeTable


@dataclass(frozen=True)
class Discovery:
    """What discovery settled: the architecture, and where BTF is worth seeking."""

    arch: ArchDefinition | None
    narrowed_regions: list[tuple[int, int]]


@dataclass(frozen=True)
class BtfTypes:
    """The type side of the run.

    *table* may be a research table standing in for BTF (Mode C), so
    *witness* is the same table only when it is real BTF and None otherwise.
    *table* is None only where `select_btf` chose nothing from what parsed.
    """

    results: list[ScanResult]
    table: BTFTypeTable | None
    witness: BTFTypeTable | None
    percpu: BTFDataSec | None


@dataclass(frozen=True)
class SymbolTable:
    """The run's shared symbol dicts, merged into in place by every tier."""

    symbols: dict[str, int]
    classes: dict[str, AddressClass]
    aliased: dict[str, str]


@dataclass(frozen=True)
class KernelFrame:
    """The symbol table together with the frame the kallsyms stage placed it in."""

    table: SymbolTable
    kallsyms_results: list[ScanResult]
    kaslr_shift: int
    vmcoreinfo_candidates: list[ScanResult] | None


@dataclass(frozen=True)
class Demand:
    """What the data-symbol recovery is asked for on this run."""

    running_release: str | None
    init_task_known: bool
    absent: frozenset[str]
    symbol_table_present: bool


@dataclass(frozen=True)
class Anchored:
    """The kernel frame plus the ``init_task`` anchor the synthesis produced.

    *arch* is the architecture the symbol tiers asserted they ran with, so the
    profile generation that follows takes it already proven non-None.
    """

    frame: KernelFrame
    init_task: InitTaskResult | None
    arch: ArchDefinition
