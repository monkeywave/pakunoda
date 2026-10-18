"""The ``--research`` tiers: Mode A acceleration, Mode C types, the symbol tier.

Every research run builds its `ResearchContext` the same way, through
`research_context`; the runners themselves stay imported lazily, inside the
function that runs them, so a run without ``--research`` never loads them.
Moved out of `pakunoda.pipeline`, which re-exports every name; none of these
calls a name the tests patch on that module.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from pakunoda.core.symbol_invariants import AddressClass
from pakunoda.pipeline_stages._log import LOGGER
from pakunoda.pipeline_stages.keys import RESEARCH_PROVENANCE
from pakunoda.pipeline_stages.symbol_table import _adopt_gap_symbols
from pakunoda.research.base import ResearchContext

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.config import PakunodaConfig
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.pipeline_stages.clock import _RunClock
    from pakunoda.pipeline_stages.result import PipelineResult
    from pakunoda.research.base import ResearchResult


#: Research-discovered symbols that name a physical address rather than a
#: virtual one. `research.structural.init_task_finder` reports where in the dump
#: it found "swapper/0", which is a file-frame location, so the kernel-image
#: floor is not a question that can be asked of it. It is the only such producer,
#: and one named entry here beats a field on `ResearchResult` for one case.
_PHYSICAL_RESEARCH_SYMBOLS = frozenset({"init_task_comm"})


def _research_symbol_class(name: str) -> AddressClass:
    """Return the address class of a research-discovered symbol."""
    if name in _PHYSICAL_RESEARCH_SYMBOLS:
        return AddressClass.PHYSICAL
    return AddressClass.KERNEL_IMAGE


def research_context(
    dump: MemoryDump,
    arch: ArchDefinition,
    config: PakunodaConfig,
    result: PipelineResult,
    *,
    btf_table: BTFTypeTable | None = None,
    symbols: dict[str, int] | None = None,
    carry_prior: bool = True,
) -> ResearchContext:
    """The `ResearchContext` every research run is handed, built one way.

    *carry_prior* pre-populates ``prior_research`` with the results earlier
    research runs left on *result*, grouped by algorithm in run order. Mode A
    runs first and passes False: it has nothing to carry.
    """
    context = ResearchContext(
        dump=dump,
        arch=arch,
        config=config,
        btf_table=btf_table,
        symbols={} if symbols is None else symbols,
        scan_results=list(result.scan_results),
        banner_bytes=result.banner_bytes,
        kernel_version=result.kernel_version,
    )
    if carry_prior:
        for r in result.research_results:
            context.prior_research.setdefault(r.algorithm_name, []).append(r)
    return context


def research_accelerate(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
) -> list[tuple[int, int]]:
    """Step 2.5: Run Mode A (ACCELERATE) research if enabled; the narrowed regions."""
    narrowed_scan_regions: list[tuple[int, int]] = []
    if not config.is_research_active("pointer_oracle") or arch is None:
        return narrowed_scan_regions
    from pakunoda.research.structural.pointer_oracle import PointerOracle

    clock.begin("research_accelerate")
    t0 = time.monotonic()
    accel_context = research_context(dump, arch, config, result, carry_prior=False)
    oracle = PointerOracle()
    accel_results = oracle.execute(accel_context)
    result.research_results.extend(accel_results)
    result.timings["research_accelerate"] = time.monotonic() - t0
    _collect_narrowed_regions(accel_results, narrowed_scan_regions)
    return narrowed_scan_regions


def _collect_narrowed_regions(
    accel_results: Sequence[ResearchResult], narrowed_scan_regions: list[tuple[int, int]]
) -> None:
    """Extract narrowed regions from results"""
    for r in accel_results:
        if r.narrowed_regions:
            narrowed_scan_regions.extend(r.narrowed_regions)
            LOGGER.info(
                "PointerOracle narrowed scan to %d regions",
                len(r.narrowed_regions),
            )


def research_mode_c(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
) -> BTFTypeTable | None:
    """Mode C: Try research structural analysis as BTF alternative."""
    if not config.research_enabled or arch is None:
        return None
    from pakunoda.research.research_type_table import ResearchTypeTable
    from pakunoda.research.runner import run_research

    LOGGER.info("BTF parse failed; attempting Mode C structural analysis")
    clock.begin("research_mode_c")
    t0_mc = time.monotonic()
    # Pre-populate prior research from earlier Mode A
    mode_c_context = research_context(dump, arch, config, result)
    mode_c_results = run_research(mode_c_context)
    result.research_results.extend(mode_c_results)
    result.timings["research_mode_c"] = time.monotonic() - t0_mc

    # Check if structural analysis discovered any types
    for r in mode_c_results:
        if r.discovered_types:
            return _adopt_mode_c_types(ResearchTypeTable(r.discovered_types), result)
    return None


def _adopt_mode_c_types(btf_table: BTFTypeTable, result: PipelineResult) -> BTFTypeTable:
    """Warn that the run's types are research-discovered, and hand the table back."""
    result.warnings.append(
        f"Using research-discovered types ({len(btf_table.structs)} structs)"
        " — no BTF available"
    )
    LOGGER.info(
        "Mode C: ResearchTypeTable with %d types",
        len(btf_table),
    )
    return btf_table


def run_research_tier(
    dump: MemoryDump,
    arch: ArchDefinition | None,
    config: PakunodaConfig,
    result: PipelineResult,
    clock: _RunClock,
    *,
    btf_table: BTFTypeTable | None,
    symbols: dict[str, int],
    symbol_classes: dict[str, AddressClass],
) -> None:
    """Step 5.6: Run research algorithms if enabled, and adopt what they found.

    The context is pre-populated with results from Mode A algorithms that
    already ran.
    """
    if not config.research_enabled or arch is None:
        return
    research_context_ = research_context(
        dump, arch, config, result, btf_table=btf_table, symbols=symbols
    )
    clock.begin("research")
    t0 = time.monotonic()
    from pakunoda.research.runner import run_research
    research_results = run_research(research_context_)
    result.research_results.extend(research_results)
    result.timings["research"] = time.monotonic() - t0
    _adopt_research_symbols(research_results, symbols, symbol_classes)


def _adopt_research_symbols(
    research_results: Sequence[ResearchResult],
    symbols: dict[str, int],
    symbol_classes: dict[str, AddressClass],
) -> None:
    """Merge any research-discovered symbols into symbols dict.

    Through `_adopt_gap_symbols` like every other tier below
    kallsyms: the gap-fill-only invariant is the one thing every
    tier must agree on, and a hand-rolled `not in` restates it
    where it cannot be enforced. The per-symbol line stays --
    the tier's own log names at most ten symbols and no
    addresses, and these are the addresses a recovery is debugged
    from.
    """
    for r in research_results:
        for name in _adopt_gap_symbols(
            symbols, r.discovered_symbols or {}, RESEARCH_PROVENANCE
        ):
            symbol_classes[name] = _research_symbol_class(name)
            LOGGER.info(
                "Research discovered symbol: %s = %#x",
                name, symbols[name],
            )
