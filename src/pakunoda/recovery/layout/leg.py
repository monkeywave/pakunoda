"""The layout-recovery leg: Tier A/B reads, anchors, population, merge -- once.

`run_layout_legs` is the memory-facing half of `Pipeline._try_layout_types`.
It takes the Tier A reads the pipeline has already proven on ``init_task``
and runs the two solvers in the order their evidence allows: the static
anchors first (on Tier B when the page-table walk proved itself, else on
Tier A alone), then the ring population, which needs Tier B because the
tasks it samples live in the direct map, not the image. The two outputs
go through `merge_layout_claims`, and everything -- claims, refusals, both
read reports and the per-stage timings -- comes back in one `LayoutLegRun`
that serialises itself for ``PipelineResult.metadata``.

Between the two solvers sits the one in-image witness the leg owns, the
declaration-order check of `order`, run as its own stage: when the EXACT
``task_struct`` pins contradict upstream declaration order,
``CONFIG_RANDSTRUCT`` is suspected, the anchors' ORDINAL claims are withheld
from the merge (each withheld rule named in a refusal of its own) and the
population leg is skipped, because both tiers assume that order.

Between the walker and the anchors sits the "derive" stage: names a
text-only kallsyms lacks (``init_cred``, kthreadd's task) are derived from
memory by `derive_instances`, and a page-table root the walker derived from
``init_mm`` is handed on as ``swapper_pg_dir``. Every derivation is gap-only,
so a table that names those symbols sees exactly what it saw before.

No gate lives here. Whether the leg may run at all (config, kallsyms
regime, RANDSTRUCT seen in an IKCONFIG blob, a placed ``init_task``) is the
pipeline's question; this module answers only "what do the solvers say
about this image".
"""

from __future__ import annotations

import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING, Any

from pakunoda.core.layout_claims import LayoutTier
from pakunoda.recovery.layout.anchors import recover_static_anchors
from pakunoda.recovery.layout.derived import derive_instances
from pakunoda.recovery.layout.merge import merge_layout_claims, tightest_bound
from pakunoda.recovery.layout.order import check_declaration_order
from pakunoda.recovery.layout.population import recover_population_layout
from pakunoda.recovery.layout.reads import (
    DTB_SYMBOL,
    ImageReads,
    ImageReadsReport,
    WalkerReads,
    WalkerReadsReport,
    first_named_dtb,
    walker_reads_for,
)

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.layout_claims import LayoutClaim
    from pakunoda.recovery.layout.derived import Derivation, DerivedInstances
    from pakunoda.recovery.module_symbols import WordReads

    #: One solver's answer: its claims and its refusals.
    _Solved = tuple[tuple[LayoutClaim, ...], tuple[str, ...]]

#: The refusal recorded when Tier B declined and the population leg could not run.
POPULATION_NEEDS_WALKER_REFUSAL = (
    "population leg skipped: the page-table walk declined, and the task ring "
    "lives outside the kernel image"
)

#: One refusal per ORDINAL rule the order witness withholds; the braces are literal.
ORDINAL_WITHHELD_REFUSAL = "{struct}.{{{members}}}: withheld -- declaration order contradicted"


@dataclass(frozen=True)
class LayoutLegRun:
    """Everything one run of the solvers produced, ready to be recorded."""

    claims: tuple[LayoutClaim, ...]
    refusals: tuple[str, ...]
    anchors: tuple[LayoutClaim, ...]
    population: tuple[LayoutClaim, ...]
    image_report: ImageReadsReport
    walker_report: WalkerReadsReport
    timings: Mapping[str, float]
    derived: tuple[Derivation, ...] = ()

    def to_metadata(self) -> dict[str, Any]:
        """JSON-serialisable record: per-claim provenance, refusals, reads, timings."""
        return {
            "claims": [claim_record(claim) for claim in self.claims],
            "refusals": list(self.refusals),
            "reads": {
                "image": report_record(self.image_report),
                "walker": report_record(self.walker_report),
            },
            "timings": dict(self.timings),
            "derived": [derivation_record(record) for record in self.derived],
        }


def derivation_record(derivation: Derivation) -> dict[str, Any]:
    """One derived instance as the metadata carries it: every field but the timing."""
    return {key: value for key, value in asdict(derivation).items() if key != "seconds"}


def claim_record(claim: LayoutClaim) -> dict[str, Any]:
    """One claim as the metadata carries it: every field, the tier by value."""
    return {
        "struct": claim.struct,
        "member": claim.member,
        "offset": claim.offset,
        "width": claim.width,
        "tier": claim.tier.value,
        "source": claim.source,
        "witnesses": claim.witnesses,
        "evidence": list(claim.evidence),
    }


def report_record(report: ImageReadsReport | WalkerReadsReport) -> dict[str, Any]:
    """A reads report as plain data, enum checks spelled by name."""
    return {
        key: (value.name if isinstance(value, Enum) else value)
        for key, value in asdict(report).items()
    }


def anchor_offsets(claims: tuple[LayoutClaim, ...]) -> dict[tuple[str, str], int]:
    """``(struct, member) -> offset`` for every member claim, as the population leg takes them."""
    return {
        (claim.struct, claim.member): claim.offset
        for claim in claims
        if claim.member is not None and claim.offset is not None
    }


def size_bound(claims: tuple[LayoutClaim, ...], struct: str) -> int | None:
    """The tightest BOUND width claimed for ``struct``, or None (`tightest_bound`)."""
    bound = tightest_bound(claims, struct)
    return None if bound is None else bound.width


class _Stopwatch:
    """Per-stage wall time, in the order the stages ran."""

    def __init__(self) -> None:
        self.timings: dict[str, float] = {}

    @contextmanager
    def stage(self, name: str) -> Iterator[None]:
        """Time the enclosed block as *name*, recorded even when it raises."""
        started = time.monotonic()
        try:
            yield
        finally:
            self.timings[name] = time.monotonic() - started


#: The address widths to try, in order; None means the architecture's default.
VaBitsSpec = tuple[int | None, ...]


def _widths(va_bits: VaBitsSpec) -> tuple[int | None, ...]:
    """*va_bits* as the ordered tuple of widths to try; never empty."""
    return va_bits or (None,)


def _walker(
    image: ImageReads,
    symbols: Mapping[str, int],
    init_task_phys: int,
    va_bits: tuple[int | None, ...],
    page_size: int | None,
) -> tuple[WalkerReads | None, WalkerReadsReport]:
    """The first width whose walk passes its self-test, else the last width's report.

    x86_64 states LA57 in its note where arm64 states ``VA_BITS``, and a
    4-level walk on a 5-level root fails the self-test rather than lying, so
    the caller lists every width it has reason to believe and the first that
    reproduces ``init_task``'s mapping is the one Tier B is built on.
    """
    walker, report = None, None
    for width in va_bits:
        walker, report = walker_reads_for(
            image, symbols, init_task_phys, va_bits=width, page_size=page_size
        )
        if walker is not None:
            break
    assert report is not None  # `_widths` never yields an empty tuple
    return walker, report


def _order_witness(anchors: tuple[LayoutClaim, ...]) -> _Solved:
    """The anchors the later stages may see, and the witness's refusals.

    All of them and no refusal when the EXACT pins respect declaration order.
    On a violation (`check_declaration_order`) the assumption behind every
    ORDINAL assignment is unsafe on this build, so those claims are withheld
    and each withheld rule is named after the witness sentence; the EXACT
    pins and the BOUND sizes never relied on the order and stay.
    """
    violation = check_declaration_order(anchors)
    if violation is None:
        return anchors, ()
    withheld = tuple(c for c in anchors if c.tier is LayoutTier.ORDINAL)
    admitted = tuple(c for c in anchors if c.tier is not LayoutTier.ORDINAL)
    return admitted, (violation, *_withheld_refusals(withheld))


def _withheld_refusals(withheld: tuple[LayoutClaim, ...]) -> Iterator[str]:
    """One line per struct whose ORDINAL members were withheld, members in claim order."""
    members: dict[str, list[str]] = {}
    for claim in withheld:
        if claim.member is not None:
            members.setdefault(claim.struct, []).append(claim.member)
    for struct, names in members.items():
        yield ORDINAL_WITHHELD_REFUSAL.format(struct=struct, members=",".join(names))


def _solver_kwargs(derived: DerivedInstances, symbols: Mapping[str, int]) -> dict[str, Any]:
    """The anchors' ``derived_names``/``kthreadd`` keywords: names kallsyms lacks, kthreadd's VA."""
    derived_names = frozenset(derived.names) - symbols.keys()
    return {"derived_names": derived_names, "kthreadd": derived.kthreadd}


def _dtb_va(
    symbols: Mapping[str, int], arch: ArchDefinition, walker_report: WalkerReadsReport
) -> int | None:
    """The runtime page-table root: the first `dtb_symbols` name kallsyms has, else derived.

    A named root (``swapper_pg_dir``, or x86_64's ``init_top_pgt`` spellings)
    wins over the one the walker derived from ``init_mm``; None when neither.
    """
    named = first_named_dtb(arch, symbols)
    return named if named is not None else walker_report.derived_pgd_va


def _derive(
    reads: WordReads,
    image: ImageReads,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    walker_report: WalkerReadsReport,
) -> DerivedInstances:
    """`derive_instances`' answer, its names led by the walker's derived ``swapper_pg_dir``."""
    instances = derive_instances(
        reads=reads, arch=arch, symbols=symbols, image=image,
        dtb_va=_dtb_va(symbols, arch, walker_report),
    )
    pgd_va = walker_report.derived_pgd_va
    dtb_name = {} if pgd_va is None else {DTB_SYMBOL: pgd_va}
    return replace(instances, names={**dtb_name, **instances.names})


def _population(
    walker: WalkerReads | None,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    anchors: tuple[LayoutClaim, ...],
) -> tuple[tuple[LayoutClaim, ...], tuple[str, ...]]:
    """The population leg's answer, or the refusal that kept it from running."""
    if walker is None:
        return (), (POPULATION_NEEDS_WALKER_REFUSAL,)
    return recover_population_layout(
        reads=walker,
        arch=arch,
        symbols=symbols,
        anchors=anchor_offsets(anchors),
        task_struct_bound=size_bound(anchors, "task_struct"),
    )


def _solve(
    clock: _Stopwatch,
    image: ImageReads,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    init_task_phys: int,
    kernel_version: str | None,
    va_bits: VaBitsSpec,
    page_size: int | None,
) -> tuple[WalkerReadsReport, DerivedInstances, _Solved, tuple[str, ...], _Solved]:
    """Tier B, the derivations, anchors, order witness and population, each timed on *clock*.

    The anchors run on Tier B when the walk proved itself, else on Tier A
    alone; the population leg needs Tier B and refuses without it. The
    declaration-order witness runs on the anchors' EXACT pins in between
    and, on a violation, withholds the ORDINAL claims and skips population
    (the stage is still entered, so the timings always carry it).
    """
    with clock.stage("walker"):
        walker, walker_report = _walker(
            image, symbols, init_task_phys, _widths(va_bits), page_size
        )
    reads: WordReads = walker if walker is not None else image
    with clock.stage("derive"):
        derived = _derive(reads, image, arch, symbols, walker_report)
    effective = {**derived.names, **symbols}
    with clock.stage("anchors"):
        anchors, anchor_refusals = recover_static_anchors(
            reads=reads, arch=arch, symbols=effective, kernel_version=kernel_version,
            **_solver_kwargs(derived, symbols),
        )
    with clock.stage("order"):
        anchors, order_refusals = _order_witness(anchors)
    with clock.stage("population"):
        population = ((), ()) if order_refusals else \
            _population(walker, arch, effective, anchors)
    return walker_report, derived, (anchors, anchor_refusals), order_refusals, population


def run_layout_legs(
    *,
    image: ImageReads,
    image_report: ImageReadsReport,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    init_task_phys: int,
    kernel_version: str | None,
    va_bits: VaBitsSpec = (None,),
    page_size: int | None = None,
) -> LayoutLegRun:
    """Tier B, anchors, the order witness, population and the merge, on proven Tier A reads.

    *symbols* is kallsyms in the **runtime** frame -- the frame the pointer
    words in memory are in -- and *init_task_phys* the physical base Tier A
    was proven on. *va_bits* lists the address widths to try, in order, and
    the first whose walk passes its self-test is recorded on the walker
    report; *page_size* reaches the page-table walk unchanged.
    """
    clock = _Stopwatch()
    walker_report, derived, (anchors, anchor_refusals), order_refusals, (population, refused) = \
        _solve(clock, image, arch, symbols, init_task_phys, kernel_version, va_bits, page_size)
    merged, merge_refusals = merge_layout_claims(anchors=anchors, population=population)
    return LayoutLegRun(
        claims=merged,
        refusals=(
            *derived.refusals, *anchor_refusals, *order_refusals, *refused,
            *merge_refusals,
        ),
        anchors=anchors,
        population=population,
        image_report=image_report,
        walker_report=walker_report,
        timings=clock.timings,
        derived=derived.records,
    )
