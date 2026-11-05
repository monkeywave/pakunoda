"""Locating the kernel's page-table root and proving the paging depth it is walked at.

A page-table root is a physical address (``CR3`` on x86_64, ``TTBR1`` on
AArch64), and two independent questions decide whether a walk from it can be
believed: *is this the root*, and *how many levels does it have*. Both are
answered here the same way `core.pagetable.PageTableWalker.self_test` answers
everything -- by walking a virtual address whose physical address is already
known by other means (``init_task``'s, through the kernel-image delta) and
requiring the walk to land exactly there.

**The depth.** On x86_64 the level count is a run-time choice (LA57 is a CPU
feature the kernel enables at boot), and the only *statement* of it is
vmcoreinfo's ``NUMBER(pgtable_l5_enabled)``. Without that line
`ArchDefinition.paging_format` assumes four levels. When the architecture lists
more than one width in `ArchDefinition.self_tested_va_bits`, this module walks
the root at each and keeps the width when exactly one reproduces the known
mapping; when none or several do, the default stands and the result says it
was assumed. The candidate widths are architecture data, so nothing below
names an architecture.

This is a *library* surface (`pakunoda.probes`, and `PipelineResult.paging`):
it reports, and the extraction pipeline's own walkers do not consult it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.core.pagetable import PageTableWalker

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.pagetable import PagingFormat
    from pakunoda.init_task import InitTaskResult

#: `PagingResult.la57_source` values: where the paging depth came from.
#: The kernel's own vmcoreinfo note stated it.
WIDTH_FROM_VMCOREINFO = "vmcoreinfo"
#: The caller passed an explicit address width.
WIDTH_FROM_CALLER = "caller"
#: Exactly one of the architecture's candidate widths walked the known mapping.
WIDTH_FROM_SELF_TEST = "self_test"
#: Nothing stated it and no self-test settled it: the architecture default.
WIDTH_ASSUMED = "assumed"

#: The page-table root names a symbol table may carry, in preference order.
#: ``swapper_pg_dir`` is the generic spelling; an architecture's aliases for it
#: (x86_64's ``init_top_pgt``, pre-4.13 ``init_level4_pgt``) come from
#: `ArchDefinition.required_symbol_aliases`, so none is spelled here.
ROOT_SYMBOL = "swapper_pg_dir"


@dataclass(frozen=True)
class PagingResult:
    """A kernel page-table root and the format it walks under.

    *pgd_phys* is the physical address of the top-level table. *levels*,
    *va_bits* and *page_size* describe the format the walk used; *va_bits* is
    the width that format covers (48 or 57 on x86_64), never None.

    *source* names the discovery path that produced the root -- for example
    ``"symbols:init_top_pgt"`` (a caller-supplied runtime symbol table) or
    ``"vmcoreinfo:swapper_pg_dir"`` (the note's ``SYMBOL()`` line).

    *la57_source* says where the depth came from: ``"vmcoreinfo"``,
    ``"caller"``, ``"self_test"`` or ``"assumed"`` (see the ``WIDTH_*``
    constants). The name is x86_64's, where the depth is the LA57 question;
    on every architecture it means the same thing.

    *verified* is True only when a walk from *pgd_phys* in this format
    reproduced a known mapping: ``init_task``'s VA to its physical address
    whenever an ``init_task`` was placed (always, for `PipelineResult.paging`),
    else the root's own image VA to *pgd_phys* (`KnownMapping.of_root`) -- a
    weaker proof, since both ends come from the one image delta. An
    unverified result is a located root nobody has checked -- report it, do
    not walk with it.

    Attributes:
        pgd_phys: Physical address of the top-level page table.
        levels: Number of translation levels the walk used.
        va_bits: Virtual address width the format covers.
        page_size: Page size in bytes.
        source: Discovery path, e.g. ``"vmcoreinfo:swapper_pg_dir"``.
        la57_source: Where the depth came from: ``"vmcoreinfo"``,
            ``"caller"``, ``"self_test"`` or ``"assumed"``.
        verified: True only when a walk reproduced a known mapping.
    """

    pgd_phys: int
    levels: int
    va_bits: int
    page_size: int
    source: str
    la57_source: str
    verified: bool


@dataclass(frozen=True)
class KnownMapping:
    """One virtual address whose physical address is known independently of any walk."""

    va: int
    phys: int

    @classmethod
    def of_init_task(cls, init_task: InitTaskResult) -> KnownMapping:
        """``init_task``'s runtime VA and its physical address, as the pipeline's self-test uses."""
        return cls(va=init_task.phys + init_task.va_to_pa_delta, phys=init_task.phys)

    @classmethod
    def of_root(cls, candidate: RootCandidate) -> KnownMapping | None:
        """The root table's own image VA and the physical address the image delta gave it.

        The fallback when no ``init_task`` was placed. Weaker than
        `of_init_task`: both ends come from the one delta that placed the root,
        so a pass proves the tables agree with that delta at this depth --
        a wrong depth or a non-root page still fails -- not that the delta
        was measured independently.
        """
        return None if candidate.va is None else cls(va=candidate.va, phys=candidate.pgd_phys)


@dataclass(frozen=True)
class RootCandidate:
    """A located page-table root, before any walk has tested it; *va* is its runtime VA."""

    source: str
    pgd_phys: int
    va: int | None = None


def root_symbol_names(arch: ArchDefinition) -> tuple[str, ...]:
    """`ROOT_SYMBOL` and the spellings *arch* declares for it, in preference order."""
    return (ROOT_SYMBOL, *arch.required_symbol_aliases.get(ROOT_SYMBOL, ()))


def root_candidates(
    arch: ArchDefinition,
    image_delta: int,
    labelled_symbols: Sequence[tuple[str, Mapping[str, int]]],
) -> list[RootCandidate]:
    """Every root the *labelled_symbols* tables name, placed physically through *image_delta*.

    Each table holds **runtime**-frame kernel-image VAs, and is labelled with
    the discovery path it came from. The root symbols are image ``.data``, so
    ``phys = va - image_delta`` is the right regime. Order is preserved, and a
    physical address already offered by an earlier table is not repeated.
    """
    found: list[RootCandidate] = []
    seen: set[int] = set()
    mask = (1 << (8 * arch.pointer_size)) - 1
    for label, symbols in labelled_symbols:
        for name in root_symbol_names(arch):
            if name in symbols:
                phys = (symbols[name] - image_delta) & mask
                if phys not in seen:
                    seen.add(phys)
                    found.append(RootCandidate(f"{label}:{name}", phys, symbols[name]))
    return found


def _walks_known_mapping(
    dump: MemoryDump,
    arch: ArchDefinition,
    fmt: PagingFormat,
    pgd_phys: int,
    known: KnownMapping,
) -> bool:
    """Whether a walk from *pgd_phys* in *fmt* lands *known.va* exactly on *known.phys*."""
    walker = PageTableWalker(dump=dump, fmt=fmt, pgd_phys=pgd_phys, endian=arch.endianness.value)
    return walker.self_test(known.va, known.phys)


def _result(
    candidate: RootCandidate,
    fmt: PagingFormat,
    width_source: str,
    verified: bool,
) -> PagingResult:
    """The `PagingResult` for *candidate* walked in *fmt*."""
    return PagingResult(
        pgd_phys=candidate.pgd_phys,
        levels=fmt.levels,
        va_bits=fmt.page_shift + fmt.levels * fmt.index_bits,
        page_size=1 << fmt.page_shift,
        source=candidate.source,
        la57_source=width_source,
        verified=verified,
    )


def self_tested_width(
    dump: MemoryDump,
    arch: ArchDefinition,
    pgd_phys: int,
    known: KnownMapping,
    *,
    page_size: int | None = None,
) -> int | None:
    """The one width in `ArchDefinition.self_tested_va_bits` that walks *known*, else None.

    None when the architecture offers fewer than two widths, when no width
    walks, and when more than one does -- an ambiguous test settles nothing.
    """
    widths = arch.self_tested_va_bits
    if len(widths) < 2:
        return None
    passing = [
        width
        for width in widths
        if (fmt := arch.paging_format(va_bits=width, page_size=page_size)) is not None
        and _walks_known_mapping(dump, arch, fmt, pgd_phys, known)
    ]
    return passing[0] if len(passing) == 1 else None


def prove_root(
    dump: MemoryDump,
    arch: ArchDefinition,
    candidate: RootCandidate,
    known: KnownMapping | None,
    *,
    stated_va_bits: int | None = None,
    stated_by: str = WIDTH_FROM_VMCOREINFO,
    page_size: int | None = None,
) -> PagingResult | None:
    """*candidate* with its paging format settled and, when *known* is given, tested.

    A *stated_va_bits* (from *stated_by*) is used as stated. Otherwise the
    architecture's candidate widths are self-tested against *known*, and the
    default is assumed when that settles nothing. None only when the
    architecture declines to describe its paging at all.
    """
    width, source = stated_va_bits, stated_by
    if width is None:
        tested = (
            None
            if known is None
            else self_tested_width(
                dump,
                arch,
                candidate.pgd_phys,
                known,
                page_size=page_size,
            )
        )
        width, source = tested, WIDTH_FROM_SELF_TEST if tested is not None else WIDTH_ASSUMED
    fmt = arch.paging_format(va_bits=width, page_size=page_size)
    if fmt is None:
        return None
    # A width the self-test chose has already walked *known*; don't walk it twice.
    verified = source == WIDTH_FROM_SELF_TEST or (
        known is not None and _walks_known_mapping(dump, arch, fmt, candidate.pgd_phys, known)
    )
    return _result(candidate, fmt, source, verified)


def first_proven_root(
    dump: MemoryDump,
    arch: ArchDefinition,
    candidates: Iterable[RootCandidate],
    known: KnownMapping | None,
    *,
    stated_va_bits: int | None = None,
    stated_by: str = WIDTH_FROM_VMCOREINFO,
    page_size: int | None = None,
    self_mapped: bool = False,
) -> PagingResult | None:
    """The first candidate that verifies, else the first one located, else None.

    Candidates are tried in order, so a preferred discovery path that
    verifies is never displaced by a later one. When none verifies the first
    is still returned, with ``verified=False``, so a caller sees what was
    found and that it did not walk. With no *known* mapping and
    *self_mapped*, each candidate is tested on its own VA (`KnownMapping.of_root`).
    """
    first: PagingResult | None = None
    for candidate in candidates:
        mapping = known or (KnownMapping.of_root(candidate) if self_mapped else None)
        result = prove_root(
            dump,
            arch,
            candidate,
            mapping,
            stated_va_bits=stated_va_bits,
            stated_by=stated_by,
            page_size=page_size,
        )
        if result is not None and result.verified:
            return result
        first = first or result
    return first


def image_delta(
    arch: ArchDefinition,
    init_task: InitTaskResult | None,
    numbers: Mapping[str, int],
) -> int | None:
    """The kernel-image ``VA - PA`` delta: ``init_task``'s, else the note's, else the arch's.

    ``init_task``'s is measured on the image itself and wins; a vmcoreinfo
    ``NUMBER()`` map states one on x86_64 (``phys_base``) and arm64
    (``kimage_voffset``); i386 fixes one at build time. None when none applies.
    """
    if init_task is not None:
        return init_task.va_to_pa_delta
    stated = arch.image_delta_from_vmcoreinfo(numbers)
    return stated if stated is not None else arch.fixed_image_delta


def page_table_root(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult | None,
    labelled_symbols: Sequence[tuple[str, Mapping[str, int]]],
    *,
    numbers: Mapping[str, int],
    va_bits: int | None = None,
    page_size: int | None = None,
) -> PagingResult | None:
    """Locate the root through *labelled_symbols* and prove it on *init_task*'s mapping.

    The one composition `pakunoda.probes.find_page_table_root` and
    `PipelineResult.paging` share. *labelled_symbols* are runtime-frame tables
    tried in order; *numbers* is a vmcoreinfo ``NUMBER()`` map (empty when there
    is no note) and states the width unless *va_bits* is given. Without
    *init_task* each root is tested on its own image VA (`KnownMapping.of_root`)
    under the note's (or the architecture's fixed) image delta. None when the
    image delta is unknown, no root is named, or the architecture declines.
    """
    delta = image_delta(arch, init_task, numbers)
    if delta is None:
        return None
    stated = va_bits if va_bits is not None else arch.va_bits_from_vmcoreinfo(numbers)
    return first_proven_root(
        dump,
        arch,
        root_candidates(arch, delta, labelled_symbols),
        None if init_task is None else KnownMapping.of_init_task(init_task),
        stated_va_bits=stated,
        stated_by=WIDTH_FROM_CALLER if va_bits is not None else WIDTH_FROM_VMCOREINFO,
        page_size=page_size,
        self_mapped=init_task is None,
    )
