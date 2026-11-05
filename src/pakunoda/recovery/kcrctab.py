"""Carve ``__kcrctab``/``__kcrctab_gpl`` -- the modversions CRC of every export.

With ``CONFIG_MODVERSIONS=y`` every ``EXPORT_SYMBOL`` contributes, beside its
``struct kernel_symbol`` in ``__ksymtab``, one CRC to ``__kcrctab`` (one to
``__kcrctab_gpl`` for the GPL-only variant). The CRC is ``genksyms``' checksum
over the export's *fully expanded* type definition, so two kernels whose CRC
for ``init_task`` agree have an identical ``task_struct`` layout -- which is
what makes the table evidence for a later "CRC-certified donor" rung. This
carve only produces and records the facts; nothing here selects a donor.

The pairing rests on the linker script. ``include/asm-generic/vmlinux.lds.h``
emits ``__ksymtab``, ``__ksymtab_gpl``, ``__kcrctab`` and ``__kcrctab_gpl``
each under ``SORT(...)`` by symbol name, so entry *i* of ``__kcrctab`` belongs
to entry *i* of ``__ksymtab`` and likewise for the GPL pair. The ``__ksymtab``
carve records its names in table-index order (`KsymtabFacts.ordered_names`),
and this module reads the CRC array and pairs the two by position, per run.

A second, carve-free name source exists under ``CONFIG_KALLSYMS_ALL=y``: the
per-export ``__ksymtab_<name>`` symbols (type ``r``), each the address of
that export's ``kernel_symbol`` entry. Placed by ``(addr - run_start) /
stride`` they name the same slots the carve does, without any carve at all --
which is what reaches the kallsyms-present, no-BTF regime where the
``__ksymtab`` rung is cost-gated away or runs without a delta. When both
sources exist the carve's names are preferred and every slot both name must
agree, or the whole table is refused; ``names_source`` records which one
spoke. The stride is the carve's layout when a table was located, and
otherwise the one ``kernel_symbol`` width that divides the run's span and
every symbol's offset -- never assumed.

The table is located one of two ways, recorded as ``bounds_source``:

- ``kallsyms``: ``__start___kcrctab`` and its three siblings are ``R``
  symbols that ``CONFIG_KALLSYMS_ALL=y`` publishes, and with the image's
  VA/PA delta they bound both runs exactly. The export runs' own bounds
  then say how many entries each holds, and every carved name is placed by
  its address rather than by where the carve happened to start.
- ``adjacent``: ``__kcrctab`` immediately follows ``__ksymtab_gpl`` (measured
  on 5.4, 5.18 and 6.12: ``__stop___ksymtab_gpl == __start___kcrctab``), and
  ``__ksymtab_strings`` follows ``__kcrctab_gpl``. So with no kallsyms the
  table is the gap between the carved export array's end and the carved
  strings blob's start, and it is believed only when that gap is *exactly*
  one CRC per export -- the continuation check: the bytes after the table
  have to be the strings blob, not more CRC words. The split between the two
  runs is the single name drop the carve saw (`KsymtabFacts.gpl_boundary`).

Three entry encodings exist, recorded as ``layout``:

- ``abs32``: the 32-bit CRC itself, in an array the kernel declares
  ``const s32`` and reads as ``u32``. Every kernel from 5.19; from 4.10 to
  5.18 every port that did not select ``CONFIG_MODULE_REL_CRCS`` (x86,
  arm64); and before 4.10 a 32-bit port, whose ``unsigned long`` CRC is 4
  bytes wide.
- ``rel32``: 4.10 to 5.18 on a port that did select it (powerpc with
  ``CONFIG_RELOCATABLE`` from 4.10, s390 with it from 5.2): an
  ``s32`` self-relative displacement to a ``.rodata`` word holding the CRC,
  resolved exactly as the kernel's ``resolve_rel_crc`` did. Self-relative
  arithmetic holds on physical offsets, so no delta is needed to follow it.
  Which ports did is data on `ArchDefinition.modversions_relative_crcs_before`.
- ``abs64``: before 4.10 CRCs were ``unsigned long``, so an LP64 kernel
  stores each in 8 bytes (CentOS 7's 3.10 does). The high half is zero.

The entry width is never assumed: under ``kallsyms`` it is the CRC span
divided by the export count, under ``adjacent`` it is whichever width makes
the table end on the strings blob. The release decides only ``rel32`` against
``abs32``, and only on a port that declares the option.

An empty table -- ``__start___kcrctab == __stop___kcrctab`` -- is what a
``CONFIG_MODVERSIONS=n`` kernel leaves (Ubuntu's 5.4 does), and it is a valid
outcome reported as ``modversions=False``, not a decline.

A wrong CRC is worse than none: it would certify a donor layout that is not
this kernel's. So beyond the location checks every accepted table clears a
content gate -- almost no zero entries, almost no duplicate values, values
that look like the encoding claims (a CRC is uniform over 32 bits; a relative
displacement is small), and the two anchors a donor rung would ask for
(``init_task``, ``module_layout``) paired whenever the export table carries
them. Each gate declines the whole table rather than trimming it.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from struct import Struct
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.core.symbol_invariants import KSYMTAB_SLOT_PREFIX, align_up
from pakunoda.core.version_utils import VERSION_UNAVAILABLE, parse_kernel_version
from pakunoda.recovery._reads import (
    SegmentIndex,
    read_phys_or_none,
    read_validated_ascii,
)
from pakunoda.recovery.ksymtab import LAYOUT_ABS64 as KSYMTAB_LAYOUT_ABS64
from pakunoda.recovery.ksymtab import (
    LAYOUT_PREL32_V2,
    LAYOUT_PREL32_V3,
    _abs64_decoder,
    _prel32_decoder,
    kernel_symbol_size,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.recovery.ksymtab import KsymtabFacts

logger = logging.getLogger(__name__)

__all__ = [
    "BOUND_NAMES",
    "EXPORT_SYMBOL_PREFIX",
    "KCRCTAB_KEY",
    "KcrctabFacts",
    "carve_kcrctab",
]

#: Provenance tag for the facts this module records.
PROVENANCE = "__kcrctab carve"

#: Layout names, stable identifiers a caller can branch on.
LAYOUT_ABS32 = "abs32"
LAYOUT_REL32 = "rel32"
LAYOUT_ABS64 = "abs64"
#: The layout an *empty* table reports: no entry was decoded, so no encoding
#: was exercised, and naming one would be a claim about nothing.
LAYOUT_NONE = "none"

#: How the table was bounded.
BOUNDS_KALLSYMS = "kallsyms"
BOUNDS_ADJACENT = "adjacent"

#: Where the export names came from: the ``__ksymtab`` carve's
#: `ordered_names`, the kallsyms ``__ksymtab_<name>`` symbols, or neither
#: (an empty table names nothing).
NAMES_KSYMTAB_CARVE = "ksymtab_carve"
NAMES_KALLSYMS = "kallsyms"
NAMES_NONE = "none"

#: Prefix of the per-export kallsyms symbol whose address is the export's
#: ``kernel_symbol`` entry. ``CONFIG_KALLSYMS_ALL=y`` publishes one per export.
EXPORT_SYMBOL_PREFIX = KSYMTAB_SLOT_PREFIX

#: The `PipelineResult.metadata` key under which the carve is recorded; the
#: pipeline writes it and the donor selector reads it, so it lives here, which
#: neither imports from the other.
KCRCTAB_KEY = "kcrctab"

#: The kallsyms ``R`` symbols that bound the two export runs and the two CRC
#: runs. All eight are needed for the ``kallsyms`` bounds source; the carve
#: falls back to ``adjacent`` when any is missing.
BOUND_NAMES = (
    "__start___ksymtab",
    "__stop___ksymtab",
    "__start___ksymtab_gpl",
    "__stop___ksymtab_gpl",
    "__start___kcrctab",
    "__stop___kcrctab",
    "__start___kcrctab_gpl",
    "__stop___kcrctab_gpl",
)

#: ``(export run, CRC run)`` bound pairs, in table order.
_RUN_BOUNDS = (
    (("__start___ksymtab", "__stop___ksymtab"), ("__start___kcrctab", "__stop___kcrctab")),
    (
        ("__start___ksymtab_gpl", "__stop___ksymtab_gpl"),
        ("__start___kcrctab_gpl", "__stop___kcrctab_gpl"),
    ),
)

#: Export names a donor-certification rung will ask for first. Each must be
#: paired whenever the export table carries it; an export table without one
#: of them (``module_layout`` is absent on a ``CONFIG_MODULES=n`` build) is
#: not a decline.
_REQUIRED_ANCHORS = ("init_task", "module_layout")

#: Fraction of entries that must be non-zero. A CRC of zero is possible but
#: has probability 2**-32 per export; a table that is 1 % zeros is not a CRC
#: table.
_MIN_NONZERO_FRACTION = 0.99

#: Fraction of entries that may repeat another entry's value. Genuine
#: collisions among ~10k 32-bit CRCs number in the tens at most (type-identical
#: exports do share a CRC); a table that is 1 % repeats is something else.
_MAX_DUPLICATE_FRACTION = 0.01

#: Magnitude below which an ``s32`` reads as a self-relative displacement: a
#: kernel image is far smaller than 256 MiB, so every ``rel32`` entry is
#: inside this, while a uniform 32-bit CRC lands inside it one time in eight.
_RELATIVE_REACH = 1 << 28

#: Fraction of entries whose magnitude must agree with the claimed encoding:
#: at least this many small for ``rel32``, and strictly fewer than this many
#: small for an absolute layout -- the gate that catches the claim being
#: wrong in either direction.
_ENCODING_AGREEMENT_FRACTION = 0.99

#: Bytes one CRC occupies from 4.10 on: a ``u32``. Before that it was an
#: ``unsigned long``, whose width is the port's pointer width, so the second
#: width a table can have is `ArchDefinition.pointer_size` -- and on a 32-bit
#: port the two coincide (`_crc_widths`).
_U32_WIDTH = 4

#: The ``kernel_symbol`` layouts an export run's stride can belong to, named
#: as `recovery.ksymtab` publishes them; their byte sizes come from
#: `kernel_symbol_size`, never from literals here.
_KERNEL_SYMBOL_LAYOUTS = (LAYOUT_PREL32_V2, LAYOUT_PREL32_V3, KSYMTAB_LAYOUT_ABS64)

#: Tolerance, in bytes, on where the strings blob begins relative to where
#: the table should end. The blob's carved start can sit a few bytes *before*
#: the section's true start -- a trailing CRC byte that happens to be an
#: identifier character is swept into the first name by the blob regex -- so
#: the table's computed end may overshoot the recorded blob start by a little
#: and never undershoot it by more than alignment padding.
_ADJACENCY_SLACK = 8

#: Upper bound on the bytes read for a table. The largest corpus table is
#: ~70 KB (CentOS 7, 8-byte entries); a span past this is not a CRC table.
_MAX_TABLE_BYTES = 1 << 20

#: An immutable empty mapping for the ``modversions=False`` outcome.
_NO_CRCS: Mapping[str, int] = MappingProxyType({})

# ── refusals ─────────────────────────────────────────────────────────────────

#: The ``__ksymtab`` carve recorded no names in table order (an unnamed or
#: refused-delta table), so there is nothing to pair a CRC against.
KCRCTAB_NO_NAMES_WARNING = (
    "__kcrctab not carved: the __ksymtab carve recorded no ordered export "
    "names to pair CRCs against"
)

#: kallsyms bounds exist but disagree with the carve: a run's span is not a
#: whole number of entries at the carve's stride, or the carved grid is offset
#: from the kallsyms one.
KCRCTAB_BOUNDS_WARNING = (
    "__kcrctab rejected: kallsyms {} span {} bytes is not a whole number of "
    "{}-byte __ksymtab entries"
)
#: The kallsyms ``__ksymtab_*`` symbols in a run do not sit on one
#: ``kernel_symbol`` stride -- either none of the candidate widths divides
#: the span and every symbol's offset, or more than one does and the symbol
#: count settles neither.
KCRCTAB_STRIDE_WARNING = (
    "__kcrctab rejected: the {} __ksymtab_* symbols in {} (span {} bytes) do "
    "not sit on a single kernel_symbol stride"
)
#: kallsyms names the slots but no image delta exists to read them at.
KCRCTAB_NO_DELTA_WARNING = (
    "__kcrctab not carved: kallsyms names {} exports but no VA/PA delta is "
    "known to read the table at"
)
#: The delta failed its own test: a sampled ``__ksymtab_<name>`` entry read
#: at ``va - delta`` does not name ``<name>``. Random bytes pass every
#: content gate, so this is the gate that keeps a wrong delta out.
KCRCTAB_DELTA_UNVOUCHED_WARNING = (
    "__kcrctab rejected: delta {:#x} is not vouched for by {}: the kernel_symbol "
    "entry of {!r} does not read back its own name"
)
#: The two name sources disagree on a slot: not a table to pair anything on.
KCRCTAB_NAMES_DISAGREE_WARNING = (
    "__kcrctab rejected: slot {} of {} is {!r} by the __ksymtab carve but {!r} by kallsyms"
)
KCRCTAB_MISALIGNED_WARNING = (
    "__kcrctab rejected: carved __ksymtab entry at {:#x} is not on the "
    "kallsyms-bounded grid starting {:#x} (stride {})"
)

#: The CRC run is not one entry per export, or the two runs disagree on width.
KCRCTAB_COUNT_MISMATCH_WARNING = (
    "__kcrctab rejected: {} CRC bytes for {} exports in {} is not a whole "
    "4- or 8-byte entry per export"
)
KCRCTAB_WIDTH_DISAGREES_WARNING = (
    "__kcrctab rejected: __kcrctab stores {}-byte entries but __kcrctab_gpl stores {}-byte entries"
)

#: Without kallsyms the split between the two runs has to come from the name
#: order the carve saw, and it saw no single drop.
KCRCTAB_NO_BOUNDARY_WARNING = (
    "__kcrctab not carved: no kallsyms bounds, and the carved __ksymtab run "
    "shows no single __ksymtab/__ksymtab_gpl boundary to split on"
)

#: The bytes between the export array and the strings blob are not one CRC
#: per export: the continuation check failed.
KCRCTAB_NOT_ADJACENT_WARNING = (
    "__kcrctab rejected: {} bytes lie between the carved __ksymtab_gpl end and "
    "the __ksymtab_strings blob, which is neither empty nor one 4- or 8-byte "
    "CRC for each of the {} carved exports"
)

#: The port stored relative CRCs for part of its history and the release is
#: unknown, so the encoding cannot be decided -- and it is not guessed.
KCRCTAB_LAYOUT_UNDECIDED_WARNING = (
    "__kcrctab not carved: this port stored relative CRCs before {} and the "
    "kernel release is unknown, so the entry encoding cannot be decided"
)

#: The table's bytes could not be read, or exceed the size bound.
KCRCTAB_UNREADABLE_WARNING = "__kcrctab rejected: {} bytes at physical {:#x} could not be read"
KCRCTAB_TOO_LARGE_WARNING = "__kcrctab rejected: {} bytes exceeds the {}-byte bound for a CRC table"

#: Content gates.
KCRCTAB_ZERO_HEAVY_WARNING = (
    "__kcrctab rejected: {} of {} entries are zero (at least {:.0%} must be non-zero)"
)
KCRCTAB_DUPLICATE_HEAVY_WARNING = (
    "__kcrctab rejected: {} of {} entries repeat another entry's value (at most {:.0%} may)"
)
KCRCTAB_WIDE_VALUES_WARNING = "__kcrctab rejected: {} of {} abs64 entries do not fit in 32 bits"
KCRCTAB_LOOKS_RELATIVE_WARNING = (
    "__kcrctab rejected: {} of {} entries are small enough to be self-relative "
    "displacements, which an absolute CRC table is not"
)
KCRCTAB_NOT_RELATIVE_WARNING = (
    "__kcrctab rejected: {} of {} entries are too large to be self-relative "
    "displacements, which a rel32 table is"
)
KCRCTAB_UNRESOLVED_WARNING = (
    "__kcrctab rejected: rel32 entry {} points at physical {:#x}, which is not readable"
)
KCRCTAB_ANCHOR_UNPAIRED_WARNING = (
    "__kcrctab rejected: export {} is in __ksymtab but no CRC was paired with it"
)


@dataclass(frozen=True)
class KcrctabFacts:
    """A ``__kcrctab`` carve: each export's CRC, and how the table was found.

    ``crcs`` is ``{export_name: crc}`` over both runs; ``entry_count`` is the
    number of CRC entries in the table, of which ``unpaired`` had no carved
    export name at their position. ``layout`` is one of `LAYOUT_ABS32`,
    `LAYOUT_REL32`, `LAYOUT_ABS64`, or `LAYOUT_NONE` for an empty table;
    ``bounds_source`` is `BOUNDS_KALLSYMS` or `BOUNDS_ADJACENT`;
    ``names_source`` is `NAMES_KSYMTAB_CARVE` when the carve's names were
    used (kallsyms filling any slot the carve left blank, after agreeing on
    every slot both name), `NAMES_KALLSYMS` when only the ``__ksymtab_*``
    symbols named slots, `NAMES_NONE` for an empty table;
    ``table_start_phys`` is a physical dump offset. ``modversions`` is False
    exactly when the table is empty, which is what ``CONFIG_MODVERSIONS=n``
    leaves and is not a failure.
    """

    crcs: Mapping[str, int]
    entry_count: int
    layout: str
    bounds_source: str
    names_source: str
    table_start_phys: int
    unpaired: int
    modversions: bool
    provenance: str


@dataclass(frozen=True)
class _Run:
    """One CRC run and the export names it pairs with, by position.

    ``names`` is exactly one entry long per CRC, ``""`` where no carved
    export sits at that position.
    """

    names: tuple[str, ...]
    table_phys: int
    entry_size: int

    @property
    def span(self) -> int:
        return len(self.names) * self.entry_size


@dataclass(frozen=True)
class _Table:
    """Where the table is: its runs, their shared entry width, its start.

    An empty table is ``runs == ()`` with ``entry_size == 0``.
    """

    runs: tuple[_Run, ...]
    entry_size: int
    start_phys: int
    names_source: str = NAMES_KSYMTAB_CARVE

    @property
    def entry_count(self) -> int:
        return sum(len(run.names) for run in self.runs)


def carve_kcrctab(
    dump: MemoryDump,
    arch: ArchDefinition,
    *,
    ksymtab: KsymtabFacts | None,
    symbols: Mapping[str, int] | None,
    va_pa_delta: int | None,
    version_hint: str | None,
) -> tuple[KcrctabFacts | None, str | None]:
    """Carve ``__kcrctab``/``__kcrctab_gpl`` and pair each CRC with its export.

    Returns ``(facts, None)`` on an accepted table -- including the empty
    ``modversions=False`` one -- and ``(None, reason)`` otherwise. Never a
    partial table: every gate declines the whole carve.

    *ksymtab* is the ``__ksymtab`` carve's result, or None when that rung
    left nothing; its ``ordered_names`` are one source of names and its
    ``table_start``/``strings_start`` are what the ``adjacent`` location is
    measured from. *symbols* are kallsyms names to **runtime-frame** VAs;
    `BOUND_NAMES` and the ``__ksymtab_<name>`` symbols are read, and the
    ``kallsyms`` bounds source is used when all eight bounds are present and
    either some ``__ksymtab_*`` symbol or a carve plus *va_pa_delta* (runtime
    ``VA - PA``) can name a slot; ``adjacent`` otherwise, which needs the
    carve.
    *version_hint* is the kernel release, consulted only to tell ``rel32``
    from ``abs32`` on a port whose
    `ArchDefinition.modversions_relative_crcs_before` is set.
    """
    carved = ksymtab is not None and bool(ksymtab.ordered_names)
    bounds = _runtime_bounds(symbols)
    exports = {} if bounds is None or symbols is None else _export_symbols(symbols)
    if bounds is not None and va_pa_delta is not None and (exports or carved):
        source = BOUNDS_KALLSYMS
        table, reason = _locate_by_kallsyms(dump, arch, ksymtab, bounds, va_pa_delta, exports)
    elif carved and ksymtab is not None:
        source = BOUNDS_ADJACENT
        table, reason = _locate_adjacent(arch, ksymtab)
    elif exports:
        return None, KCRCTAB_NO_DELTA_WARNING.format(len(exports))
    else:
        return None, KCRCTAB_NO_NAMES_WARNING
    if table is None:
        return None, reason
    if not table.runs:
        logger.debug("__kcrctab is empty (%s bounds): CONFIG_MODVERSIONS=n", source)
        return _empty_facts(table, source), None
    return _resolve(dump, arch, ksymtab, table, source, version_hint)


def _resolve(
    dump: MemoryDump,
    arch: ArchDefinition,
    ksymtab: KsymtabFacts | None,
    table: _Table,
    source: str,
    version_hint: str | None,
) -> tuple[KcrctabFacts | None, str | None]:
    """Decode a located, non-empty *table*, pair it, and gate it."""
    layout, reason = _layout_for(table.entry_size, arch, version_hint)
    if layout is None:
        return None, reason
    decoded, reason = _decode_runs(dump, arch, layout, table)
    if decoded is None:
        return None, reason
    exported = () if ksymtab is None else ksymtab.ordered_names
    paired, reason = _pair_and_gate(exported, layout, table.runs, decoded)
    if paired is None:
        return None, reason
    return _facts(table, layout, source, *paired), None


def _facts(
    table: _Table, layout: str, source: str, crcs: dict[str, int], unpaired: int
) -> KcrctabFacts:
    """The accepted, non-empty outcome: *crcs* paired over *table* in *layout*."""
    logger.debug(
        "__kcrctab carve: %d %s entries (%s bounds, %s names), %d paired, %d unpaired, phys %#x",
        table.entry_count,
        layout,
        source,
        table.names_source,
        len(crcs),
        unpaired,
        table.start_phys,
    )
    return KcrctabFacts(
        crcs=MappingProxyType(crcs),
        entry_count=table.entry_count,
        layout=layout,
        bounds_source=source,
        names_source=table.names_source,
        table_start_phys=table.start_phys,
        unpaired=unpaired,
        modversions=True,
        provenance=PROVENANCE,
    )


def _pair_and_gate(
    exported: Sequence[str],
    layout: str,
    runs: Sequence[_Run],
    decoded: Sequence[Sequence[int]],
) -> tuple[tuple[dict[str, int], int] | None, str | None]:
    """Gate the decoded values, then pair them; the first refusal wins."""
    values = [crc for run_values in decoded for crc in run_values]
    reason = _content_refusal(layout, values)
    if reason is not None:
        return None, reason
    crcs, unpaired = _pair(runs, decoded)
    reason = _anchor_refusal(exported, crcs)
    if reason is not None:
        return None, reason
    return (crcs, unpaired), None


def _empty_facts(table: _Table, source: str) -> KcrctabFacts:
    """The ``CONFIG_MODVERSIONS=n`` outcome: a located table with no entries."""
    return KcrctabFacts(
        crcs=_NO_CRCS,
        entry_count=0,
        layout=LAYOUT_NONE,
        bounds_source=source,
        names_source=NAMES_NONE,
        table_start_phys=table.start_phys,
        unpaired=0,
        modversions=False,
        provenance=PROVENANCE,
    )


# ── location ─────────────────────────────────────────────────────────────────


def _runtime_bounds(symbols: Mapping[str, int] | None) -> dict[str, int] | None:
    """All eight `BOUND_NAMES` out of *symbols*, or None if any is missing."""
    if symbols is None or any(name not in symbols for name in BOUND_NAMES):
        return None
    return {name: symbols[name] for name in BOUND_NAMES}


def _export_symbols(symbols: Mapping[str, int]) -> dict[str, int]:
    """``{export_name: kernel_symbol entry VA}`` from the ``__ksymtab_*`` symbols."""
    return {
        name[len(EXPORT_SYMBOL_PREFIX) :]: va
        for name, va in symbols.items()
        if name.startswith(EXPORT_SYMBOL_PREFIX)
    }


def _locate_by_kallsyms(
    dump: MemoryDump,
    arch: ArchDefinition,
    ksymtab: KsymtabFacts | None,
    bounds: Mapping[str, int],
    delta: int,
    exports: Mapping[str, int],
) -> tuple[_Table | None, str | None]:
    """Bound both runs from kallsyms and name each slot from both sources."""
    runs: list[_Run] = []
    sources: set[str] = set()
    for export_bounds, (kc_lo, kc_hi) in _RUN_BOUNDS:
        slots, reason = _kallsyms_slots(dump, arch, ksymtab, bounds, delta, exports, export_bounds)
        if slots is None:
            return None, reason
        names, source, count = slots
        width, reason = _entry_width(arch, bounds[kc_hi] - bounds[kc_lo], count, _run_label(kc_lo))
        if reason is not None:
            return None, reason
        runs.append(_Run(names, bounds[kc_lo] - delta, width))
        sources.add(source)
    return _table_from_runs(runs, bounds["__start___kcrctab"] - delta, _names_source(sources))


#: An export run's slot names, which source named them, and its entry count.
_Slots = tuple[tuple[str, ...], str, int]


def _kallsyms_slots(
    dump: MemoryDump,
    arch: ArchDefinition,
    ksymtab: KsymtabFacts | None,
    bounds: Mapping[str, int],
    delta: int,
    exports: Mapping[str, int],
    export_bounds: tuple[str, str],
) -> tuple[_Slots | None, str | None]:
    """Name the slots of the export run *export_bounds* delimit, once *delta* is vouched for."""
    ks_lo, ks_hi = export_bounds
    lo, span, label = bounds[ks_lo], bounds[ks_hi] - bounds[ks_lo], _run_label(ks_lo)
    in_run = {name: va for name, va in exports.items() if lo <= va < lo + span}
    stride, reason = _run_stride(arch, ksymtab, span, lo, in_run, label)
    if stride is None:
        return None, reason
    reason = _vouch_delta(dump, arch, delta, stride, in_run, label)
    if reason is not None:
        return None, reason
    slots, reason = _slot_names(ksymtab, stride, delta, lo, span // stride, in_run, label)
    if slots is None:
        return None, reason
    return (*slots, span // stride), None


def _run_stride(
    arch: ArchDefinition,
    ksymtab: KsymtabFacts | None,
    span: int,
    lo: int,
    in_run: Mapping[str, int],
    label: str,
) -> tuple[int | None, str | None]:
    """The ``kernel_symbol`` stride of a run, from the carve or from the symbols.

    With a located carve the stride is its layout's, and both the span and
    every ``__ksymtab_*`` offset must be whole multiples of it. Without one
    the stride is the single candidate width that divides the span and every
    offset -- the one whose entry count equals the symbol count when several
    do -- and anything short of exactly one candidate refuses.
    """
    offsets = [va - lo for va in in_run.values()]
    if ksymtab is not None:
        stride = kernel_symbol_size(ksymtab.layout, arch)
        if span <= 0 or span % stride:
            return None, KCRCTAB_BOUNDS_WARNING.format(label, span, stride)
        if any(offset % stride for offset in offsets):
            return None, KCRCTAB_STRIDE_WARNING.format(len(in_run), label, span)
        return stride, None
    widths = sorted(set(_strides_by_layout(arch).values()))
    fits = [w for w in widths if span > 0 and span % w == 0 and all(o % w == 0 for o in offsets)]
    exact = [w for w in fits if span // w == len(in_run)]
    chosen = exact or fits
    if len(chosen) != 1:
        return None, KCRCTAB_STRIDE_WARNING.format(len(in_run), label, span)
    return chosen[0], None


#: How many ``__ksymtab_<name>`` entries `_vouch_delta` reads back. A wrong
#: delta fails on the first; the sample is for a delta that is right almost
#: everywhere, which does not exist, so the number is a cost bound.
_VOUCH_SAMPLE = 64


def _vouch_delta(
    dump: MemoryDump,
    arch: ArchDefinition,
    delta: int,
    stride: int,
    in_run: Mapping[str, int],
    label: str,
) -> str | None:
    """Refuse *delta* unless sampled ``__ksymtab_<name>`` entries name ``<name>``.

    The content gates cannot catch a wrong delta -- random words are
    non-zero, distinct and uniform -- so the delta is tested on the one thing
    it must get right: at ``va - delta`` sits a ``kernel_symbol`` whose name
    field, followed self-relatively (PREL32) or through the same delta
    (``abs64``), reads back as the export's own name.
    """
    items = sorted(in_run.items())
    step = max(1, len(items) // _VOUCH_SAMPLE)
    for name, va in items[::step][:_VOUCH_SAMPLE]:
        if not _entry_names(dump, arch, va - delta, stride, delta, name):
            return KCRCTAB_DELTA_UNVOUCHED_WARNING.format(delta, label, name)
    return None


def _entry_names(
    dump: MemoryDump, arch: ArchDefinition, entry_phys: int, stride: int, delta: int, name: str
) -> bool:
    """Whether the ``kernel_symbol`` at *entry_phys* names *name* at *stride*.

    The name is read at every physical offset `_name_candidates` puts it at
    and must compare equal -- not merely be a token, which is the weaker test
    `ksymtab._read_token` makes on a slot it is naming rather than vouching.
    """
    raw = read_phys_or_none(dump, entry_phys, stride)
    if raw is None or len(raw) != stride:
        return False
    return any(
        read_validated_ascii(dump, phys, 512, lambda text: text == name) is not None
        for phys in _name_candidates(arch, raw, entry_phys, stride, delta)
    )


def _name_candidates(
    arch: ArchDefinition, raw: bytes, entry_phys: int, stride: int, delta: int
) -> list[int]:
    """Where the entry in *raw* keeps its name, one reading per layout *stride* can be.

    A PREL32 stride (v2 or v3) resolves the name self-relatively and an
    ``abs64`` stride through *delta*, each by the decoder the ``__ksymtab``
    carve itself uses. On a 32-bit port PREL32 v2 and ``abs64`` are both 8
    bytes, so both readings are offered.
    """
    strides = _strides_by_layout(arch)
    decoders = []
    if stride in (strides[LAYOUT_PREL32_V2], strides[LAYOUT_PREL32_V3]):
        decoders.append(_prel32_decoder(Struct(arch.struct_format("i")), raw, entry_phys, None))
    if stride == strides[KSYMTAB_LAYOUT_ABS64]:
        decoders.append(_abs64_decoder(Struct(arch.pointer_format), raw, entry_phys, delta))
    return [decoded[0] for decode in decoders if (decoded := decode(entry_phys)) is not None]


def _strides_by_layout(arch: ArchDefinition) -> dict[str, int]:
    """``{ksymtab layout: kernel_symbol stride}`` on *arch*."""
    return {layout: kernel_symbol_size(layout, arch) for layout in _KERNEL_SYMBOL_LAYOUTS}


def _slot_names(
    ksymtab: KsymtabFacts | None,
    stride: int,
    delta: int,
    lo: int,
    count: int,
    in_run: Mapping[str, int],
    label: str,
) -> tuple[tuple[tuple[str, ...], str] | None, str | None]:
    """The run's slot names from both sources, and which source spoke."""
    from_symbols = _names_by_symbol(in_run, lo, stride, count)
    if ksymtab is None or not ksymtab.ordered_names:
        return (from_symbols, NAMES_KALLSYMS), None
    carved, reason = _names_by_address(ksymtab, stride, delta, lo, count)
    if carved is None:
        return None, reason
    merged, reason = _merge_names(carved, from_symbols, label)
    if merged is None:
        return None, reason
    return (merged, NAMES_KSYMTAB_CARVE if any(carved) else NAMES_KALLSYMS), None


def _names_by_symbol(
    in_run: Mapping[str, int], lo: int, stride: int, count: int
) -> tuple[str, ...]:
    """Slot names from the ``__ksymtab_<name>`` symbols, by index; ``""`` elsewhere."""
    names = [""] * count
    for name, va in in_run.items():
        names[(va - lo) // stride] = name
    return tuple(names)


def _merge_names(
    carved: tuple[str, ...], from_symbols: tuple[str, ...], label: str
) -> tuple[tuple[str, ...] | None, str | None]:
    """The carve's names, kallsyms filling its blanks; a disagreement refuses."""
    merged: list[str] = []
    for index, (ours, theirs) in enumerate(zip(carved, from_symbols, strict=True)):
        if ours and theirs and ours != theirs:
            return None, KCRCTAB_NAMES_DISAGREE_WARNING.format(index, label, ours, theirs)
        merged.append(ours or theirs)
    return tuple(merged), None


def _names_source(sources: set[str]) -> str:
    """Carve names anywhere make the carve the source; else kallsyms."""
    return NAMES_KSYMTAB_CARVE if NAMES_KSYMTAB_CARVE in sources else NAMES_KALLSYMS


def _run_label(bound_name: str) -> str:
    """``"__start___ksymtab_gpl"`` -> ``"ksymtab_gpl"``, for a refusal."""
    return bound_name.removeprefix("__start___")


def _names_by_address(
    ksymtab: KsymtabFacts, stride: int, delta: int, run_va: int, count: int
) -> tuple[tuple[str, ...] | None, str | None]:
    """The carved names that fall inside the run starting at *run_va*, by slot."""
    names = [""] * count
    for i, name in enumerate(ksymtab.ordered_names):
        va = ksymtab.table_start + i * stride + delta
        if not run_va <= va < run_va + count * stride:
            continue
        if (va - run_va) % stride:
            return None, KCRCTAB_MISALIGNED_WARNING.format(va, run_va, stride)
        names[(va - run_va) // stride] = name
    return tuple(names), None


def _entry_width(
    arch: ArchDefinition, crc_span: int, count: int, run: str
) -> tuple[int, str | None]:
    """The CRC entry width *crc_span* bytes over *count* exports implies.

    0 for an empty run. Anything that is not exactly one of `_crc_widths`
    per export is a mismatch between the two tables and declines.
    """
    if crc_span == 0:
        return 0, None
    if crc_span % count == 0 and crc_span // count in _crc_widths(arch):
        return crc_span // count, None
    return 0, KCRCTAB_COUNT_MISMATCH_WARNING.format(crc_span, count, run)


def _crc_widths(arch: ArchDefinition) -> tuple[int, ...]:
    """The entry widths a CRC can be stored in on *arch*: ``u32`` and ``unsigned long``."""
    return tuple(sorted({_U32_WIDTH, arch.pointer_size}))


def _table_from_runs(
    runs: Sequence[_Run], start_phys: int, names_source: str
) -> tuple[_Table | None, str | None]:
    """Assemble a `_Table`, requiring the non-empty runs to share one width."""
    widths = {run.entry_size for run in runs if run.entry_size}
    if len(widths) > 1:
        return None, KCRCTAB_WIDTH_DISAGREES_WARNING.format(*(run.entry_size for run in runs))
    if not widths:
        return _Table((), 0, start_phys, NAMES_NONE), None
    kept = tuple(run for run in runs if run.entry_size)
    return _Table(kept, widths.pop(), start_phys, names_source), None


def _locate_adjacent(
    arch: ArchDefinition, ksymtab: KsymtabFacts
) -> tuple[_Table | None, str | None]:
    """Bound the table as the gap between the export array and the strings blob.

    The gap must be empty (``modversions=False``) or exactly one 4- or 8-byte
    entry per carved export, the table starting at the width's alignment
    after the array. That equality is the continuation check: the word after
    the table is the strings blob's first name, not another CRC.
    """
    boundary = ksymtab.gpl_boundary
    if boundary is None:
        return None, KCRCTAB_NO_BOUNDARY_WARNING
    names = ksymtab.ordered_names
    array_end = ksymtab.table_start + len(names) * kernel_symbol_size(ksymtab.layout, arch)
    if _ends_on_strings(array_end, ksymtab.strings_start):
        return _Table((), 0, array_end), None
    for width in _crc_widths(arch):
        start = align_up(array_end, width)
        if _ends_on_strings(start + len(names) * width, ksymtab.strings_start):
            return _split_runs(names, boundary, start, width), None
    return None, KCRCTAB_NOT_ADJACENT_WARNING.format(ksymtab.strings_start - array_end, len(names))


def _split_runs(names: tuple[str, ...], boundary: int, start: int, width: int) -> _Table:
    """The two contiguous runs a *width*-byte table at *start* splits into."""
    runs = (
        _Run(names[:boundary], start, width),
        _Run(names[boundary:], start + boundary * width, width),
    )
    return _Table(runs, width, start)


def _ends_on_strings(table_end: int, strings_start: int) -> bool:
    """Whether a table ending at *table_end* is followed by the strings blob."""
    return abs(table_end - strings_start) <= _ADJACENCY_SLACK


# ── layout and decoding ──────────────────────────────────────────────────────


def _layout_for(
    width: int, arch: ArchDefinition, version_hint: str | None
) -> tuple[str | None, str | None]:
    """The entry encoding for *width*-byte entries on *arch* at *version_hint*.

    An entry as wide as a pointer and wider than a ``u32`` is a pre-4.10
    ``unsigned long`` CRC; a ``u32``-wide one is ``abs32`` or ``rel32``.
    """
    if width == arch.pointer_size != _U32_WIDTH:
        return LAYOUT_ABS64, None
    before = arch.modversions_relative_crcs_before
    if before is None:
        return LAYOUT_ABS32, None
    release = parse_kernel_version(version_hint or "")
    if release == VERSION_UNAVAILABLE:
        return None, KCRCTAB_LAYOUT_UNDECIDED_WARNING.format(before)
    relative = release < parse_kernel_version(before)
    return (LAYOUT_REL32 if relative else LAYOUT_ABS32), None


def _decode_runs(
    dump: MemoryDump, arch: ArchDefinition, layout: str, table: _Table
) -> tuple[list[list[int]] | None, str | None]:
    """Every run's entries as integers in *layout*, or the first refusal.

    The segment list is snapshotted once here (`SegmentIndex`) because a
    ``rel32`` table follows one displacement per entry and the per-call
    `containing_segment` would rescan it thousands of times.
    """
    decoded: list[list[int]] = []
    segments = SegmentIndex.of(dump) if layout == LAYOUT_REL32 else None
    for run in table.runs:
        words, reason = _read_words(dump, arch, layout, run)
        if words is None:
            return None, reason
        if segments is not None:
            words, reason = _resolve_relative(dump, arch, run, words, segments)
            if words is None:
                return None, reason
        decoded.append(words)
    return decoded, None


#: Struct code per layout: ``rel32`` is signed because it is a displacement.
_WORD_FORMATS = MappingProxyType(
    {
        LAYOUT_ABS32: "I",
        LAYOUT_REL32: "i",
        LAYOUT_ABS64: "Q",
    }
)


def _read_words(
    dump: MemoryDump, arch: ArchDefinition, layout: str, run: _Run
) -> tuple[list[int] | None, str | None]:
    """The raw entries of *run* in the arch's byte order, bounded."""
    if run.span > _MAX_TABLE_BYTES:
        return None, KCRCTAB_TOO_LARGE_WARNING.format(run.span, _MAX_TABLE_BYTES)
    raw = read_phys_or_none(dump, run.table_phys, run.span)
    if raw is None or len(raw) != run.span:
        return None, KCRCTAB_UNREADABLE_WARNING.format(run.span, run.table_phys)
    word = Struct(arch.struct_format(_WORD_FORMATS[layout]))
    return [int(value) for (value,) in word.iter_unpack(raw)], None


def _resolve_relative(
    dump: MemoryDump,
    arch: ArchDefinition,
    run: _Run,
    stored: Sequence[int],
    segments: SegmentIndex,
) -> tuple[list[int] | None, str | None]:
    """``*(u32 *)(entry + stored)`` for every entry, as ``resolve_rel_crc`` did.

    Checked before any read: a displacement too large to be one declines
    the claim that this is a relative table at all, and a target outside
    the dump declines the entry -- and with it the table.
    """
    large = sum(abs(offset) >= _RELATIVE_REACH for offset in stored)
    if len(stored) - large < _ENCODING_AGREEMENT_FRACTION * len(stored):
        return None, KCRCTAB_NOT_RELATIVE_WARNING.format(large, len(stored))
    u32 = Struct(arch.struct_format("I"))
    values: list[int] = []
    for index, offset in enumerate(stored):
        target = run.table_phys + index * run.entry_size + offset
        raw = _read_in_segment(dump, segments, target, u32.size)
        if raw is None:
            return None, KCRCTAB_UNRESOLVED_WARNING.format(index, target)
        values.append(int(u32.unpack(raw)[0]))
    return values, None


def _read_in_segment(
    dump: MemoryDump, segments: SegmentIndex, phys: int, size: int
) -> bytes | None:
    """*size* bytes at *phys* if they lie inside one mapped segment, else None."""
    if phys < 0 or segments.containing(phys) is None:
        return None
    raw = read_phys_or_none(dump, phys, size)
    return raw if raw is not None and len(raw) == size else None


# ── pairing and gates ────────────────────────────────────────────────────────


def _pair(runs: Sequence[_Run], decoded: Sequence[Sequence[int]]) -> tuple[dict[str, int], int]:
    """``{name: crc}`` by position across *runs*, and how many slots had no name."""
    crcs: dict[str, int] = {}
    unpaired = 0
    for run, values in zip(runs, decoded, strict=True):
        for name, crc in zip(run.names, values, strict=True):
            if name:
                crcs[name] = crc
            else:
                unpaired += 1
    return crcs, unpaired


def _content_refusal(layout: str, values: Sequence[int]) -> str | None:
    """The first content gate *values* fail under *layout*, or None."""
    total = len(values)
    zeros = sum(value == 0 for value in values)
    if total - zeros < _MIN_NONZERO_FRACTION * total:
        return KCRCTAB_ZERO_HEAVY_WARNING.format(zeros, total, _MIN_NONZERO_FRACTION)
    repeats = total - len(set(values))
    if repeats > _MAX_DUPLICATE_FRACTION * total:
        return KCRCTAB_DUPLICATE_HEAVY_WARNING.format(repeats, total, _MAX_DUPLICATE_FRACTION)
    if layout == LAYOUT_ABS64:
        wide = sum(value >> 32 != 0 for value in values)
        if wide:
            return KCRCTAB_WIDE_VALUES_WARNING.format(wide, total)
    if layout != LAYOUT_REL32:
        return _absolute_refusal(values)
    return None


def _absolute_refusal(values: Sequence[int]) -> str | None:
    """Decline an absolute table whose values are almost all small displacements."""
    small = sum(-_RELATIVE_REACH <= _as_s32(value) < _RELATIVE_REACH for value in values)
    if small >= _ENCODING_AGREEMENT_FRACTION * len(values):
        return KCRCTAB_LOOKS_RELATIVE_WARNING.format(small, len(values))
    return None


def _as_s32(value: int) -> int:
    """The low 32 bits of *value* read as a signed integer."""
    low = value & 0xFFFF_FFFF
    return low - (1 << 32) if low & (1 << 31) else low


def _anchor_refusal(exported: Sequence[str], crcs: Mapping[str, int]) -> str | None:
    """Decline if a required anchor is exported but was not paired."""
    names = set(exported)
    for anchor in _REQUIRED_ANCHORS:
        if anchor in names and anchor not in crcs:
            return KCRCTAB_ANCHOR_UNPAIRED_WARNING.format(anchor)
    return None
