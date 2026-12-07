"""The ``.data`` scan for ``init_mm`` and the kernel pgd."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump


from pakunoda._logging import synthesis_logger as logger

#: Appended to `_scan_for_init_mm`'s own *sinks.refusals* when it could not even
#: read its scan window from the dump.
#:
#: Distinct from a scan that read successfully and rejected every candidate:
#: the window is not part of the dump at all, so no candidate mm_struct was
#: ever inspected.
INIT_MM_SCAN_UNREADABLE_WARNING = (
    "the {}-byte .data window around init_task at physical {:#x} could not be read from the dump"
)


#: Appended to `_scan_for_init_mm`'s own *sinks.refusals* when the dump answered
#: the read but supplied fewer bytes than the scan's own field layout needs.
#:
#: Same consequence as :data:`INIT_MM_SCAN_UNREADABLE_WARNING` -- no candidate
#: was inspected -- but the window exists and is too short to hold every field
#: the filters read. `MemoryDump.read` raises rather than truncating, so this
#: path is defensive.
INIT_MM_SCAN_TRUNCATED_WARNING = (
    "the .data scan around init_task read only {} of the {} bytes its field layout requires"
)


#: Appended to `_scan_for_init_mm`'s own *sinks.refusals* when candidates passed
#: the structural filters but none, or more than one, carried the
#: independently-known ``swapper_pg_dir``.
#:
#: Also what `logger.warning` reports under its own "init_mm not confirmed"
#: headline, so the log and the refusal cannot drift apart on the evidence.
#: Phrased as a bare evidence clause, like its siblings above, because both
#: consumers embed it in a sentence that has already named the symbol.
INIT_MM_SCAN_NOT_CONFIRMED_WARNING = (
    "{} of {} candidates in the window carry pgd {:#x}, so the window does not identify it"
)


#: Appended to `_scan_for_init_mm`'s own *sinks.refusals* when the scan ran to
#: completion and no slot in the window passed the structural filters at all.
#: Says nothing about whether a ``swapper_pg_dir`` was known, because this
#: constant is also filed on the ``image_window is None`` path where one may
#: well be -- an emptiness claim, not a confirmation one.
INIT_MM_SCAN_NO_CANDIDATE_WARNING = (
    "no mm_struct in the .data scan's {}-byte window around init_task had a "
    "page-aligned, kernel-image pgd with plausible mm_count and mm_users"
)


#: Appended to `_scan_for_init_mm`'s own *sinks.refusals* when every candidate
#: carrying the known ``swapper_pg_dir`` turned out not to head its own
#: ``mmlist``.
#:
#: ``tboot_mm`` (``arch/x86/kernel/tboot.c``) is declared with ``.pgd =
#: swapper_pg_dir`` and plausible counters, so it passes every field filter and
#: carries the *same* pgd as ``init_mm``; the page-table walker cannot separate
#: them either, because they share one page table. Reaching this refusal means
#: the window held the twin and not the original, as when ``init_mm`` sits
#: outside the scan radius; it is filed rather than resolved by proximity,
#: because the twin can be the *nearer* of the two.
#:
#: The wording says "could not be shown to" rather than "is a twin" on purpose:
#: `_heads_its_own_list` fails closed, so a candidate whose ``mmlist`` neighbour
#: could not be read lands in the same bucket as one proved unlinked.
INIT_MM_SCAN_UNLINKED_TWIN_WARNING = (
    "{count} of {passing} candidates in the window carry pgd {pgd:#x} and not "
    "one of them ({addresses}) could be shown to head its own mmlist. A "
    "statically initialised twin cannot -- tboot_mm is declared with init_mm's "
    "pgd and with .mmlist = LIST_HEAD_INIT(init_mm.mmlist) -- and neither can "
    "a candidate whose mmlist neighbour was unreadable, so this window does "
    "not identify init_mm"
)


#: Filed against ``init_mm`` and ``swapper_pg_dir`` when candidates passed the
#: structural filters but nothing could confirm one: no independently-known
#: ``swapper_pg_dir`` was available, so the field could only be *ranked*.
#:
#: Ranking is by distance from ``init_task``, and distance is not evidence of
#: identity -- the filters can admit over a thousand slots. Publishing the
#: winner would put an unproven identity under a static symbol's name. The
#: candidate is still handed to `_build_verified_walker` as a hinted anchor,
#: where ``self_test`` must reproduce ``init_task``'s mapping before it is used.
#:
#: Phrased as a bare evidence clause, like its siblings above, because both
#: consumers embed it in a sentence that has already named the symbol.
INIT_MM_UNCONFIRMED_WARNING = (
    "{} candidates in the window passed the structural filters and no "
    "independently-known swapper_pg_dir was available to confirm one, so "
    "mm_struct {:#x} (pgd {:#x}) at {} bytes from init_task is the nearest "
    "rather than the identified one; distance does not identify a static "
    "symbol"
)


@dataclass(frozen=True)
class InitMmCandidate:
    """One ``mm_struct`` in the scan window that could be ``init_mm``.

    Both addresses are runtime VAs. ``mm_va`` is `init_mm` itself, which
    nothing else in the pipeline can supply on a ``CONFIG_KALLSYMS_ALL=n``
    kernel; *distance* is bytes from ``init_task``, physical.
    """

    mm_va: int
    pgd_va: int
    distance: int
    #: True when the candidate's ``pgd`` matched an independently-known
    #: ``swapper_pg_dir``, which is a proof rather than a preference.
    #: Nothing weaker may publish a symbol, and in particular a survivor
    #: count of one may not: the filters can admit over a thousand slots, so
    #: "only one passed" would make the weak filter its own discriminator.
    confirmed: bool = False


#: tunable -- how far either side of ``init_task`` the ``init_mm`` scan looks.
#:
#: The next power of two above the largest ``init_task``-to-``init_mm``
#: distance seen across the validation corpus (4.4 MiB, x86_64
#: 5.14.0-611.45.1.el9_7; measurement ``init_task_to_init_mm``); a radius below
#: it can leave ``init_mm`` outside the window while ``tboot_mm``, much closer
#: to ``init_task``, stays inside. Costs one 16 MiB read per image.
_INIT_MM_SCAN_RADIUS = 8 * 1024 * 1024


#: The radii the scan tries, widest first.
#:
#: `MemoryDump.read` raises rather than truncating when a span leaves the
#: physical range it starts in, so a dump whose ``init_task`` sits near the end
#: of its range would refuse the wide window; the 4 MiB retry still reads it. A
#: narrower window is a smaller search, never a wrong answer, because every
#: acceptance rule is a property of the candidate rather than of the population.
_INIT_MM_SCAN_RADII = (_INIT_MM_SCAN_RADIUS, 4 * 1024 * 1024)


def _heads_its_own_list(
    node_va: int,
    next_va: int,
    pointer_size: int,
    read_ptr_at_va: Callable[[int], int | None] | None,
) -> bool:
    """Whether the ``list_head`` at *node_va*, whose ``next`` is *next_va*, heads its own list.

    ``list_add`` keeps ``node->next->prev == node``; an empty head passes trivially. ``tboot_mm``,
    declared ``.mmlist = LIST_HEAD_INIT(init_mm.mmlist)``, reads back ``&init_mm.mmlist`` and fails.
    *read_ptr_at_va* takes a runtime VA and is consulted only for a non-empty list; without it, or
    when it declines, this fails closed -- an abstention rather than a wrong ``init_mm``.
    """
    if next_va == node_va:
        return True
    if read_ptr_at_va is None:
        return False
    return read_ptr_at_va(next_va + pointer_size) == node_va


@dataclass(frozen=True)
class MmStructOffsets:
    """Byte offsets of the ``mm_struct`` members the ``.data`` scan reads.

    Only ``pgd`` is required; a counter left None skips its plausibility
    filter, and a None ``mmlist`` skips the twin gate.
    """

    pgd: int
    mm_count: int | None = None
    mm_users: int | None = None
    #: The one member that separates `init_mm` from `tboot_mm`; every other
    #: field the scan reads is byte-identical between them by declaration.
    mmlist: int | None = None


@dataclass(frozen=True)
class _InitMmFrame:
    """Where the scan's candidates live: the address frame and the expected pgd."""

    #: Converts a physical slot back to its runtime VA.
    image_delta: int
    expected_pgd_va: int | None = None
    va_bits: int | None = None
    kernel_version: str | None = None
    kaslr_shift: int | None = None


@dataclass(frozen=True)
class _ScanSinks:
    """Optional lists the scan appends to: refusal causes and every candidate."""

    refusals: list[str] | None = None
    candidates: list[InitMmCandidate] | None = None


_NO_SINKS = _ScanSinks()


def _scan_for_init_mm(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    offsets: MmStructOffsets,
    *,
    frame: _InitMmFrame,
    sinks: _ScanSinks = _NO_SINKS,
    read_ptr_at_va: Callable[[int], int | None] | None = None,
) -> InitMmCandidate | None:
    """Find ``init_mm`` in ``.data`` within ±:data:`_INIT_MM_SCAN_RADIUS` of *init_task_phys*.

    Candidates are pointer-aligned slots whose ``pgd`` is a page-aligned runtime
    kernel-image VA, with plausible ``mm_count`` and ``mm_users`` -- a filter, not
    an identification. With *frame.expected_pgd_va*, the answer is the unique
    candidate carrying that pgd and heading its own ``mmlist`` (the ``tboot_mm``
    gate, skipped when *offsets.mmlist* is None), else None. Without it, the
    nearest candidate is returned with ``confirmed=False``: never published, only
    offered to the page-table walker as a hint it must self-test.

    The pgd window is `ArchDefinition.runtime_kernel_image_va_range` keyed on
    *frame*: pass *va_bits* and *kernel_version* when known, because a window for
    the wrong width rejects every real candidate; a window the architecture
    cannot state refuses. *frame.image_delta* maps a physical slot to its runtime
    VA. *sinks.refusals* receives the cause whenever nothing is identified (the
    unconfirmed return included); *sinks.candidates* every filter survivor.
    """
    layout = _InitMmFieldLayout(
        offsets.pgd,
        offsets.mm_count,
        offsets.mm_users,
        offsets.mmlist,
        arch.pointer_size,
    )
    image_range = _image_pgd_window(arch, frame, sinks.refusals)
    if image_range is None:
        return None
    window = _read_scan_window(dump, init_task_phys, layout.extent, sinks.refusals)
    if window is None:
        return None
    scan = _InitMmScan(arch, layout, init_task_phys, frame, read_ptr_at_va)
    tally = scan.tally(window, image_range, sinks.candidates)
    return _init_mm_verdict(tally, frame.expected_pgd_va, window.size, sinks.refusals)


@dataclass(frozen=True)
class _InitMmFieldLayout:
    """Where the scan reads each ``mm_struct`` field, relative to a candidate slot.

    *pointer_size* is also the scan stride: `mm_struct` is only guaranteed to
    sit on a pointer boundary, so a fixed 8-byte stride would skip half the
    slots on ILP32. The finer stride also widens what the unconfirmed nearest
    candidate is chosen from, so where no pgd is known to confirm against it
    widens what can be got wrong as well as what can be recovered.
    """

    pgd: int
    mm_count: int | None
    mm_users: int | None
    mmlist: int | None
    pointer_size: int

    @property
    def extent(self) -> int:
        """The maximum field offset the scan reads, plus that field's width."""
        extent = self.pgd + self.pointer_size
        if self.mm_count is not None:
            extent = max(extent, self.mm_count + 4)
        if self.mm_users is not None:
            extent = max(extent, self.mm_users + 4)
        if self.mmlist is not None:
            extent = max(extent, self.mmlist + self.pointer_size)
        return extent


@dataclass(frozen=True)
class _ScanWindow:
    """The physical bytes the ``init_mm`` scan examines."""

    data: bytes
    #: Physical address of ``data[0]``.
    start: int
    #: ``2 * radius``: the span the refusals report, without the layout overhang.
    size: int


def _file_refusal(refusal_sink: list[str] | None, cause: str) -> None:
    """Append *cause* to *refusal_sink* when the caller supplied one."""
    if refusal_sink is not None:
        refusal_sink.append(cause)


def _image_pgd_window(
    arch: ArchDefinition,
    frame: _InitMmFrame,
    refusal_sink: list[str] | None,
) -> tuple[int, int] | None:
    """The runtime kernel-image window a candidate's ``pgd`` must fall in, or None.

    Resolved before the read, since without it every slot would fail the filter.
    A missing window is filed as the no-candidate cause, which is what it amounts
    to. *frame.kaslr_shift* moves the window when the architecture admits it.
    """
    image_window = arch.runtime_kernel_image_va_range(
        frame.kaslr_shift, va_bits=frame.va_bits, kernel_version=frame.kernel_version
    )
    if image_window is None:
        _file_refusal(
            refusal_sink,
            INIT_MM_SCAN_NO_CANDIDATE_WARNING.format(2 * _INIT_MM_SCAN_RADIUS),
        )
    return image_window


def _read_scan_window(
    dump: MemoryDump,
    init_task_phys: int,
    extent: int,
    refusal_sink: list[str] | None,
) -> _ScanWindow | None:
    """The widest window of :data:`_INIT_MM_SCAN_RADII` the dump will read, or None.

    Widest first, narrowing only on a read that failed outright. The refusal,
    if every radius fails, names the widest attempt: that is the window the
    scan wanted, and reporting the fallback's smaller span would understate
    what is missing from the dump.
    """
    for radius in _INIT_MM_SCAN_RADII:
        start = max(0, init_task_phys - radius)
        try:
            data = dump.read(start, 2 * radius + extent)
        except Exception:
            continue
        return _usable_window(_ScanWindow(data, start, 2 * radius), extent, refusal_sink)
    _file_refusal(
        refusal_sink,
        INIT_MM_SCAN_UNREADABLE_WARNING.format(
            2 * _INIT_MM_SCAN_RADIUS + extent,
            max(0, init_task_phys - _INIT_MM_SCAN_RADIUS),
        ),
    )
    return None


def _usable_window(
    window: _ScanWindow,
    extent: int,
    refusal_sink: list[str] | None,
) -> _ScanWindow | None:
    """*window*, unless it is too short to hold one candidate's field layout."""
    if len(window.data) >= extent:
        return window
    _file_refusal(
        refusal_sink,
        INIT_MM_SCAN_TRUNCATED_WARNING.format(len(window.data), extent),
    )
    return None


def _plausible_mm_slots(
    window: bytes,
    layout: _InitMmFieldLayout,
    arch: ArchDefinition,
    image_range: tuple[int, int],
) -> Iterator[tuple[int, int]]:
    """``(offset, masked pgd)`` for every slot of *window* passing the cheap filters.

    The hot loop: its body runs once per slot of a 16 MiB window, so the
    bounds and the bound methods are read into locals once rather than re-asked
    per slot, and only passing slots cross the generator boundary. The ``pgd``
    must be inside the kernel-image window AND page-aligned (>= 4 KB).
    ``mm_count``: init_mm has mm_count >= 1 (always referenced by the kernel);
    the upper bound 10 filters noise. ``mm_users``: init_mm has mm_users >= 1;
    the upper bound 1000 is generous (typical value is 2).
    """
    unpack, mask = struct.unpack_from, arch.mask_pointer
    ptr_fmt, i32_fmt = arch.pointer_format, f"{arch.endianness.value}i"
    image_lo, image_hi = image_range
    pgd_off, count_off, users_off = layout.pgd, layout.mm_count, layout.mm_users
    for off in range(0, len(window) - layout.extent, layout.pointer_size):
        pgd_val = unpack(ptr_fmt, window, off + pgd_off)[0]
        if pgd_val == 0:
            continue
        masked = mask(pgd_val)
        if not (image_lo <= masked <= image_hi) or (masked & 0xFFF) != 0:
            continue
        if count_off is not None and not 1 <= unpack(i32_fmt, window, off + count_off)[0] <= 10:
            continue
        if users_off is not None and not 1 <= unpack(i32_fmt, window, off + users_off)[0] <= 1000:
            continue
        yield off, masked


@dataclass
class _InitMmTally:
    """Every candidate that passed the structural filters, sorted by what proved it."""

    confirmed: list[InitMmCandidate] = field(default_factory=list)
    #: Candidates that carry the expected pgd but do not head their own
    #: mmlist -- ``tboot_mm`` and anything else statically initialised from
    #: ``init_mm``. Kept so the refusal can name them rather than report a
    #: bare zero, which would read as "the window was empty".
    unlinked_twins: list[InitMmCandidate] = field(default_factory=list)
    nearest: InitMmCandidate | None = None
    passing: int = 0

    def add(self, candidate: InitMmCandidate, heads_own_list: bool) -> None:
        """Count *candidate*; a pgd match is filed by whether it heads its mmlist."""
        self.passing += 1
        if candidate.confirmed:
            (self.confirmed if heads_own_list else self.unlinked_twins).append(candidate)
        if self.nearest is None or candidate.distance < self.nearest.distance:
            self.nearest = candidate


@dataclass(frozen=True)
class _InitMmScan:
    """One ``init_mm`` scan's fixed inputs: what turns a passing slot into a candidate."""

    arch: ArchDefinition
    layout: _InitMmFieldLayout
    init_task_phys: int
    frame: _InitMmFrame
    read_ptr_at_va: Callable[[int], int | None] | None

    def tally(
        self,
        window: _ScanWindow,
        image_range: tuple[int, int],
        candidate_sink: list[InitMmCandidate] | None,
    ) -> _InitMmTally:
        """Classify every slot of *window* that passes `_plausible_mm_slots`."""
        tally = _InitMmTally()
        for off, pgd_va in _plausible_mm_slots(window.data, self.layout, self.arch, image_range):
            candidate = self._candidate_at(window.start + off, pgd_va)
            if candidate_sink is not None:
                candidate_sink.append(candidate)
            heads = candidate.confirmed and self._heads_own_mmlist(candidate, window.data, off)
            tally.add(candidate, heads)
        return tally

    def _candidate_at(self, phys: int, pgd_va: int) -> InitMmCandidate:
        """The candidate whose ``mm_struct`` starts at physical *phys*."""
        expected = self.frame.expected_pgd_va
        return InitMmCandidate(
            mm_va=self.arch.mask_pointer(phys + self.frame.image_delta),
            pgd_va=pgd_va,
            distance=abs(phys - self.init_task_phys),
            confirmed=expected is not None and pgd_va == expected,
        )

    def _heads_own_mmlist(self, candidate: InitMmCandidate, window: bytes, off: int) -> bool:
        """Whether a pgd-matched *candidate* heads its own ``mmlist`` (True without the offset).

        The pgd got it this far and cannot get it further: `tboot_mm` carries
        the same one. Only the list-head invariant separates them, and it runs
        here rather than in the slot filter because it may cost a second read
        and only a pgd match earns that.
        """
        mmlist_off = self.layout.mmlist
        if mmlist_off is None:
            return True
        return _heads_its_own_list(
            self.arch.mask_pointer(candidate.mm_va + mmlist_off),
            self.arch.mask_pointer(
                struct.unpack_from(self.arch.pointer_format, window, off + mmlist_off)[0]
            ),
            self.layout.pointer_size,
            self.read_ptr_at_va,
        )


def _init_mm_verdict(
    tally: _InitMmTally,
    expected_pgd_va: int | None,
    scan_size: int,
    refusal_sink: list[str] | None,
) -> InitMmCandidate | None:
    """The scan's answer from *tally*, filing the cause of any non-identification."""
    if expected_pgd_va is not None:
        return _pgd_confirmed_verdict(tally, expected_pgd_va, refusal_sink)
    if tally.nearest is not None:
        return _nearest_unconfirmed_verdict(tally.nearest, tally.passing, refusal_sink)
    _file_refusal(refusal_sink, INIT_MM_SCAN_NO_CANDIDATE_WARNING.format(scan_size))
    return None


def _pgd_confirmed_verdict(
    tally: _InitMmTally,
    expected_pgd_va: int,
    refusal_sink: list[str] | None,
) -> InitMmCandidate | None:
    """The unique linked pgd match, or None with the cause logged and filed.

    Single source of truth for both audiences: `logger` and `refusal_sink`
    must never be able to drift apart on why this declined. The log line
    carries the headline the refusals supply themselves.
    """
    if len(tally.confirmed) == 1:
        logger.info(
            "init_mm confirmed at %#x: its pgd is swapper_pg_dir %#x, "
            "uniquely among %d candidates in the window",
            tally.confirmed[0].mm_va,
            expected_pgd_va,
            tally.passing,
        )
        return tally.confirmed[0]
    cause = _not_confirmed_cause(tally, expected_pgd_va)
    logger.warning("init_mm not confirmed: %s", cause)
    _file_refusal(refusal_sink, cause)
    return None


def _not_confirmed_cause(tally: _InitMmTally, expected_pgd_va: int) -> str:
    """Why the pgd matches in *tally* did not identify ``init_mm``.

    When every pgd match was a static twin, saying "0 of N candidates carry
    pgd X" would be false -- they all carried it -- and would send an operator
    looking for a missing candidate instead of at the one the window actually
    holds.
    """
    if not tally.confirmed and tally.unlinked_twins:
        return INIT_MM_SCAN_UNLINKED_TWIN_WARNING.format(
            count=len(tally.unlinked_twins),
            passing=tally.passing,
            pgd=expected_pgd_va,
            addresses=", ".join(f"{c.mm_va:#x}" for c in tally.unlinked_twins),
        )
    return INIT_MM_SCAN_NOT_CONFIRMED_WARNING.format(
        len(tally.confirmed),
        tally.passing,
        expected_pgd_va,
    )


def _nearest_unconfirmed_verdict(
    nearest: InitMmCandidate,
    passing: int,
    refusal_sink: list[str] | None,
) -> InitMmCandidate:
    """Hand back the nearest candidate unconfirmed, with the cause logged and filed.

    Same single-source-of-truth rule the confirmed path follows: the sink and
    the log must not be able to drift apart on why this declined, so both
    render one string.
    """
    cause = INIT_MM_UNCONFIRMED_WARNING.format(
        passing,
        nearest.mm_va,
        nearest.pgd_va,
        nearest.distance,
    )
    logger.info("init_mm not identified: %s", cause)
    _file_refusal(refusal_sink, cause)
    return nearest
