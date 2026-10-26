"""The ``.data`` scan for ``init_mm`` and the kernel pgd.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump


from pakunoda.symbol_synthesis._log import logger

#: Appended to `_scan_for_init_mm`'s own *refusal_sink* when it could not even
#: read its scan window from the dump.
#:
#: Distinct from a scan that read successfully and rejected every candidate:
#: an exception here means the window this function wants to examine is not
#: part of the dump at all, so no candidate mm_struct was ever inspected. R39.
INIT_MM_SCAN_UNREADABLE_WARNING = (
    "the {}-byte .data window around init_task at physical {:#x} could not be read from the dump"
)


#: Appended to `_scan_for_init_mm`'s own *refusal_sink* when the dump answered
#: the read but supplied fewer bytes than the scan's own field layout needs.
#:
#: A short read has the same consequence as
#: :data:`INIT_MM_SCAN_UNREADABLE_WARNING` -- no candidate was inspected --
#: but a different cause: the window exists, it is simply too close to a
#: physical boundary to hold every field the filters read. Production
#: `MemoryDump.read` always raises rather than truncating, so this path is a
#: defensive one, exercised directly rather than through a real dump. R39.
INIT_MM_SCAN_TRUNCATED_WARNING = (
    "the .data scan around init_task read only {} of the {} bytes its field layout requires"
)


#: Appended to `_scan_for_init_mm`'s own *refusal_sink* when candidates passed
#: the structural filters but none, or more than one, carried the
#: independently-known ``swapper_pg_dir``.
#:
#: Also what `logger.warning` reports, under its own "init_mm not confirmed"
#: headline, so the log and the refusal cannot drift apart on the evidence --
#: the failure this constant exists to fix was one string reaching `logger`
#: and a different, generic one (or none) reaching the refusal.
#:
#: Phrased as a bare evidence clause, like its three siblings above, because
#: both consumers embed it in a sentence that has already named the symbol.
#: Carrying its own "init_mm not confirmed:" headline made the composed
#: refusals read "'init_mm' was not identified: init_mm not confirmed: ..."
#: -- the headline belongs to the log line, which has no other subject. R39.
INIT_MM_SCAN_NOT_CONFIRMED_WARNING = (
    "{} of {} candidates in the window carry pgd {:#x}, so the window does not identify it"
)


#: Appended to `_scan_for_init_mm`'s own *refusal_sink* when the scan ran to
#: completion and no slot in the window passed the structural filters at all.
#: Says nothing about whether a ``swapper_pg_dir`` was known, because this
#: constant is also filed on the ``image_window is None`` path where one may
#: well be -- an emptiness claim, not a confirmation one. R39.
INIT_MM_SCAN_NO_CANDIDATE_WARNING = (
    "no mm_struct in the .data scan's {}-byte window around init_task had a "
    "page-aligned, kernel-image pgd with plausible mm_count and mm_users"
)


#: Appended to `_scan_for_init_mm`'s own *refusal_sink* when every candidate
#: carrying the known ``swapper_pg_dir`` turned out not to head its own
#: ``mmlist``.
#:
#: This is the R23 defect stated as a refusal. ``tboot_mm``
#: (``arch/x86/kernel/tboot.c``) is declared with ``.pgd = swapper_pg_dir``,
#: ``.mm_users = ATOMIC_INIT(2)`` and ``.mm_count = ATOMIC_INIT(1)``, so it
#: passes every filter this scan had and it carries the *same* pgd as the real
#: ``init_mm``: measured byte-identical pgd on all nine x86-64 corpus images
#: that have a paired ISF. The page-table walker cannot separate them either,
#: because they share one page table, and every Linux PGD maps the kernel half
#: identically -- ``PageTableWalker.self_test`` checks granule and level count,
#: not identity. Reaching this refusal therefore means the window held the twin
#: and not the original, which is what happens when ``init_mm`` sits outside
#: the scan radius. Filed rather than resolved by proximity, because on those
#: three images the twin is the *nearer* of the two.
#:
#: The wording says "could not be shown to" rather than "is a twin" on purpose.
#: `_heads_its_own_list` fails closed, so a candidate whose ``mmlist`` neighbour
#: could not be read lands in the same bucket as one that was proved unlinked,
#: and the two are not the same finding. Every corpus image measured has an
#: empty ``mmlist``, where the test needs no read at all, so the distinction is
#: defensive -- but a refusal that asserts an identification it did not make is
#: the failure this whole item exists to remove.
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
#: identity -- the filters admit 1132 slots on ``debian-12_6.1.0-28-arm64``.
#: Publishing the winner would put an unproven identity under a static
#: symbol's name, which is the failure :data:`INIT_MM_WITHDRAWN_WARNING`
#: prevents on the other route. The candidate is still handed to
#: `_build_verified_walker` as a hinted anchor, where ``self_test`` must
#: reproduce ``init_task``'s mapping before it is used.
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

    Both addresses are runtime VAs. ``mm_va`` is the thing the scan used to
    compute and then discard: `init_mm` itself, which the caller needs and
    which nothing else in the pipeline can supply on a
    ``CONFIG_KALLSYMS_ALL=n`` kernel.
    """

    mm_va: int
    pgd_va: int
    distance: int
    #: True when the candidate's ``pgd`` matched an independently-known
    #: ``swapper_pg_dir``, which is a proof rather than a preference.
    #: Nothing weaker may publish a symbol, and in particular a survivor
    #: count of one may not: the filters admit 1132
    #: slots on ``debian-12_6.1.0-28-arm64``, so "only one passed" describes
    #: synthetic memory rather than a real image, and it would make the weak
    #: filter its own discriminator. `recovery/utsname.py` states the rule --
    #: a cap is a budget for work, never a licence to answer.
    confirmed: bool = False


#: tunable -- how far either side of ``init_task`` the ``init_mm`` scan looks.
#:
#: Measured, and widened from 4 MiB for a measurement rather than for comfort.
#: The distance from ``init_task`` to ``init_mm`` across the thirteen corpus
#: images that carry a paired ISF runs from 0.76 MiB
#: (``debian-12_6.1.0-28-arm64``) to **4.38 MiB** (``alma-9`` and ``rocky-9``,
#: both 5.14.0-427.el9), with ``alma-8`` at 4.29 MiB. The old 4 MiB radius put
#: those three outside the window -- and since ``tboot_mm`` sits 0.08-0.09 MiB
#: from ``init_task`` on the same images, the window contained the twin and not
#: the original, which is precisely how R23 published ``tboot_mm``. 8 MiB is
#: the next power of two above the measured maximum, 1.8x the largest distance
#: observed. It costs one 16 MiB read and twice the loop iterations; the scan
#: runs once per image inside a 25-second pipeline.
_INIT_MM_SCAN_RADIUS = 8 * 1024 * 1024


#: The radii the scan tries, widest first.
#:
#: `MemoryDump.read` is all-or-nothing: it raises rather than truncating when a
#: span leaves the physical range it starts in. So the wider radius, on its own,
#: could newly refuse a dump whose ``init_task`` sits within 8 MiB of the end of
#: its range -- a dump the previous 4 MiB window read without trouble. Retrying
#: at the old radius makes the widening purely additive: it can gain a window,
#: never lose one. A narrower window is a smaller search, never a wrong answer,
#: because every acceptance rule below is a property of the candidate rather
#: than of the population.
_INIT_MM_SCAN_RADII = (_INIT_MM_SCAN_RADIUS, 4 * 1024 * 1024)


def _heads_its_own_list(
    node_va: int,
    next_va: int,
    pointer_size: int,
    read_ptr_at_va: Callable[[int], int | None] | None,
) -> bool:
    """Whether the ``list_head`` at *node_va* is really on the list it names.

    The invariant is the one ``list_add`` maintains and a static initialiser
    cannot fake: for any node genuinely linked into a ring,
    ``node->next->prev == node``. An empty, well-formed head satisfies it
    trivially, because ``next`` is the node itself.

    This is what separates ``init_mm`` from ``tboot_mm``. Both are static
    ``mm_struct`` objects in ``.data``, both carry ``pgd == swapper_pg_dir``,
    both have ``mm_users == 2``, and their ``mm_count`` values (2 and 1 on the
    corpus) overlap the plausible range -- no filter over an ``mm_struct``'s own
    fields tells them apart. But ``tboot_mm`` is declared
    ``.mmlist = LIST_HEAD_INIT(init_mm.mmlist)``, so its ``next`` and ``prev``
    both point at *init_mm's* ``mmlist`` and nothing ever links it in.
    Following ``next`` and reading back ``prev`` therefore lands on
    ``&init_mm.mmlist``, not on ``&tboot_mm.mmlist``, and the twin is rejected.
    Measured on all thirteen corpus images with a paired ISF: ``init_mm``
    passes on 13 of 13, and ``tboot_mm`` fails on all 9 of the x86-64 ones
    (the other four are AArch64, which has no ``tboot_mm``). No threshold, no
    margin -- a structural invariant that either holds or does not. ``efi_mm``,
    the third static ``mm_struct``, does head its own ``mmlist`` and is
    rejected instead by the pgd test: its ``pgd`` is 0 on every x86-64 image
    measured and a linear-map address on every AArch64 one, never
    ``swapper_pg_dir``.

    *read_ptr_at_va* reads a pointer at a runtime virtual address, and is only
    consulted for a non-empty list. Without it -- or when it declines, which a
    ``mmlist`` neighbour in the slab can provoke on a dump with no usable
    translation -- a non-empty head cannot be verified and this returns False.
    Failing closed here costs an abstention; failing open costs a wrong
    ``init_mm`` published where, under ``CONFIG_KALLSYMS_ALL=n``, nothing
    downstream can contradict it.
    """
    if next_va == node_va:
        return True
    if read_ptr_at_va is None:
        return False
    return read_ptr_at_va(next_va + pointer_size) == node_va


def _scan_for_init_mm(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    pgd_byte_offset: int,
    *,
    image_delta: int,
    mm_count_off: int | None = None,
    mm_users_off: int | None = None,
    mmlist_off: int | None = None,
    expected_pgd_va: int | None = None,
    refusal_sink: list[str] | None = None,
    va_bits: int | None = None,
    kernel_version: str | None = None,
    read_ptr_at_va: Callable[[int], int | None] | None = None,
    kaslr_shift: int | None = None,
    candidate_sink: list[InitMmCandidate] | None = None,
) -> InitMmCandidate | None:
    """Find ``init_mm`` by scanning ``.data`` near ``init_task``.

    Every candidate is an ``mm_struct`` whose ``pgd`` points into the kernel
    image and is page-aligned, with plausible ``mm_count`` and ``mm_users``.
    That is a filter, not an identification: measured on
    ``debian-12_6.1.0-28-arm64``, **1132** slots in the 8 MB window pass it.
    The predecessor of this function narrowed those to one by taking whichever
    was physically closest to ``init_task``, while its docstring claimed to
    have found "the unique ``mm_struct``" -- a nearest-neighbour guess
    presented as a proof.

    *expected_pgd_va* narrows it. ``swapper_pg_dir`` is known independently --
    vmcoreinfo publishes it, and the ``active_mm`` chain supplies it whenever
    that chain lands on the real ``init_mm`` -- and requiring a candidate to
    carry it removes all but a handful. It is not on its own a proof, which is
    the R23 defect: on x86-64 ``tboot_mm`` is statically declared with
    ``.pgd = swapper_pg_dir``, so it carries the expected value byte-for-byte,
    and it sits 0.08 MiB from ``init_task`` where ``init_mm`` can sit 4.4 MiB
    away. On ``alma-8``, ``alma-9`` and ``rocky-9`` the old 4 MiB window held
    the twin alone, called it unique and published it.

    *mmlist_off* supplies the discriminator, and it is a structural invariant
    rather than a preference: a candidate is accepted only if it heads its own
    ``mmlist`` (``node->next->prev == node``), which ``tboot_mm``'s
    ``LIST_HEAD_INIT(init_mm.mmlist)`` initialiser cannot satisfy. See
    `_heads_its_own_list` for the measurement. When it is None the gate cannot
    run -- no BTF in the corpus lacks ``mm_struct.mmlist``, so this is the
    defensive path -- and the pgd test stands alone, exactly as before.
    *read_ptr_at_va* is passed straight to that gate, and matters only for a
    non-empty ``mmlist``; every corpus image measured has an empty one.

    Requiring a unique surviving match is what makes the answer verifiable;
    more than one match, or none, means the window does not settle it and the
    caller is told so rather than handed a neighbour.

    Without *expected_pgd_va* the ``mmlist`` gate has nothing to run on -- it
    is applied to pgd matches only, so that a candidate pays for the extra read
    only once it has earned it -- and the closest candidate is returned with
    ``confirmed=False``. On x86-64 that nearest candidate may well be
    ``tboot_mm``, which sits an order of magnitude closer to ``init_task`` than
    ``init_mm`` does. It is not published, and as a walker anchor it is
    harmless for the same reason it is undetectable there: it carries
    ``init_mm``'s own ``pgd``. That flag decides what the
    caller may do with it: an unconfirmed candidate is never published as
    ``init_mm`` or ``swapper_pg_dir``, and is passed to the page-table walker
    as a hinted anchor, which accepts it only if it reproduces ``init_task``'s
    known mapping. Returning it rather than None hands evidence to the one
    consumer that can test it. See :data:`INIT_MM_UNCONFIRMED_WARNING`.

    Scans ±:data:`_INIT_MM_SCAN_RADIUS` around *init_task_phys* at pointer
    alignment. *image_delta* converts a physical slot back to its runtime VA;
    ``init_mm`` is a static ``.data`` symbol, so the kernel-image regime is the
    right one.

    *va_bits* and *kernel_version* are the two halves of the key the kernel-image
    window is drawn from, and a caller that has them must pass them, because the
    ``pgd`` filter below is a *window* and no longer a floor. The two fail in
    opposite directions: a floor set for the wrong address width failed open and
    merely let extra candidates through, whereas a window set for the wrong
    width rejects every real one. A 39-bit arm64 kernel maps its image at
    ``0xffffffc0…`` and the 48-bit default window sits 127.75 TiB away from it,
    so the width is not a detail this scan can afford to default. Both may be
    None, and the architecture then answers with the lowest of its candidate
    windows -- lowest rather than narrowest, the candidates being equally wide;
    where it cannot place the image at that width at all it answers None, and
    this function refuses rather than scanning with no upper bound.

    *kaslr_shift* is the measured image slide, the third half of that key: the
    ``pgd`` slots hold runtime pointers, so the window is
    `ArchDefinition.runtime_kernel_image_va_range`. None leaves the link-frame
    window this scan always used (R233).

    *refusal_sink*, when given, receives the specific reason whenever this
    function declines to *identify* a candidate -- one of
    :data:`INIT_MM_SCAN_UNREADABLE_WARNING`,
    :data:`INIT_MM_SCAN_TRUNCATED_WARNING`,
    :data:`INIT_MM_SCAN_NOT_CONFIRMED_WARNING`,
    :data:`INIT_MM_SCAN_NO_CANDIDATE_WARNING`,
    :data:`INIT_MM_SCAN_UNLINKED_TWIN_WARNING`, or
    :data:`INIT_MM_UNCONFIRMED_WARNING`. Note that is wider than "on every
    ``None`` return": the unconfirmed case files a cause *and* returns the
    candidate, because the caller must still hand it to the walker.

    Optional, and appending is the only thing it is used for: this function's
    own return value is unchanged by whether a sink was given, so the one
    existing caller that does not need the cause
    (:func:`_scan_for_kernel_pgd`) is untouched. R39.
    """
    layout = _InitMmFieldLayout(
        pgd_byte_offset,
        mm_count_off,
        mm_users_off,
        mmlist_off,
        arch.pointer_size,
    )
    image_range = _image_pgd_window(
        arch,
        kaslr_shift,
        va_bits,
        kernel_version,
        refusal_sink,
    )
    if image_range is None:
        return None
    window = _read_scan_window(dump, init_task_phys, layout.extent, refusal_sink)
    if window is None:
        return None
    scan = _InitMmScan(
        arch,
        layout,
        init_task_phys,
        image_delta,
        expected_pgd_va,
        read_ptr_at_va,
    )
    tally = scan.tally(window, image_range, candidate_sink)
    return _init_mm_verdict(tally, expected_pgd_va, window.size, refusal_sink)


@dataclass(frozen=True)
class _InitMmFieldLayout:
    """Where the scan reads each ``mm_struct`` field, relative to a candidate slot.

    *pointer_size* is also the scan stride. Pointer-aligned, not cache-line
    aligned: `mm_struct` is only guaranteed to sit on a pointer boundary. Taken
    from the architecture rather than fixed at 8, because on ILP32 a hardcoded 8
    skips every odd 4-byte slot -- half the candidate positions -- and `init_mm`
    need not be in the half that survives. It does not fail closed there, and
    nothing below makes it do so: doubling the candidate positions also doubles
    what the nearest candidate is chosen from, and that choice ranks on distance
    to `init_task` alone. Where `expected_pgd_va` is None there is nothing to
    confirm against, so a 4-mod-8 slot that passes the filters and lands closer
    than the real `init_mm` is the one returned, and its pgd becomes the
    caller's `unconfirmed_pgd_hint`. Read this as widening what can be recovered
    *and* what can be got wrong, not as a guarantee of silence.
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
    kaslr_shift: int | None,
    va_bits: int | None,
    kernel_version: str | None,
    refusal_sink: list[str] | None,
) -> tuple[int, int] | None:
    """The runtime kernel-image window a candidate's ``pgd`` must fall in.

    Resolved before the read, because a window the architecture declines to
    state is not something the scan can work around: every slot would fail the
    filter, at the cost of an 8 MB read on the way to the same answer. The cause
    is filed as the no-candidate one rather than under a fifth constant, because
    that is precisely what happened -- the window admitted nothing -- and a
    caller composing a refusal needs the outcome, not the internal reason the
    bound was unavailable. The slots hold runtime pointers, so the window is
    moved by *kaslr_shift* when the architecture admits it
    (`runtime_kernel_image_va_range`); None keeps the link window.
    """
    image_window = arch.runtime_kernel_image_va_range(
        kaslr_shift, va_bits=va_bits, kernel_version=kernel_version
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

    The hot loop: its body runs a million times over the 8 MB window, so the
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
    image_delta: int
    expected_pgd_va: int | None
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
        return InitMmCandidate(
            mm_va=self.arch.mask_pointer(phys + self.image_delta),
            pgd_va=pgd_va,
            distance=abs(phys - self.init_task_phys),
            confirmed=self.expected_pgd_va is not None and pgd_va == self.expected_pgd_va,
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
    carries the headline the refusals supply themselves. R39.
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
    holds. R23.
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
    render one string. R39.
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


def _scan_for_kernel_pgd(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    pgd_byte_offset: int,
    *,
    mm_count_off: int | None = None,
    mm_users_off: int | None = None,
    va_bits: int | None = None,
    kernel_version: str | None = None,
) -> int | None:
    """Return just the ``swapper_pg_dir`` VA from :func:`_scan_for_init_mm`.

    The original entry point, kept because the pgd is all several callers want.
    It cannot confirm anything -- confirmation needs an ``expected_pgd_va``,
    and a caller asking for the pgd is by definition the one that does not have
    it -- so this is always the nearest-candidate guess.

    It therefore also passes no ``mmlist_off``, and R23's ``tboot_mm`` gate
    never runs here. That is not an oversight left open: the gate only ever
    filters candidates that already matched an ``expected_pgd_va``, and this
    entry point has none to give it. As of R23 it has no production caller at
    all -- ``synthesize_data_symbols`` reaches `_scan_for_init_mm` directly --
    so what it exercises is the nearest-candidate contract itself, and its
    tests are the only thing holding that contract in place.

    *va_bits* and *kernel_version* are forwarded unchanged to the scan, and they
    are published here rather than left to the default so that a caller of this
    thinner entry point is not silently held to the 48-bit window while the
    caller of the wider one is not. Their meaning belongs to
    :func:`_scan_for_init_mm`, which documents what a wrong width costs.
    """
    candidate = _scan_for_init_mm(
        dump,
        arch,
        init_task_phys,
        pgd_byte_offset,
        image_delta=0,
        mm_count_off=mm_count_off,
        mm_users_off=mm_users_off,
        va_bits=va_bits,
        kernel_version=kernel_version,
    )
    return None if candidate is None else candidate.pgd_va
