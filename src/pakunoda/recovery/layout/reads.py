"""The two memory-access tiers every layout-recovery solver reads through.

Tier A, `ImageReads`, serves kernel-*image* virtual addresses only, through
the one constant the image delta is: ``phys = va - delta``. It needs no page
tables, so the anchor rules read ``init_task`` and the other named statics
with it, and it places the page-table root physically for Tier B. Anything
outside the image window -- slab, modules, the linear map -- is refused with
None rather than translated through a delta that does not apply to it.

Tier B, `WalkerReads`, serves any kernel virtual address by walking the page
tables from the DTB (``swapper_pg_dir`` or its arch spelling, or a root
derived from ``init_mm``), and is only handed out after
`PageTableWalker.self_test` has reproduced ``init_task``'s mapping, which
Tier A knows independently -- the same gate `symbol_synthesis` applies before
it trusts a walk. The population rules and the slab hops read through it.

Both expose `ptr` / `raw` / `u32` / `word` by runtime VA and answer None for
every failure, so they satisfy `WordReads` and a solver is tested against
`FakeReads`. Every pointer either tier returns has been through
`arch.mask_pointer`. `raw` is bounded at `MAX_RAW_BYTES`: a solver that asks
for more is scanning, not reading, and should step a window.

Each factory returns ``(reads, report)``: the reads are None whenever the
report says a precondition was missing or a self-test failed, so a caller
cannot take an unverified tier by forgetting to look at the report.
"""

from __future__ import annotations

import logging
import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from functools import cached_property
from typing import TYPE_CHECKING

from pakunoda.core.pagetable import PageTableWalker
from pakunoda.core.reads import canonical_pointer
from pakunoda.symbol_synthesis.readers import page_memoised_reader

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.pagetable import PagingFormat
    from pakunoda.core.reads import WordReads

logger = logging.getLogger(__name__)


#: The most bytes one `raw` call serves. A layout solver reads structs and
#: the windows between adjacent kallsyms symbols; 64 KiB covers the largest
#: of those (``task_struct`` is under 16 KiB on every known kernel; the largest
#: seen is 14,016 bytes on x86_64, measurement ``task_struct_size``) and
#: turns a runaway length into a refusal instead of a multi-gigabyte read.
MAX_RAW_BYTES = 64 * 1024

#: What `linux_banner` opens with; the Tier A self-test reads exactly this.
BANNER_PREFIX = b"Linux version "

#: The kallsyms names that place the image's runtime base, lowest wins.
IMAGE_BASE_SYMBOLS = ("_text", "_stext")

#: The page-table root's kallsyms name. It is the symbol on every
#: architecture but x86_64, where it is a preprocessor alias of
#: ``init_top_pgt`` (from 4.13) or ``init_level4_pgt`` (before) and emits no
#: kallsyms entry of its own; `dtb_symbols` adds whatever spellings the
#: architecture declares for it under `required_symbol_aliases`.
DTB_SYMBOL = "swapper_pg_dir"

#: The walker report's reason when a named root fails the ``init_task`` self-test:
#: the paging format the architecture modelled is not the one the image uses
#: (i386 PAE under the 2-level walk) or the root is wrong.
SELF_TEST_FAILED_REASON = (
    "the {levels}-level walk from {name} did not reproduce init_task's mapping"
)

#: How many pointer-sized words of ``init_mm`` the DTB derivation looks at.
#: ``mm_struct.pgd`` sits within the first 128 bytes on every build with
#: ground truth (2.6.26 through 6.8), so 48 words reach it with a margin.
DTB_PROBE_WORDS = 48

#: What `walker_reads_for` says when no root could be placed, kallsyms names
#: no ``init_mm`` to derive one from, and no data-side candidates were
#: offered (``data_words`` is None); with them, `DATA_SIDE_ROOT_REASON` speaks.
NO_DTB_REASON = "no DTB symbol placed by Tier A"

#: The walker label of a root found from the data side, with neither a DTB
#: name nor ``init_mm`` in kallsyms: the one value shaped like ``init_mm.pgd``
#: (`derived.init_mm_pgd_shaped_words`) that walks ``init_task``.
DATA_SIDE_ROOT_LABEL = "init_mm.pgd-shaped data word"

#: Why no ``init_mm``-read root was believed; the counts say how far it got.
INIT_MM_ROOT_REASON = (
    "no DTB symbol in kallsyms; {found} page-aligned words in init_mm, "
    "{passing} pass the init_task self-test ({shown} offsets: {roots})"
)

#: Why no data-side root was believed; the counts say how far it got.
DATA_SIDE_ROOT_REASON = (
    "no DTB symbol in kallsyms and no init_mm word to read one from; {found} page-aligned "
    "image VA(s) sit where init_mm.pgd would (_etext among the words after it), "
    "{passing} pass the init_task self-test ({shown} roots: {roots})"
)


class Check(Enum):
    """The outcome of one self-test in a tier's report."""

    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


def _bounded(length: int) -> bool:
    """Whether a `raw` request of *length* bytes is one the tiers serve."""
    return 0 < length <= MAX_RAW_BYTES


class _TranslatedReads(ABC):
    """`WordReads` over one VA-to-physical translation.

    The subclass states where its bytes come from (`dump`, `arch`) and how a
    runtime VA becomes a physical address (`translate`); the page-memoised
    reader from `symbol_synthesis` does the rest, so both tiers read bytes the
    same way the post-merge recoveries do. The translation is the one place
    a VA is canonicalised, so every accessor sees `arch.mask_pointer` once.
    """

    dump: MemoryDump
    arch: ArchDefinition

    @abstractmethod
    def translate(self, va: int, /) -> int | None:
        """The physical address of *va*, or None where this tier declines."""

    @cached_property
    def _reader(self) -> WordReads:
        return page_memoised_reader(self.dump, self.arch, self.translate)

    def raw(self, va: int, length: int, /) -> bytes | None:
        """Up to *length* bytes at *va*; None if nothing reads or *length* is unbounded."""
        if not _bounded(length):
            return None
        return self._reader.raw(va, length)

    def ptr(self, va: int, /) -> int | None:
        """The masked kernel pointer at *va* (0 for NULL), or None."""
        return self._reader.ptr(va)

    def u32(self, va: int, /) -> int | None:
        """The unsigned 32-bit value at *va*, or None."""
        return self._reader.u32(va)

    def word(self, va: int, /) -> int | None:
        """The unsigned pointer-sized word at *va*, any value, or None."""
        return self._reader.word(va)


@dataclass(frozen=True)
class ImageReads(_TranslatedReads):
    """Tier A: kernel-image VAs through the image delta alone.

    *window* is the inclusive runtime image window; a VA outside it is not
    translated, because the delta is a fact about the image mapping and
    nothing else. Build one with `image_reads_for`, which derives the delta
    and the window from kallsyms and self-tests both.
    """

    dump: MemoryDump
    arch: ArchDefinition
    va_pa_delta: int
    window: tuple[int, int]

    def phys(self, va: int, /) -> int | None:
        """``va - delta`` for a VA inside the image window, else None."""
        masked = self.arch.mask_pointer(va)
        if not self.window[0] <= masked <= self.window[1]:
            return None
        phys = masked - self.va_pa_delta
        return phys if phys >= 0 else None

    def translate(self, va: int, /) -> int | None:
        return self.phys(va)


@dataclass(frozen=True)
class ImageReadsReport:
    """What `image_reads_for` derived and checked.

    *delta_source* names where the delta came from (``"init_task"``,
    ``"explicit"`` or ``"none"``); *banner* is the ``linux_banner`` byte
    check and *kimage_voffset* the arm64 value cross-check, each SKIPPED when
    kallsyms lacks the symbol. *reason* is set only when no reads could be
    built at all.
    """

    va_pa_delta: int | None
    delta_source: str
    window: tuple[int, int] | None
    banner: Check
    kimage_voffset: Check
    reason: str | None = None
    #: Set when an explicit delta and ``init_task``'s placement disagree; the message names the
    #: one used (the init_task-derived delta wins unless its self-tests fail and the fallback runs).
    delta_mismatch: str | None = None

    @property
    def accepted(self) -> bool:
        """Whether the reads were handed out: built, and no self-test failed."""
        return self.reason is None and Check.FAILED not in (self.banner, self.kimage_voffset)


def image_window(arch: ArchDefinition, kallsyms: Mapping[str, int]) -> tuple[int, int] | None:
    """The runtime image window, anchored at kallsyms' ``_text``/``_stext``.

    With neither symbol the architecture's release-free window stands, which
    on a KASLR'd arm64 image sits below the slid kernel; the self-tests then
    fail rather than a wrong window being believed.
    """
    bases = [arch.mask_pointer(kallsyms[name]) for name in IMAGE_BASE_SYMBOLS if name in kallsyms]
    return arch.kernel_image_va_range(image_base=min(bases) if bases else None)


def _derive_delta(
    arch: ArchDefinition,
    kallsyms: Mapping[str, int],
    init_task_phys: int | None,
    explicit: int | None,
) -> tuple[int | None, str, str | None]:
    """The delta, where it came from, and any disagreement between the two sources.

    The ``init_task``-derived delta wins when it can be formed; *explicit*
    stands in when it cannot (`image_reads_for` retries with *explicit* when
    the derived delta then fails its self-tests).
    """
    init_task_va = kallsyms.get("init_task")
    placed = (
        arch.mask_pointer(init_task_va) - init_task_phys
        if init_task_va is not None and init_task_phys is not None
        else None
    )
    if placed is not None:
        return placed, "init_task", _delta_mismatch(placed, explicit, "init_task-derived")
    if explicit is None:
        return None, "none", None
    return explicit, "explicit", None


def _delta_mismatch(used: int, other: int | None, used_name: str) -> str | None:
    """A message naming both deltas when *other* exists and differs from the *used* one."""
    if other is None or other == used:
        return None
    other_name = "explicit" if used_name != "explicit" else "init_task-derived"
    return (
        f"{other_name} delta {other:#x} disagrees with {used_name} {used:#x}; "
        f"the {used_name} one was used"
    )


def _banner_check(reads: ImageReads, kallsyms: Mapping[str, int]) -> Check:
    """Whether the bytes at ``phys(linux_banner)`` open with ``Linux version``."""
    va = kallsyms.get("linux_banner")
    if va is None:
        return Check.SKIPPED
    return Check.PASSED if reads.raw(va, len(BANNER_PREFIX)) == BANNER_PREFIX else Check.FAILED


def _kimage_voffset_check(reads: ImageReads, kallsyms: Mapping[str, int]) -> Check:
    """Whether the word at the arch's delta-witness symbol equals the delta.

    AArch64 keeps its own image VA/PA offset in ``kimage_voffset``
    (`ArchDefinition.image_delta_witness_symbol`), so a delta derived from
    ``init_task`` has an independent witness. A port that declares no
    witness, or a table that lacks it, skips.
    """
    witness = reads.arch.image_delta_witness_symbol
    va = kallsyms.get(witness) if witness is not None else None
    if va is None:
        return Check.SKIPPED
    return Check.PASSED if reads.word(va) == reads.va_pa_delta else Check.FAILED


def image_reads_for(
    dump: MemoryDump,
    arch: ArchDefinition,
    kallsyms: Mapping[str, int],
    init_task_phys: int | None,
    *,
    va_pa_delta: int | None = None,
) -> tuple[ImageReads | None, ImageReadsReport]:
    """Tier A reads for *dump*, with the delta derived and self-tested.

    The delta is ``kallsyms["init_task"] - init_task_phys`` when both are
    known, and wins whenever its self-tests pass. *va_pa_delta* stands in
    when ``init_task`` is unplaced, and is retried when the derived delta
    fails (report source ``explicit_fallback``); ``delta_mismatch`` names
    both when they differ. The reads are None when no delta or window could
    be stated, or when a self-test failed.
    """
    reads, report = _reads_with(
        dump, arch, kallsyms, *_derive_delta(arch, kallsyms, init_task_phys, va_pa_delta)
    )
    fallback = _explicit_fallback(report, va_pa_delta)
    if fallback is None:
        return reads, report
    retried, retry_report = _reads_with(
        dump,
        arch,
        kallsyms,
        fallback,
        "explicit_fallback",
        _delta_mismatch(fallback, report.va_pa_delta, "explicit"),
    )
    return (retried, retry_report) if retry_report.accepted else (reads, report)


def _explicit_fallback(report: ImageReadsReport, explicit: int | None) -> int | None:
    """The explicit delta to retry with: only when the derived one ran and failed."""
    if explicit is None or report.accepted or report.delta_source != "init_task":
        return None
    return explicit if explicit != report.va_pa_delta else None


def _reads_with(
    dump: MemoryDump,
    arch: ArchDefinition,
    kallsyms: Mapping[str, int],
    delta: int | None,
    source: str,
    mismatch: str | None,
) -> tuple[ImageReads | None, ImageReadsReport]:
    """Tier A reads for one stated delta, self-tested."""
    window = image_window(arch, kallsyms)
    if delta is None or window is None:
        reason = (
            "no image delta: init_task is unplaced and none was given"
            if delta is None
            else f"{arch.name} states no kernel-image window"
        )
        return None, ImageReadsReport(
            delta, source, window, Check.SKIPPED, Check.SKIPPED, reason, mismatch
        )
    reads = ImageReads(dump, arch, delta, window)
    report = ImageReadsReport(
        delta,
        source,
        window,
        _banner_check(reads, kallsyms),
        _kimage_voffset_check(reads, kallsyms),
        delta_mismatch=mismatch,
    )
    return (reads if report.accepted else None), report


@dataclass(frozen=True)
class WalkerReads(_TranslatedReads):
    """Tier B: any kernel VA through a verified page-table walk.

    Translations and whole pages are memoised for the reader's lifetime, so
    a ring walk that revisits a page pays one walk and one dump read for it.
    Build one with `walker_reads_for`; *dump* is the walker's own.
    """

    arch: ArchDefinition
    walker: PageTableWalker

    @property
    def dump(self) -> MemoryDump:  # type: ignore[override]  # read-only view of a base attribute
        return self.walker.dump

    def translate(self, va: int, /) -> int | None:
        return self.walker.walk(self.arch.mask_pointer(va))


@dataclass(frozen=True)
class WalkerReadsReport:
    """What `walker_reads_for` anchored on and whether the walk was proven."""

    dtb_symbol: str | None
    pgd_phys: int | None
    levels: int | None
    self_test: Check
    reason: str | None = None
    #: The address width the walk was built for (None: the architecture's default).
    va_bits: int | None = None
    #: The root's runtime VA when it was derived rather than named.
    derived_pgd_va: int | None = None
    #: Where a derived root came from (``init_mm+0x80``, `DATA_SIDE_ROOT_LABEL`);
    #: None for a named root. `dtb_symbol` is the display form of the same thing.
    derived_from: str | None = None

    @property
    def accepted(self) -> bool:
        """Whether the reads were handed out: the walk reproduced ``init_task``."""
        return self.self_test is Check.PASSED


def dtb_symbols(arch: ArchDefinition) -> tuple[str, ...]:
    """`DTB_SYMBOL` and the spellings *arch* declares for it, in preference order."""
    return (DTB_SYMBOL, *arch.required_symbol_aliases.get(DTB_SYMBOL, ()))


def first_named_dtb(arch: ArchDefinition, symbols: Mapping[str, int]) -> int | None:
    """The VA of the first `dtb_symbols` name *symbols* carries, in preference order; else None."""
    return next((symbols[name] for name in dtb_symbols(arch) if name in symbols), None)


def _dtb_anchor(image: ImageReads, kallsyms: Mapping[str, int]) -> tuple[str, int] | None:
    """The first `dtb_symbols` name kallsyms has that Tier A can place physically."""
    for name in dtb_symbols(image.arch):
        va = kallsyms.get(name)
        phys = None if va is None else image.phys(va)
        if phys is not None:
            return name, phys
    return None


def _dtb_candidates(
    image: ImageReads, kallsyms: Mapping[str, int]
) -> tuple[tuple[int, int, int], ...]:
    """``(offset, va, phys)`` for every page-aligned image VA among ``init_mm``'s first words.

    The first `DTB_PROBE_WORDS` pointer-sized words of ``init_mm`` are read
    through Tier A in one request; a word survives when it is page-aligned
    and Tier A can place it, which is what ``init_mm.pgd`` --
    ``&swapper_pg_dir`` -- always is. Empty when kallsyms does not name
    ``init_mm`` or nothing of it reads.
    """
    base = kallsyms.get("init_mm")
    arch = image.arch
    step = arch.pointer_size
    data = None if base is None else image.raw(base, DTB_PROBE_WORDS * step)
    if data is None:
        return ()
    found = []
    for offset in range(0, len(data) - step + 1, step):
        va = canonical_pointer(arch, struct.unpack_from(arch.pointer_format, data, offset)[0])
        phys = _placed_root(image, va)
        if phys is not None:
            found.append((offset, va, phys))
    return tuple(found)


def _placed_root(image: ImageReads, va: int) -> int | None:
    """*va*'s physical address when it could be a page-table root: page-aligned and placed."""
    return image.phys(va) if va % image.arch.page_size == 0 else None


def _rooted_walker(image: ImageReads, fmt: PagingFormat, pgd_phys: int) -> PageTableWalker:
    """A walker over *image*'s dump, rooted at *pgd_phys* in *fmt*."""
    return PageTableWalker(
        dump=image.dump,
        fmt=fmt,
        pgd_phys=pgd_phys,
        endian=image.arch.endianness.value,
    )


def _init_mm_candidates(image: ImageReads, kallsyms: Mapping[str, int]) -> list[_RootCandidate]:
    """`_dtb_candidates` as root candidates, keyed by their offset into ``init_mm``."""
    return [
        _RootCandidate(f"{off:#x}", f"init_mm+{off:#x}", va, phys)
        for off, va, phys in _dtb_candidates(image, kallsyms)
    ]


def _dtb_from_init_mm(
    image: ImageReads,
    kallsyms: Mapping[str, int],
    init_task_phys: int,
    fmt: PagingFormat,
) -> tuple[str, int, int] | str:
    """``(label, pgd_phys, pgd_va)`` of the one `_dtb_candidates` word that walks, else why not.

    For kallsyms that names ``init_mm`` but no DTB symbol (2.6.26 via
    ``__ksymtab``). Only a unique self-test survivor is believed, because
    other page-aligned words (``start_code``-like boundaries) are image VAs too.
    """
    candidates = _init_mm_candidates(image, kallsyms)
    return _believed_root(image, fmt, init_task_phys, candidates, INIT_MM_ROOT_REASON)


@dataclass(frozen=True)
class _RootCandidate:
    """One page-table root to self-test: how a refusal lists it, how a log names it."""

    key: str
    name: str
    va: int
    phys: int


def _sole_walking_root(
    image: ImageReads,
    fmt: PagingFormat,
    init_task_phys: int,
    candidates: Sequence[_RootCandidate],
    refusal: str,
) -> _RootCandidate | str:
    """The one *candidates* root that walks ``init_task``, else *refusal* filled in.

    *refusal* is a template over ``found``, ``passing``, ``shown`` (which
    list it names) and ``roots`` (the passing keys, or every candidate's
    when none passes).
    """
    passing = [
        candidate
        for candidate in candidates
        if _self_test(
            _rooted_walker(image, fmt, candidate.phys), image, init_task_phys, candidate.name
        )
    ]
    if len(passing) == 1:
        return passing[0]
    shown = passing or candidates
    return refusal.format(
        found=len(candidates),
        passing=len(passing),
        shown="passing" if passing else "candidate",
        roots=", ".join(candidate.key for candidate in shown) or "none",
    )


def _believed_root(
    image: ImageReads,
    fmt: PagingFormat,
    init_task_phys: int,
    candidates: Sequence[_RootCandidate],
    refusal: str,
    label: str | None = None,
) -> tuple[str, int, int] | str:
    """`_sole_walking_root` as ``(label, pgd_phys, pgd_va)``; *label* defaults to its name."""
    sole = _sole_walking_root(image, fmt, init_task_phys, candidates, refusal)
    if isinstance(sole, str):
        return sole
    return label or sole.name, sole.phys, sole.va


def _data_word_candidates(image: ImageReads, words: Sequence[int]) -> list[_RootCandidate]:
    """One candidate per distinct *canonical* page-aligned placed VA among *words*.

    Canonicalised before the dedup, so one root spelt two ways (arm64 tag
    bits) is one candidate, not two that would both pass and refuse each other.
    """
    candidates = []
    for va in dict.fromkeys(canonical_pointer(image.arch, word) for word in words):
        phys = _placed_root(image, va)
        if phys is not None:
            candidates.append(_RootCandidate(f"{va:#x}", f"{va:#x}", va, phys))
    return candidates


def _dtb_from_data_words(
    image: ImageReads,
    words: Sequence[int],
    init_task_phys: int,
    fmt: PagingFormat,
) -> tuple[str, int, int] | str:
    """``(label, pgd_phys, pgd_va)`` of the one page-aligned *words* VA that walks, else why not.

    For kallsyms with neither a DTB symbol nor ``init_mm``. Only a unique
    self-test survivor is believed: any table mapping the kernel image (a
    per-process pgd, an early boot table) passes the test too, and the
    in-image and ``_etext``-adjacency filters on *words* keep those out.
    """
    candidates = _data_word_candidates(image, words)
    return _believed_root(
        image, fmt, init_task_phys, candidates, DATA_SIDE_ROOT_REASON, DATA_SIDE_ROOT_LABEL
    )


def _derived_root(
    image: ImageReads,
    kallsyms: Mapping[str, int],
    init_task_phys: int,
    fmt: PagingFormat,
    data_words: Callable[[], Sequence[int]] | None,
) -> tuple[str, int, int] | str:
    """The root derived without a DTB name: from ``init_mm`` when named, else the data side.

    A named ``init_mm`` with page-aligned candidates is final: if none or
    several walk, its refusal stands. Only when it yields no candidate at
    all does the data side get its turn, as if ``init_mm`` were not named.
    """
    if "init_mm" in kallsyms:
        candidates = _init_mm_candidates(image, kallsyms)
        if candidates or data_words is None:
            return _believed_root(image, fmt, init_task_phys, candidates, INIT_MM_ROOT_REASON)
    elif data_words is None:
        return NO_DTB_REASON
    return _dtb_from_data_words(image, data_words(), init_task_phys, fmt)


def _skipped(reason: str, va_bits: int | None) -> WalkerReadsReport:
    """The report of a walk that was never tried, and why."""
    return WalkerReadsReport(None, None, None, Check.SKIPPED, reason, va_bits)


def _anchored_root(
    image: ImageReads,
    kallsyms: Mapping[str, int],
    init_task_phys: int,
    fmt: PagingFormat,
    va_bits: int | None = None,
    data_words: Callable[[], Sequence[int]] | None = None,
) -> WalkerReadsReport:
    """The named DTB self-tested, else a derived root (`_derived_root`), else the reason.

    A named root always wins, so no derivation runs where kallsyms (or the
    vmcoreinfo adoption) already names one. A derived root has passed its
    self-test inside the derivation, so it is not run twice.
    """
    dtb = _dtb_anchor(image, kallsyms)
    if dtb is not None:
        name, pgd_phys = dtb
        passed = _self_test(_rooted_walker(image, fmt, pgd_phys), image, init_task_phys, name)
        check = Check.PASSED if passed else Check.FAILED
        reason = None if passed else SELF_TEST_FAILED_REASON.format(levels=fmt.levels, name=name)
        return WalkerReadsReport(name, pgd_phys, fmt.levels, check, reason, va_bits=va_bits)
    derived = _derived_root(image, kallsyms, init_task_phys, fmt, data_words)
    if isinstance(derived, str):
        return _skipped(derived, va_bits)
    label, pgd_phys, pgd_va = derived
    return WalkerReadsReport(
        f"{label} (derived)",
        pgd_phys,
        fmt.levels,
        Check.PASSED,
        va_bits=va_bits,
        derived_pgd_va=pgd_va,
        derived_from=label,
    )


def walker_reads_for(
    image: ImageReads,
    kallsyms: Mapping[str, int],
    init_task_phys: int,
    *,
    va_bits: int | None = None,
    page_size: int | None = None,
    data_words: Callable[[], Sequence[int]] | None = None,
) -> tuple[WalkerReads | None, WalkerReadsReport]:
    """Tier B reads anchored at the DTB kallsyms names, proven on ``init_task``.

    *va_bits* and *page_size* reach `arch.paging_format` unchanged, so a
    width the architecture does not model declines here. The walk must map
    ``init_task_phys + delta`` back to *init_task_phys*. Without a DTB name
    the root is derived (`_derived_root`) from ``init_mm`` or from
    *data_words* (runtime VAs, asked for only then; None gives
    `NO_DTB_REASON`), and its VA lands on ``derived_pgd_va``.
    """
    fmt = image.arch.paging_format(va_bits=va_bits, page_size=page_size)
    if fmt is None:
        return None, _skipped(_missing_format_reason(image, kallsyms), va_bits)
    report = _anchored_root(image, kallsyms, init_task_phys, fmt, va_bits, data_words)
    if not report.accepted or report.pgd_phys is None:
        return None, report
    return WalkerReads(image.arch, _rooted_walker(image, fmt, report.pgd_phys)), report


def _missing_format_reason(image: ImageReads, kallsyms: Mapping[str, int]) -> str:
    """Why no walk was tried without a paging format; a missing DTB is reported first."""
    if _dtb_anchor(image, kallsyms) is None:
        return NO_DTB_REASON
    return f"{image.arch.name} states no paging format at these parameters"


def _self_test(walker: PageTableWalker, image: ImageReads, init_task_phys: int, name: str) -> bool:
    """`PageTableWalker.self_test` on ``init_task``'s known mapping, logged on refusal."""
    known_va = init_task_phys + image.va_pa_delta
    if walker.self_test(known_va, init_task_phys):
        return True
    logger.info(
        "Page-table walk rejected: anchored at %#x (%s) it could not reproduce "
        "init_task's known mapping %#x -> %#x",
        walker.pgd_phys,
        name,
        known_va,
        init_task_phys,
    )
    return False
