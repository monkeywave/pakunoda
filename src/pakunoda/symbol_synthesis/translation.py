"""Translators and verified page-table walkers for the data-symbol synthesis.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from typing import TYPE_CHECKING

from pakunoda.core.pagetable import PageTableWalker
from pakunoda.core.translate import VirtualTranslator
from pakunoda.recovery.text_extent import TextExtent, kernel_text_extent

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.pagetable import PagingFormat
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from pakunoda.init_task import InitTaskResult


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.frames import TranslationFacts, _KaslrFrame, _settled_release


def _measure_text_extent(
    walker: PageTableWalker | None,
    vmcoreinfo: VMCoreinfoFacts | None,
    symbols: Mapping[str, int] | None,
    arch: ArchDefinition,
    reshift: Callable[[int], int],
    *,
    ksymtab_values: Collection[int] | None = None,
    ksymtab_table_va: int | None = None,
) -> Callable[[], TextExtent | None]:
    """A memoised thunk for the page-table ``.text`` extent, when nothing better bounds text.

    Building it reads nothing; the walk happens on the first call, at most
    once. The extent is measured only when the table lacks ``_etext`` -- with
    it, every consumer already has the exact bound -- and only through a
    verified walker; otherwise the thunk answers None without walking. The
    start is VMCOREINFO's ``SYMBOL(_stext)``, which the note parser holds in
    the **link** frame; *reshift* moves it into the runtime frame the walk
    reads, and the extent comes back in that runtime frame. Logged, not
    recorded in metadata: it is a diagnostic, and the run payload is compared.

    *ksymtab_values* and *ksymtab_table_va* (runtime frame, like the walk) are
    handed through to `kernel_text_extent` as its ``__ksymtab`` sanity gate;
    None, the default, keeps the extent ungated.
    """
    if walker is None or (symbols is not None and "_etext" in symbols):
        return lambda: None
    verified_walker = walker

    @cache
    def measure() -> TextExtent | None:
        stext_link = None if vmcoreinfo is None else vmcoreinfo.symbols.get("_stext")
        if stext_link is None:
            logger.debug("kernel text extent not measured: no VMCOREINFO _stext")
            return None
        return _logged_text_extent(
            *kernel_text_extent(
                verified_walker,
                reshift(stext_link),
                arch,
                ksymtab_values=ksymtab_values,
                ksymtab_table_va=ksymtab_table_va,
            ),
            ksymtab_gated=bool(ksymtab_values) or ksymtab_table_va is not None,
        )

    return measure


def _logged_text_extent(
    extent: TextExtent | None,
    refusal: str | None,
    *,
    ksymtab_gated: bool = False,
) -> TextExtent | None:
    """*extent*, after logging it or the *refusal* that stands in for it."""
    if extent is None:
        logger.debug("%s", refusal)
    else:
        logger.debug(
            "kernel text extent [%#x, %#x) runtime, %#x bytes, via %s, __ksymtab gate %s",
            extent.start,
            extent.end,
            extent.size,
            extent.provenance,
            "applied" if ksymtab_gated else "not applied",
        )
    return extent


def _dump_translator(
    dump: MemoryDump,
    arch: ArchDefinition,
    image_delta: int,
    *,
    vmcoreinfo: VMCoreinfoFacts | None,
    inferred_va_bits: int | None,
    release: str | None,
    kaslr_shift: int | None = None,
) -> VirtualTranslator:
    """The kernel-VA translator every recovery here reads through (no walker yet).

    Shared by `synthesize_data_symbols` and `recover_proc_net_symbols`, so the
    post-merge /proc/net tier translates exactly as the synthesis does.
    PHYS_OFFSET (memstart_addr) is the physical address the linear map starts
    at -- the first LiME segment's base. vmcoreinfo publishes it outright where
    it is available; the lowest physical range is the inferred fallback.

    *inferred_va_bits* is the second-choice width, consulted only where the
    note published none. On a kernel that writes no vmcoreinfo at all --
    Android GKI, which builds with CONFIG_KEXEC and CONFIG_CRASH_DUMP unset --
    it is the only source there is, and the difference it makes is the whole
    linear map: 39-bit PAGE_OFFSET is 0xffffff8000000000, not the 48-bit
    default.

    *release* is the generation half of the kernel-image window's key. Without
    it a post-6.6 arm64 dump is classified against the pre-6.6 window, which is
    1.875 GiB below where its image actually is -- 0x78000000, the growth in
    MODULES_VSIZE from 128 MiB to 2 GiB.

    *kaslr_shift* is passed because the image window is tested against runtime
    addresses (R233).
    """
    phys_ranges = dump.format.physical_ranges()
    inferred_phys_offset = min(start for start, _ in phys_ranges) if phys_ranges else 0
    return VirtualTranslator.for_dump(
        arch,
        image_delta=image_delta,
        phys_offset=inferred_phys_offset,
        vmcoreinfo=vmcoreinfo,
        inferred_va_bits=inferred_va_bits,
        kernel_version=release,
        kaslr_shift=kaslr_shift,
    ).with_image_delta(image_delta)


def _page_table_text_end(
    walker: PageTableWalker | None,
    stext: int,
    arch: ArchDefinition,
) -> int | None:
    """The end of the page-table text extent from runtime *stext*, or None."""
    if walker is None:
        return None
    extent = _logged_text_extent(*kernel_text_extent(walker, stext, arch))
    return None if extent is None else extent.end


def _walking_translator(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    facts: TranslationFacts,
    swapper_pg_dir: int | None,
    reshift: Callable[[int], int],
    *,
    kaslr_shift: int | None = None,
) -> VirtualTranslator:
    """`_dump_translator` with the verified walker attached when one can be built.

    *swapper_pg_dir* is the link-frame page-table root the walker is anchored
    at, or None to try without one. *kaslr_shift* is the slide *reshift*
    applies, handed to the translator for its runtime image window.
    """
    release = _settled_release(facts.kernel_version, facts.vmcoreinfo)
    translator = _dump_translator(
        dump,
        arch,
        init_task.va_to_pa_delta,
        vmcoreinfo=facts.vmcoreinfo,
        inferred_va_bits=facts.inferred_va_bits,
        release=release,
        kaslr_shift=kaslr_shift,
    )
    pgd = None if swapper_pg_dir is None else reshift(swapper_pg_dir)
    return _attach_verified_walker(
        dump, translator, init_task, pgd, arch, vmcoreinfo=facts.vmcoreinfo
    )


def _attach_verified_walker(
    dump: MemoryDump,
    translator: VirtualTranslator,
    init_task: InitTaskResult,
    swapper_pgd_va: int | None,
    arch: ArchDefinition,
    *,
    vmcoreinfo: VMCoreinfoFacts | None,
    fallback_anchors: Sequence[tuple[str, int]] = (),
) -> VirtualTranslator:
    """*translator* with `_build_verified_walker`'s walker attached, or unchanged.

    The one sequence `synthesize_data_symbols` and `_walking_translator` share;
    the walker, when there is one, is ``translator.walker`` afterwards. With a
    walker, the image end is measured from `init_task`'s runtime VA too (R245),
    so a vmalloc address above `_end` but inside the image window's reach is
    walked first rather than handed the image delta.
    """
    walker = _build_verified_walker(
        dump,
        translator,
        init_task,
        swapper_pgd_va,
        arch,
        page_size=None if vmcoreinfo is None else vmcoreinfo.page_size,
        fallback_anchors=fallback_anchors,
    )
    if walker is None:
        return translator
    walking = _with_measured_walker(translator, walker, init_task)
    if walking.image_end is not None:
        logger.debug("kernel image end measured at %#x (runtime)", walking.image_end)
    return walking


def _with_measured_walker(
    translator: VirtualTranslator,
    walker: PageTableWalker,
    init_task: InitTaskResult,
) -> VirtualTranslator:
    """*translator* walking with *walker*, its image end measured from `init_task` (R245)."""
    return translator.with_walker(walker).with_measured_image_end(
        init_task.phys + init_task.va_to_pa_delta,
    )


def _build_verified_walker(
    dump: MemoryDump,
    translator: VirtualTranslator,
    init_task: InitTaskResult,
    swapper_pgd_va: int | None,
    arch: ArchDefinition,
    *,
    page_size: int | None = None,
    fallback_anchors: Sequence[tuple[str, int]] = (),
) -> PageTableWalker | None:
    """Build a page-table walker anchored at *swapper_pgd_va*, or None.

    Returns None at every step that cannot be taken honestly: no anchor, a
    paging layout the architecture declines to state, an anchor the image delta
    cannot place in physical memory, or a walk that fails to reproduce a mapping
    already known. The last is the one that matters -- the granule and level
    count are assumptions unless vmcoreinfo published them, and `init_task`
    gives a virtual address whose physical address is known independently, so
    the assumption becomes a checked fact before anything relies on it.

    *swapper_pgd_va* (labelled ``"init_mm.pgd"``) is tried first, then each of
    *fallback_anchors* in order -- vmcoreinfo's own `swapper_pg_dir`, and
    the `.data` scan's unconfirmed candidate, for
    the dumps where `active_mm` borrows a user mm and the .data scan cannot
    uniquely confirm the real `init_mm`. A hinted anchor is not trusted on
    vmcoreinfo's say-so: it is only ever used to build a walker, and the walker
    is discarded unless `self_test` proves it reproduces `init_task`'s known
    mapping, exactly like the primary anchor. Candidates are tried in order and
    the first one whose walker passes `self_test` wins, so a primary that
    self-tests is used exactly as it always was: no fallback is consulted, and
    no fallback address is ever preferred over a primary that works.

    What `self_test` proves is narrower than it sounds: it shows the candidate
    is *a* page-table root that maps kernel and vmalloc space correctly, not
    that the candidate is specifically `swapper_pg_dir` -- in Linux every
    process's top-level table maps those ranges identically, so any process's
    root passes the same test. That is sufficient here, since the walker's
    whole job is translating kernel and vmalloc addresses -- and it is exactly
    why a fallback anchor is never written into `synthesized["swapper_pg_dir"]`:
    doing so would put an unproven identity under a static symbol's name, the
    same failure `INIT_MM_WITHDRAWN_WARNING` exists to prevent.
    """
    candidates = _walker_anchor_candidates(swapper_pgd_va, fallback_anchors)
    if not candidates:
        return None

    fmt = translator.walk_anchor_format(page_size)
    if fmt is None:
        logger.debug("No paging format for %s; page-table walk declined", arch.name)
        return None

    for provenance, anchor_va in candidates:
        walker = _self_tested_walker(
            dump,
            translator,
            init_task,
            fmt,
            arch,
            provenance,
            anchor_va,
        )
        if walker is not None:
            return walker

    return None


def _walker_anchor_candidates(
    swapper_pgd_va: int | None,
    fallback_anchors: Sequence[tuple[str, int]],
) -> list[tuple[str, int]]:
    """``(provenance, anchor VA)`` pairs to try: ``init_mm.pgd`` first, then the fallbacks."""
    candidates: list[tuple[str, int]] = []
    if swapper_pgd_va is not None:
        candidates.append(("init_mm.pgd", swapper_pgd_va))
    candidates.extend(fallback_anchors)
    return candidates


def _self_tested_walker(
    dump: MemoryDump,
    translator: VirtualTranslator,
    init_task: InitTaskResult,
    fmt: PagingFormat,
    arch: ArchDefinition,
    provenance: str,
    anchor_va: int,
) -> PageTableWalker | None:
    """A walker anchored at *anchor_va*, kept only if it reproduces `init_task`'s mapping."""
    pgd_phys = translator.translate(anchor_va)
    if pgd_phys is None:
        return None
    known_va = init_task.phys + init_task.va_to_pa_delta
    walker = PageTableWalker(
        dump=dump,
        fmt=fmt,
        pgd_phys=pgd_phys,
        endian=arch.endianness.value,
    )
    if not walker.self_test(known_va, init_task.phys):
        logger.info(
            "Page-table walk rejected: anchored at %#x (%s) it could not "
            "reproduce init_task's known mapping %#x -> %#x",
            pgd_phys,
            provenance,
            known_va,
            init_task.phys,
        )
        return None
    logger.debug(
        "Page-table walker verified: %d levels, anchor %#x (%s)",
        fmt.levels,
        pgd_phys,
        provenance,
    )
    return walker


def walker_at_pgd(
    dump: MemoryDump,
    translator: VirtualTranslator,
    init_task: InitTaskResult,
    arch: ArchDefinition,
    page_size: int | None,
    pgd: int,
) -> PageTableWalker | None:
    """`_build_verified_walker` anchored at *pgd*, with no fallback anchors.

    The ``init_mm`` walker confirmation's walker factory. It calls the builder
    by its global name in this module, so a single patch of
    ``translation._build_verified_walker`` covers it and
    `_attach_verified_walker` alike (R251).
    """
    return _build_verified_walker(dump, translator, init_task, pgd, arch, page_size=page_size)


def _self_tested_translator(
    dump: MemoryDump,
    translator: VirtualTranslator,
    init_task: InitTaskResult,
    pgd_va: int,
    arch: ArchDefinition,
    vmcoreinfo: VMCoreinfoFacts | None,
) -> VirtualTranslator | None:
    """*translator* walking from *pgd_va*, or None when that walker fails its self-test."""
    walking = _attach_verified_walker(
        dump,
        translator,
        init_task,
        pgd_va,
        arch,
        vmcoreinfo=vmcoreinfo,
    )
    return walking if walking.walker is not None else None


@dataclass(frozen=True)
class _ImageTranslation:
    """The synthesis's translation before any page-table walker exists (R251).

    *translator* is the arithmetic `_dump_translator`; the walking one is a
    later phase's, and nothing built on this bundle may be used after it.
    *image_window* is the **runtime** kernel-image window, asked with the same
    width and release the translator was built from so the two cannot
    disagree about where the image is; None means the architecture declines
    to place the image at this width. *page_size* is vmcoreinfo's, or None.
    """

    translator: VirtualTranslator
    image_window: tuple[int, int] | None
    release: str | None
    page_size: int | None


def _image_translation(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    frame: _KaslrFrame,
    facts: TranslationFacts,
    warning_sink: list[str] | None,
) -> _ImageTranslation:
    """Settle the release, build the arithmetic translator, report a width conflict.

    A kernel has more than one mapping of itself, and which one an address
    belongs to decides the arithmetic::

        Kernel image:  phys = va - image_delta
        Linear map:    phys = (va - linear_map_base) + phys_offset
        vmalloc:       no formula exists; only a page-table walk answers it

    init_task sits in the image (.data), but active_mm may point at an
    mm_struct the slab allocator placed in the linear map, and `struct module`
    lives in vmalloc. `VirtualTranslator` owns all three, reading its ranges
    off the ArchDefinition rather than from literals -- which is what fixed
    the defect the synthesis used to carry: it tested
    ``va < 0xFFFF_8000_0000_0000`` under a 64-bit guard, and since every
    x86_64 kernel VA is above that literal, an x86_64 direct-map pointer
    silently took the kernel-image delta.

    The release is settled once, here, so that every kernel-image window the
    synthesis draws -- the translator's, the ``init_mm.pgd`` test's and the
    ``.data`` scan's -- is keyed on the same release. The image window is
    the link one moved by the slide, because every address tested against it
    is read out of live memory (R233 -- on sonic-master's 0x20aa5ae00000 slide
    the link window refused every pointer into the running image).
    """
    release = _settled_release(facts.kernel_version, facts.vmcoreinfo)
    translator = _dump_translator(
        dump,
        arch,
        init_task.va_to_pa_delta,
        vmcoreinfo=facts.vmcoreinfo,
        inferred_va_bits=facts.inferred_va_bits,
        release=release,
        kaslr_shift=frame.shift,
    )
    _report_va_bits_conflict(translator, warning_sink)
    image_window = arch.runtime_kernel_image_va_range(
        frame.shift,
        va_bits=translator.va_bits,
        kernel_version=release,
    )
    page_size = None if facts.vmcoreinfo is None else facts.vmcoreinfo.page_size
    return _ImageTranslation(translator, image_window, release, page_size)


def _report_va_bits_conflict(
    translator: VirtualTranslator,
    warning_sink: list[str] | None,
) -> None:
    """Log, and sink, the translator's address-width conflict when it has one.

    Reported, not resolved. `for_dump` prefers vmcoreinfo, but a translator
    built on two sources that contradict each other is a fact the caller has
    to see: which reading is right changes the level count and the linear map,
    and no downstream check can tell a wrong width from a right one. Logged
    whether or not there is a sink, unlike the refusals: there is no other
    channel -- `for_dump` renders the sentence but deliberately does not
    report it.
    """
    conflict_warning = translator.va_bits_conflict_warning
    if conflict_warning is not None:
        logger.warning("%s", conflict_warning)
        if warning_sink is not None:
            warning_sink.append(conflict_warning)
