"""Translators and verified page-table walkers for the data-symbol synthesis."""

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


from pakunoda._logging import synthesis_logger as logger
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

    Walks once, on first call, through a verified walker, and only when the
    table lacks ``_etext``; otherwise answers None. The start is VMCOREINFO's
    ``SYMBOL(_stext)`` (link frame), reshifted; the extent is in the runtime
    frame. *ksymtab_values* and *ksymtab_table_va* (runtime frame) feed
    `kernel_text_extent`'s ``__ksymtab`` sanity gate; None leaves it ungated.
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

    PHYS_OFFSET comes from vmcoreinfo when published, else the dump's lowest
    physical range. *inferred_va_bits* is used only where vmcoreinfo gives no
    width. *release* keys the kernel-image window (arm64 moved it in 6.6), and
    *kaslr_shift* places that window in the runtime frame.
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

    The walker, when there is one, is ``translator.walker`` afterwards. With a
    walker, the image end is also measured from `init_task`'s runtime VA, so a
    vmalloc address above ``_end`` but inside the image window is walked rather
    than handed the image delta.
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
    """*translator* walking with *walker*, its image end measured from `init_task`."""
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

    None when there is no anchor, the architecture declines to state a paging
    layout, the anchor does not translate, or no walk reproduces `init_task`'s
    independently known VA -> PA mapping. That self-test turns an assumed
    granule and level count into a checked fact.

    *swapper_pgd_va* (labelled ``"init_mm.pgd"``) is tried first, then each of
    *fallback_anchors* in order (hints such as vmcoreinfo's ``swapper_pg_dir``);
    the first that passes wins, and a hint is trusted no further. The self-test shows
    only that a root maps kernel space correctly, which every process's root
    does, so a fallback anchor must never be published as ``swapper_pg_dir``.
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

    The ``init_mm`` walker confirmation's walker factory. It looks the builder
    up by its module-global name, so one patch of
    ``translation._build_verified_walker`` covers it and
    `_attach_verified_walker` alike.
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
    """The synthesis's translation before any page-table walker exists.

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

    The translator knows the image (``va - image_delta``) and linear-map
    regimes; vmalloc needs the later page-table walk. The release is settled
    once, here, so every kernel-image window is keyed on it; the window is in
    the runtime frame because live memory is tested against it.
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

    Reported, not resolved: `for_dump` prefers vmcoreinfo, but the width sets
    the level count and the linear map, and no downstream check can tell a
    wrong width from a right one. Always logged, because `for_dump` renders
    the sentence without reporting it.
    """
    conflict_warning = translator.va_bits_conflict_warning
    if conflict_warning is not None:
        logger.warning("%s", conflict_warning)
        if warning_sink is not None:
            warning_sink.append(conflict_warning)
