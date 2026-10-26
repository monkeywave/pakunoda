"""The context the post-merge recovery entry points share.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.init_task import InitTaskResult
    from pakunoda.recovery.swept_bodies import SweptBodies
    from pakunoda.symbol_synthesis.readers import _VaReader

from pakunoda.symbol_synthesis.code_reads import (
    _function_reader,
    _kernel_text_predicate,
    _swept_bodies,
)
from pakunoda.symbol_synthesis.frames import TranslationFacts, _KaslrFrame
from pakunoda.symbol_synthesis.readers import page_memoised_reader
from pakunoda.symbol_synthesis.translation import _walking_translator


@dataclass(frozen=True)
class PostMergeContext:
    """One post-merge translation and its readers, shared by the tiers after the merge.

    Built once per run (`post_merge_context`) for the static-object, `_text`
    and `_etext` tiers: the same anchor, walker root and facts would build the
    same translator, reader, text predicate and swept bodies three times. Its
    page memo and body caches then live for the run; the dump does not change
    under them, so every read answers as a freshly built reader would. The
    swept bodies' function reader reads the live table, which the tiers only
    gap-fill, never overwrite.
    """

    frame: _KaslrFrame
    translator: VirtualTranslator
    reader: _VaReader
    init_task_va: int
    is_text: Callable[[int], bool]
    bodies: SweptBodies | None


def post_merge_context(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    symbols: Mapping[str, int],
    *,
    swapper_pg_dir: int | None = None,
    facts: TranslationFacts | None = None,
) -> PostMergeContext:
    """The `PostMergeContext` for the merged, link-frame *symbols*.

    Translated as `recover_timekeeping_symbols` does; *swapper_pg_dir* (link
    frame) anchors the walker.
    """
    frame, translator, reader = _post_merge_reader(
        dump, arch, init_task, kaslr_shift, facts, swapper_pg_dir
    )
    is_text = _kernel_text_predicate(symbols, frame.reshift, translator.in_image_window, arch)
    bodies = _swept_bodies(
        _function_reader(symbols, frame.reshift, reader), symbols, frame.reshift, is_text, arch
    )
    return PostMergeContext(
        frame, translator, reader, init_task.phys + init_task.va_to_pa_delta, is_text, bodies
    )


def _post_merge_reader(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    facts: TranslationFacts | None,
    swapper_pg_dir: int | None,
) -> tuple[_KaslrFrame, VirtualTranslator, _VaReader]:
    """The frame, walking translator and page-memoised reader a post-merge tier uses.

    Built as the synthesis builds its own: `_walking_translator` anchored at
    the link-frame *swapper_pg_dir*, and a reader whose `_PageMemo` lives as
    long as this one tier -- every regime that translator answers maps whole
    pages, so the memo returns the bytes an unmemoised read would.
    """
    frame = _KaslrFrame(arch, kaslr_shift)
    translator = _walking_translator(
        dump,
        arch,
        init_task,
        facts or TranslationFacts(),
        swapper_pg_dir,
        frame.reshift,
        kaslr_shift=kaslr_shift,
    )
    return frame, translator, page_memoised_reader(dump, arch, translator.translate)
