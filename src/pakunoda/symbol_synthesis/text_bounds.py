"""Post-merge ``_text`` / ``_etext`` recovery.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.recovery.etext import recover_etext

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.symbol_synthesis.post_merge import PostMergeContext


from pakunoda.symbol_synthesis.frames import _KaslrFrame
from pakunoda.symbol_synthesis.translation import _page_table_text_end


def text_bound_gap(symbols: Collection[str], bound: str) -> bool:
    """Whether the table lacks the text *bound* while naming the `_stext` it is sought from.

    *bound* is `_text` or `_etext`, Volatility's lower and upper kernel-text
    bounds. ``CONFIG_KALLSYMS_ALL=n`` keeps only symbols inside
    ``[_stext, _etext]``, so `_text` is dropped while `_stext` survives, and
    ``CONFIG_KALLSYMS=n`` leaves no `_etext` in any table. A kallsyms-complete
    table answers False, which is what keeps `recover_text_symbol` and
    `recover_etext_symbol` gap-only.
    """
    return bound not in symbols and "_stext" in symbols


def recover_text_symbol(
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    read_va: Callable[[int, int], bytes | None],
) -> int | None:
    """The de-shifted `_text` that `ArchDefinition.text_from_stext` implies, or None.

    *symbols* is the merged, de-shifted table and *read_va* reads runtime VAs
    (``(va, n)`` bytes or None). `_stext` and, when present, `_end` are
    reshifted before the hook sees them and its answer is de-shifted back, so
    the hook works in one frame -- the runtime one its reads live in. None
    when there is no gap to fill or the architecture declines.
    """
    if not text_bound_gap(symbols, "_text"):
        return None
    frame = _KaslrFrame(arch, kaslr_shift)
    end = symbols.get("_end")
    runtime = arch.text_from_stext(
        frame.reshift(symbols["_stext"]),
        read_va=read_va,
        end=None if end is None else frame.reshift(end),
    )
    return None if runtime is None else frame.deshift(runtime)


#: Recorded when the merged table names no function to read bodies through.
ETEXT_NO_READER_WARNING = "'_etext' was not recovered: no function reader could be built."


def recover_etext_symbol(
    context: PostMergeContext,
    symbols: Mapping[str, int],
) -> tuple[int | None, str]:
    """The de-shifted `_etext` that `recovery.etext.recover_etext` reads, or None and why.

    Reads through the run's shared *context*. The page-table text extent,
    measured from the reshifted `_stext` through the verified walker, is the
    hint that tells `_etext` from the init-text bounds. The caller gates on
    `text_bound_gap`.
    """
    if context.bodies is None:
        return None, ETEXT_NO_READER_WARNING
    frame, arch = context.frame, context.reader.arch
    stext = frame.reshift(symbols["_stext"])
    runtime, reason = recover_etext(
        bodies=context.bodies,
        stext=stext,
        word_bytes=arch.pointer_size,
        text_end_hint=_page_table_text_end(context.translator.walker, stext, arch),
    )
    return (None if runtime is None else frame.deshift(runtime)), reason
