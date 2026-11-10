"""Recover ``_etext``, the upper kernel-text bound, from ``core_kernel_text``.

Volatility 3's ``generate_kernel_handler_info`` reads ``_text`` and ``_etext``,
so ``check_idt``, ``kthreads``, ``netfilter``, ``keyboard_notifiers`` and
``tty_check`` fail on an ISF without ``_etext``, as every ``CONFIG_KALLSYMS=n``
kernel's is. The page-table text extent (`text_extent.kernel_text_extent`) is no
substitute on x86_64, where it is ``PFN_ALIGN(_etext)``.

**The route.** ``core_kernel_text`` inlines ``is_kernel_text``
(``addr >= _stext && addr < _etext``, then ``_sinittext``/``_einittext``), so
its body carries the linked bounds as operands: sign-extended ``cmp r64, imm32``
on x86_64, ``adrp``+``add`` on arm64. When it has no name (``KALLSYMS=n``), the
callees of the exported ``symbol_put_addr``, which calls it, are followed one
and two levels deep.

**The decision.** Only bodies that also carry ``_stext`` are read; that is what
identifies ``core_kernel_text`` among the callees. Their address values above
``_stext`` are the candidates (``_etext``, ``_sinittext``, ``_einittext``), and
the page-table text end, *text_end_hint*, picks ``_etext`` as the one value in
``(hint - TEXT_END_HINT_SLACK, hint]``. It must be unique, and without a hint
nothing is published. Every VA is a runtime VA; the caller de-shifts.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from pakunoda.recovery._reads import hex_list
from pakunoda.recovery.code_anchored import compared_addresses
from pakunoda.recovery.swept_bodies import named_bodies, reachable_bodies

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.recovery.swept_bodies import SweptBodies

logger = logging.getLogger(__name__)

#: The provenance an ``_etext`` recovered here carries.
ETEXT_PROVENANCE = "etext-from-core_kernel_text"

#: The function whose body compares against ``_stext`` and ``_etext``.
CORE_KERNEL_TEXT = "core_kernel_text"

#: Exported functions that call `CORE_KERNEL_TEXT`, tried when it has no name.
CORE_KERNEL_TEXT_CALLERS: tuple[str, ...] = ("symbol_put_addr",)

#: How many call levels below a caller are searched for `CORE_KERNEL_TEXT`.
MAX_CALL_DEPTH = 2

#: How many callee bodies that search decodes at most. ``symbol_put_addr``
#: calls ``core_kernel_text`` before anything else in its own body, and the
#: walk is depth first in instruction order, so it is met within the budget.
MAX_CALLEE_BODIES = 32

#: How far below the page-table text end ``_etext`` may lie: the extent is
#: ``PFN_ALIGN(_etext)`` on x86_64 and ``_etext`` itself on arm64, so a page
#: would do; 2 MiB also admits a walk that ends on a large-page leaf.
TEXT_END_HINT_SLACK = 2 << 20

#: Recorded when no page-table text end is known to pick ``_etext`` with.
ETEXT_NO_HINT_WARNING = (
    "'_etext' was not recovered: no page-table text extent was measured, so "
    "'_etext' cannot be told from '_sinittext'/'_einittext'."
)

#: Recorded when no decoded body carries ``_stext``.
ETEXT_NO_BODY_WARNING = (
    "'_etext' was not recovered: no decoded body of core_kernel_text (by name "
    "or through {}) carries '_stext' ({:#x})."
)

#: Recorded when the candidates in the hint window are not exactly one.
ETEXT_NOT_UNIQUE_WARNING = (
    "'_etext' was not recovered: {} candidate(s) in ({:#x}, {:#x}] beside "
    "'_stext' ({}), where exactly one is required."
)


def recover_etext(
    *,
    bodies: SweptBodies,
    stext: int,
    text_end_hint: int | None,
    word_bytes: int,
) -> tuple[int | None, str]:
    """``(runtime _etext, "")``, or ``(None, refusal)``.

    *stext* and *text_end_hint* (the page-table text end) are runtime VAs;
    *word_bytes* wraps sign-extended compare immediates to an address.
    """
    if text_end_hint is None:
        return None, ETEXT_NO_HINT_WARNING
    values = _values_beside_stext(bodies, stext, word_bytes)
    if values is None:
        return None, ETEXT_NO_BODY_WARNING.format(", ".join(CORE_KERNEL_TEXT_CALLERS), stext)
    low = text_end_hint - TEXT_END_HINT_SLACK
    chosen = sorted(v for v in values if stext < v and low < v <= text_end_hint)
    if len(chosen) != 1:
        listed = hex_list(chosen) or "none"
        return None, ETEXT_NOT_UNIQUE_WARNING.format(len(chosen), low, text_end_hint, listed)
    logger.debug("_etext %#x from core_kernel_text (hint %#x)", chosen[0], text_end_hint)
    return chosen[0], ""


def _values_beside_stext(
    bodies: SweptBodies,
    stext: int,
    word_bytes: int,
) -> frozenset[int] | None:
    """The address values of every body carrying *stext*, or None when none does."""
    carrying = [
        values
        for body in _candidate_bodies(bodies)
        if stext in (values := address_values(body, word_bytes))
    ]
    return frozenset().union(*carrying) if carrying else None


def _candidate_bodies(bodies: SweptBodies) -> Iterator[DecodedFunction]:
    """`CORE_KERNEL_TEXT` by name, else its callers' callees to `MAX_CALL_DEPTH`."""
    named = bodies.by_name(CORE_KERNEL_TEXT)
    if named is not None:
        yield named
        return
    present = named_bodies(bodies, CORE_KERNEL_TEXT_CALLERS)
    yield from reachable_bodies(
        bodies,
        present,
        depth=MAX_CALL_DEPTH,
        budget=MAX_CALLEE_BODIES,
    )


def address_values(decoded: DecodedFunction, word_bytes: int) -> frozenset[int]:
    """Addresses *decoded* materialises or compares against, wrapped to *word_bytes*.

    Address-of and immediate-address reference targets, and kernel-half
    COMPARE immediates as wide as a pointer (``cmp r64, imm32``
    sign-extended): `code_anchored.compared_addresses` at the word width.
    """
    return compared_addresses(decoded, word_bytes, compare_width=word_bytes)
