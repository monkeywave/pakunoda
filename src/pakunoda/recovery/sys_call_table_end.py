"""Recover the symbol that ends ``sys_call_table``, so Volatility sizes it right.

Volatility 3's ``check_syscall`` never reads an array count: it sizes the
table by the next symbol after ``sys_call_table`` (or by the
``__syscall_meta__*`` count, taking the smaller). With no symbol near the end,
the table runs on into whatever follows -- 10,580 rows on a 6.8 dump. This
module places one symbol at the table's end.

**The length, NR.** The content walk (`sys_call_table_name_free.measure_table_length`)
is required: the run of text pointers from the base, accepted by the same
never-assigned tests that found it. When the swept body of one of the
caller's *nr_bound_functions* (`ArchDefinition.syscall_bound_functions`) is
available, its plain immediates are a second,
independent measurement: the bound check ``nr < NR_syscalls`` is a COMPARE as
wide as a pointer (x86_64 ``do_syscall_64``: ``0x1c3`` on 6.1, ``0x1ce`` on
6.8; the 4-byte compare against NR - 1 beside it is excluded by its width),
and arm64 passes NR as a MOVE (``mov w2, #0x1c3`` in
``el0_svc_common.constprop.0``). Post-BHI x86_64 builds (measured on 6.11 and
6.12) keep only the narrow ``cmp eax, 0x1cf`` that feeds the ``sbb`` bound
mask, so a compare narrower than a pointer also counts -- but only when it is
*isolated*, no other compare of the body lying one above or below it (see
`nr_candidates`). NR is confirmed when *any* decoded body
carries it among those immediates -- a plain ``el0_svc_common`` that receives
NR in a register carries none, and must not veto. The recovery refuses only
when some body decoded and none carries NR; with no body, NR stands on content.

**The boundary.** The next object is the first non-zero word at or after
``table + NR * word``, looking `MAX_PADDING_WORDS` words ahead. When BTF
describes ``struct vm_special_mapping`` and that object's ``name`` points at
``"[vdso]"``, it is the genuine x86 ``vdso_mapping`` (one or two zero words
after the table on 6.1 / 6.8) and is published under that name. Otherwise --
arm64, whose next object is an unnamed string, or a ``"[vvar]"`` mapping --
the marker `PAKUNODA_SYS_CALL_TABLE_END` is published at ``table + NR * word``.

``__syscall_meta__*`` is never emitted: Volatility takes the smaller count, and
genuine metas truncate the table (439 of 462 rows on a 6.8 dump). Every VA is
a runtime VA; the caller de-shifts it.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from pakunoda.arch.data_refs import ImmediateKind
from pakunoda.init_task import btf_member_offset
from pakunoda.recovery._reads import hex_list

if TYPE_CHECKING:
    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.module_symbols import ModuleReads
    from pakunoda.recovery.swept_bodies import SweptBodies

logger = logging.getLogger(__name__)

#: The marker published at ``table + NR * word`` when the next object has no
#: type-identified name. It is **not a kernel symbol**: no kernel defines it,
#: and it exists only so that Volatility sizes ``sys_call_table`` at NR rows.
PAKUNODA_SYS_CALL_TABLE_END = "__pakunoda_sys_call_table_end"

#: The genuine name of the x86 object after the table, when BTF identifies it.
VDSO_MAPPING = "vdso_mapping"

#: The ``name`` string that identifies `VDSO_MAPPING`, with its terminator.
VDSO_NAME = b"[vdso]\x00"

#: How many words past the table end the next object is looked for.
MAX_PADDING_WORDS = 4

#: Recorded when the content walk measured no length.
SYS_CALL_TABLE_END_NO_NR_WARNING = (
    "The end of 'sys_call_table' was not recovered: the table's length was not "
    "measured from its content, and no code immediate is trusted alone."
)

#: Recorded when no decoded bound-check body carries the content length.
SYS_CALL_TABLE_END_NR_DISAGREES_WARNING = (
    "The end of 'sys_call_table' was withheld: its content gives {} entries, "
    "but no decoded bound-check body ({}) carries a bound compare or "
    "move of that value (candidates: {})."
)


def recover_sys_call_table_end(
    *,
    table_va: int,
    nr_content: int | None,
    bodies: SweptBodies | None,
    reads: ModuleReads,
    btf_table: BTFTypeTable | None,
    word_bytes: int,
    nr_bound_functions: tuple[str, ...],
) -> tuple[tuple[str, int] | None, str]:
    """``((symbol name, runtime VA), "")`` ending the table at *table_va*, or None and why.

    *nr_content* is the content-measured entry count; without it nothing is
    published. *bodies* supplies the code cross-check (None skips it).
    *btf_table* may be None, in which case the marker is published.
    *nr_bound_functions* names the bodies tried for that cross-check; an
    empty tuple leaves NR standing on content alone.
    """
    if not nr_content:
        return None, SYS_CALL_TABLE_END_NO_NR_WARNING
    disagreement = _code_disagreement(nr_content, bodies, nr_bound_functions, word_bytes)
    if disagreement:
        return None, disagreement
    end = table_va + nr_content * word_bytes
    named = _vdso_mapping_at(_next_object(end, reads, word_bytes), reads, btf_table)
    symbol = (VDSO_MAPPING, named) if named is not None else (PAKUNODA_SYS_CALL_TABLE_END, end)
    logger.debug("sys_call_table end: NR=%d, %s at %#x", nr_content, *symbol)
    return symbol, ""


def _code_disagreement(
    nr: int,
    bodies: SweptBodies | None,
    names: tuple[str, ...],
    word_bytes: int,
) -> str:
    """The refusal when a body of *names* decoded and none carries *nr*, else ``""``."""
    decoded = (
        {}
        if bodies is None
        else {name: body for name in names if (body := bodies.by_name(name)) is not None}
    )
    candidates = {name: nr_candidates(body, word_bytes) for name, body in decoded.items()}
    if not candidates or any(nr in values for values in candidates.values()):
        return ""
    listed = hex_list(sorted(set().union(*candidates.values())))
    return SYS_CALL_TABLE_END_NR_DISAGREES_WARNING.format(
        nr,
        ", ".join(candidates),
        listed or "none",
    )


def nr_candidates(decoded: DecodedFunction, word_bytes: int) -> frozenset[int]:
    """The immediates of *decoded* that may be NR_syscalls.

    A COMPARE as wide as a pointer (the ``nr < NR_syscalls`` bound), a MOVE of
    any width (NR passed as an argument), or an isolated narrow COMPARE
    (`_isolated_narrow_compares`).
    """
    wide_or_moved = frozenset(
        operand.value
        for operand in decoded.immediates
        if operand.kind is ImmediateKind.MOVE
        or (operand.kind is ImmediateKind.COMPARE and operand.width == word_bytes)
    )
    return wide_or_moved | _isolated_narrow_compares(decoded, word_bytes)


def _isolated_narrow_compares(decoded: DecodedFunction, word_bytes: int) -> frozenset[int]:
    """The values of compares narrower than *word_bytes* that no other compare adjoins.

    Post-BHI x86_64 ``do_syscall_64`` (6.11, 6.12) bounds NR with a lone 4-byte
    ``cmp eax, NR`` feeding ``sbb``. Earlier builds pair a pointer-wide compare
    against NR with a 4-byte one against NR - 1, so a narrow compare with a
    compare at value + 1 is that NR - 1 and never NR. One with a compare at
    value - 1 is the mirror shape -- which of the two is NR cannot be told from
    values alone -- so it is refused too. The decoder exposes no data flow to
    the ``sbb``; adjacency is the data-driven stand-in. The content walk must
    still equal the value for it to confirm anything.
    """
    compares = [op for op in decoded.immediates if op.kind is ImmediateKind.COMPARE]
    values = {op.value for op in compares}
    return frozenset(
        op.value
        for op in compares
        if op.width < word_bytes and op.value + 1 not in values and op.value - 1 not in values
    )


def _next_object(end: int, reads: ModuleReads, word_bytes: int) -> int | None:
    """The VA of the first non-zero word in the `MAX_PADDING_WORDS` from *end*."""
    for index in range(MAX_PADDING_WORDS):
        va = end + index * word_bytes
        word = reads.raw(va, word_bytes)
        if word is None or len(word) != word_bytes:
            return None
        if any(word):
            return va
    return None


def _vdso_mapping_at(
    va: int | None,
    reads: ModuleReads,
    btf_table: BTFTypeTable | None,
) -> int | None:
    """*va* when it holds a ``vm_special_mapping`` named ``"[vdso]"``, else None.

    The ``name`` offset comes from BTF; without BTF nothing is identified.
    """
    if va is None or btf_table is None:
        return None
    offset = btf_member_offset(btf_table, "vm_special_mapping", "name")
    name_ptr = None if offset is None else reads.ptr(va + offset)
    if not name_ptr:
        return None
    return va if reads.raw(name_ptr, len(VDSO_NAME)) == VDSO_NAME else None
