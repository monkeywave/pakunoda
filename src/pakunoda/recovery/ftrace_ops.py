"""Recover `ftrace_ops_list` and `ftrace_list_end` together, or neither.

Both are static objects in kernel/trace/ftrace.c, so ``CONFIG_KALLSYMS_ALL=n``
names neither. Volatility's ftrace check asks for `ftrace_list_end` after
`ftrace_ops_list` with no fallback, so a lone head raises an uncaught
SymbolError; the pair is published whole or refused whole.

`ftrace_ops_list` (the head) has a code route only: an image word equal to
``&ftrace_list_end`` is ``function_trace_op`` as often as the head. The head is
the one address that ``__register_ftrace_function`` (with ``add_ftrace_ops``
inlined) both loads and stores and that the list walker loads. The walker is
``arch_ftrace_ops_list_func`` on 6.x and ``ftrace_ops_list_func`` before it;
`_LIST_FUNCS` tries them in that order.

`ftrace_list_end` (the sentinel) is the address the walker compares against
(x86_64: sign-extended imm32; AArch64: ``adrp``+``add``) that holds the static
initializer: ``next == NULL``, ``func`` set, ``func_hash`` pointing at its own
``local_hash`` (``INIT_OPS_HASH``), and ``flags`` exactly ``FTRACE_OPS_FL_STUB``
read from BTF -- or, when BTF still defines ``FTRACE_OPS_FL_RECURSION_SAFE``
(before 5.11), ``STUB | RECURSION_SAFE``. ``global_ops`` passes the self-hash
test and is rejected by its flags. Finally the ``next`` chain from the head's
value must reach the sentinel.

``CONFIG_FUNCTION_TRACER`` selects ``CONFIG_KALLSYMS``, so ``KALLSYMS=n`` is a
visible decline. Every offset comes from BTF and every address is a runtime VA.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.data_refs import DataRefKind, DecodedFunction
from pakunoda.init_task import btf_member_path_type, btf_named_container
from pakunoda.recovery._reads import hex_list
from pakunoda.recovery.code_anchored import compared_addresses, loaded_and_stored, targets_of_kind

if TYPE_CHECKING:
    from pakunoda.core.reads import WordReads
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.swept_bodies import SweptBodies

logger = logging.getLogger(__name__)

FTRACE_OPS_LIST = "ftrace_ops_list"
FTRACE_LIST_END = "ftrace_list_end"

#: The two names, always published or refused together.
FTRACE_PAIR = (FTRACE_OPS_LIST, FTRACE_LIST_END)

#: The ftrace list walker: loads the head and compares against the sentinel.
_LIST_FUNC = "arch_ftrace_ops_list_func"

#: The walker's names, newest first: 6.x renamed ``ftrace_ops_list_func`` to
#: `_LIST_FUNC` and kept the old name only as a header macro, so at most one
#: is ever in kallsyms and the 6.x name keeps its old precedence.
_LIST_FUNCS = (_LIST_FUNC, "ftrace_ops_list_func")

#: The registration path: ``add_ftrace_ops`` (inlined) loads and stores the head.
_REGISTER_FUNC = "__register_ftrace_function"

#: The enumerator whose value the sentinel's ``flags`` carries.
_STUB_ENUMERATOR = "FTRACE_OPS_FL_STUB"

#: Pre-5.11 flag the sentinel also carries; 5.11 replaced it with
#: ``FTRACE_OPS_FL_RECURSION``, which the sentinel does not carry.
_RECURSION_SAFE_ENUMERATOR = "FTRACE_OPS_FL_RECURSION_SAFE"

#: How many ``next`` hops the head-to-sentinel walk takes before giving up.
_MAX_CHAIN_STEPS = 256

#: The `struct ftrace_ops` members the validators read.
_MEMBERS = ("next", "func", "flags", "func_hash", "local_hash")

FTRACE_ABSENT_BY_CONFIG_WARNING = (
    "'ftrace_ops_list' and 'ftrace_list_end' are absent by configuration: BTF "
    "has no 'struct ftrace_ops', so this kernel was built without "
    "CONFIG_FUNCTION_TRACER and neither object exists."
)

FTRACE_NO_CODE_ROUTE_WARNING = (
    "'ftrace_ops_list' and 'ftrace_list_end' were not recovered: the dump names "
    "neither list walker ('arch_ftrace_ops_list_func' on 6.x, "
    "'ftrace_ops_list_func' before it) or no '__register_ftrace_function'. The "
    "recovery reads those functions' code by their kallsyms text names."
)

FTRACE_NO_BTF_LAYOUT_WARNING = (
    "'ftrace_ops_list' and 'ftrace_list_end' were not recovered: BTF "
    "'struct ftrace_ops' lacks one of next, func, flags, func_hash, local_hash "
    "(or flags is neither 4 bytes nor a word), so the sentinel cannot be validated."
)

FTRACE_NO_STUB_FLAG_WARNING = (
    "'ftrace_ops_list' and 'ftrace_list_end' were not recovered: no BTF enum "
    "defines exactly one value for 'FTRACE_OPS_FL_STUB', the sentinel's flags."
)

FTRACE_OPS_LIST_NOT_UNIQUE_WARNING = (
    "'ftrace_ops_list' and 'ftrace_list_end' were withheld: {} addresses are "
    "both loaded and stored by '__register_ftrace_function' and loaded by "
    "the list walker ('arch_ftrace_ops_list_func' or 'ftrace_ops_list_func') "
    "({}); exactly one list head exists."
)

FTRACE_LIST_END_NOT_UNIQUE_WARNING = (
    "'ftrace_ops_list' and 'ftrace_list_end' were withheld: {} addresses named "
    "by the list walker ('arch_ftrace_ops_list_func' or 'ftrace_ops_list_func') "
    "have the static ftrace_list_end shape (next NULL, flags FTRACE_OPS_FL_STUB "
    "or, pre-5.11, STUB|RECURSION_SAFE, self func_hash, func set) ({}); "
    "exactly one sentinel exists."
)

FTRACE_CHAIN_BROKEN_WARNING = (
    "'ftrace_ops_list' and 'ftrace_list_end' were withheld: the next chain from "
    "the head at {:#x} does not reach the sentinel at {:#x} within {} steps, so "
    "the two do not belong to one list."
)


@dataclass(frozen=True)
class _OpsLayout:
    """`struct ftrace_ops` byte offsets, the flags width and the sentinel's flags.

    *stub_flag* is ``FTRACE_OPS_FL_STUB``; *recursion_safe* is the pre-5.11
    ``FTRACE_OPS_FL_RECURSION_SAFE``, or None when BTF does not define it.
    """

    next: int
    func: int
    flags: int
    func_hash: int
    local_hash: int
    flags_size: int
    stub_flag: int
    recursion_safe: int | None

    @property
    def stub_flags(self) -> frozenset[int]:
        """The exact ``flags`` values ``ftrace_list_end`` may hold on this kernel.

        ``STUB`` always; ``STUB | RECURSION_SAFE`` only when BTF still defines
        ``FTRACE_OPS_FL_RECURSION_SAFE`` (pre-5.11). An exact set, not a "STUB
        bit set" test, so ``global_ops`` stays out.
        """
        if self.recursion_safe is None:
            return frozenset({self.stub_flag})
        return frozenset({self.stub_flag, self.stub_flag | self.recursion_safe})


def recover_ftrace_pair(
    *,
    btf_table: BTFTypeTable,
    reads: WordReads,
    bodies: SweptBodies | None,
    word_bytes: int,
) -> tuple[dict[str, int], dict[str, str]]:
    """Return ``({name: runtime_va}, {})`` for both names, or ``({}, refusals)`` for both.

    *bodies* is None when the dump carries no text names to sweep; *reads*
    reads runtime VAs; *word_bytes* is the pointer width, which fixes how a
    compare immediate wraps into an address.
    """
    layout = _ops_layout(btf_table, word_bytes)
    if isinstance(layout, str):
        return _refuse_both(layout)
    list_func = _list_walker(bodies)
    register = None if bodies is None else bodies.by_name(_REGISTER_FUNC)
    if list_func is None or register is None:
        return _refuse_both(FTRACE_NO_CODE_ROUTE_WARNING)
    head = _list_head(list_func, register)
    if isinstance(head, str):
        return _refuse_both(head)
    end = _list_end(list_func, head, layout, reads, word_bytes)
    if isinstance(end, str):
        return _refuse_both(end)
    if not _chain_reaches(head, end, layout.next, reads):
        return _refuse_both(FTRACE_CHAIN_BROKEN_WARNING.format(head, end, _MAX_CHAIN_STEPS))
    logger.debug("ftrace_ops_list=%#x ftrace_list_end=%#x", head, end)
    return {FTRACE_OPS_LIST: head, FTRACE_LIST_END: end}, {}


def _refuse_both(reason: str) -> tuple[dict[str, int], dict[str, str]]:
    """The same refusal filed under both names."""
    return {}, dict.fromkeys(FTRACE_PAIR, reason)


def _ops_layout(btf_table: BTFTypeTable, word_bytes: int) -> _OpsLayout | str:
    """Resolve the `struct ftrace_ops` layout and stub flag, or the refusal."""
    ops = btf_named_container(btf_table, "ftrace_ops")
    if ops is None:
        return FTRACE_ABSENT_BY_CONFIG_WARNING
    found = [btf_member_path_type(btf_table, ops, member) for member in _MEMBERS]
    resolved = [f for f in found if f is not None]
    if len(resolved) != len(_MEMBERS):
        return FTRACE_NO_BTF_LAYOUT_WARNING
    flags_size = btf_table.resolve_type(resolved[2][1]).size
    if flags_size not in (4, word_bytes):
        return FTRACE_NO_BTF_LAYOUT_WARNING
    stub = _enumerator_value(btf_table, _STUB_ENUMERATOR)
    if stub is None:
        return FTRACE_NO_STUB_FLAG_WARNING
    next_off, func, flags, func_hash, local_hash = (offset for offset, _ in resolved)
    recursion_safe = _enumerator_value(btf_table, _RECURSION_SAFE_ENUMERATOR)
    return _OpsLayout(
        next_off, func, flags, func_hash, local_hash, flags_size, stub, recursion_safe
    )


def _list_walker(bodies: SweptBodies | None) -> DecodedFunction | None:
    """The first of `_LIST_FUNCS` the sweep names, else None (looked up lazily)."""
    if bodies is None:
        return None
    return next(filter(None, map(bodies.by_name, _LIST_FUNCS)), None)


def _enumerator_value(btf_table: BTFTypeTable, name: str) -> int | None:
    """The one value any BTF enum (named or not) gives enumerator *name*, else None."""
    from pakunoda.parsers.btf.kinds import BTFKind

    values = {
        v.value
        for t in btf_table
        if t.kind in (BTFKind.ENUM, BTFKind.ENUM64)
        for v in t.values
        if v.name == name
    }
    return values.pop() if len(values) == 1 else None


def _list_head(list_func: DecodedFunction, register: DecodedFunction) -> int | str:
    """The one target *register* loads and stores and *list_func* loads, or the refusal."""
    heads = sorted(loaded_and_stored(register) & targets_of_kind(list_func, DataRefKind.LOAD))
    if len(heads) != 1:
        return FTRACE_OPS_LIST_NOT_UNIQUE_WARNING.format(len(heads), hex_list(heads))
    return heads[0]


def _list_end(
    list_func: DecodedFunction,
    head: int,
    layout: _OpsLayout,
    reads: WordReads,
    word_bytes: int,
) -> int | str:
    """The one sentinel-shaped address *list_func* names, or the refusal."""
    candidates = compared_addresses(list_func, word_bytes) - {head}
    ends = sorted(c for c in candidates if _is_list_end(c, layout, reads))
    if len(ends) != 1:
        return FTRACE_LIST_END_NOT_UNIQUE_WARNING.format(len(ends), hex_list(ends))
    return ends[0]


def _is_list_end(candidate: int, layout: _OpsLayout, reads: WordReads) -> bool:
    """Whether *candidate* holds the static ``ftrace_list_end`` initializer."""
    return (
        reads.ptr(candidate + layout.next) == 0
        and reads.ptr(candidate + layout.func_hash) == candidate + layout.local_hash
        and _flags(candidate, layout, reads) in layout.stub_flags
        and bool(reads.ptr(candidate + layout.func))
    )


def _flags(candidate: int, layout: _OpsLayout, reads: WordReads) -> int | None:
    """The candidate's ``flags`` as an unsigned integer, or None if unreadable.

    A word-wide ``flags`` (``unsigned long`` on 6.8) is read with
    ``reads.word``, not ``reads.ptr``, which returns None for any value that
    is not a kernel address.
    """
    if layout.flags_size == 4:
        return reads.u32(candidate + layout.flags)
    return reads.word(candidate + layout.flags)


def _chain_reaches(head: int, end: int, next_off: int, reads: WordReads) -> bool:
    """Whether following ``next`` from the value stored at *head* arrives at *end*."""
    node = reads.ptr(head)
    for _ in range(_MAX_CHAIN_STEPS):
        if node == end:
            return True
        if not node:
            return False
        node = reads.ptr(node + next_off)
    return False
