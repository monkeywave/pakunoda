"""Recover `keyboard_notifier_list` from the exported wrappers that name it.

`keyboard_notifier_list` is a ``static ATOMIC_NOTIFIER_HEAD`` in
drivers/tty/vt/keyboard.c, so with ``CONFIG_KALLSYMS_ALL=n`` it has no symbol,
and it sits in ``.bss`` with a NULL ``head`` on every measured dump, so there
is no structure to scan for. Two exported one-call wrappers name it, and being
exported they are still readable under ``CONFIG_KALLSYMS=n``::

    int register_keyboard_notifier(struct notifier_block *nb)
    {
        return atomic_notifier_chain_register(&keyboard_notifier_list, nb);
    }

(and ``unregister_keyboard_notifier`` the same way). The head is argument 0
of each, read through `code_anchored.argument_targets`. Measured encodings:
x86_64 6.1 ``mov rsi, rdi; mov rdi, imm32; jmp rel32`` (an immediate address
into ``rdi``), 6.8 the same behind an fentry slot and as call + ret; arm64
``adrp x2; add x2, x2, #lo; add x0, x2, #8``, where the ``x2`` value is a
section anchor shared with other symbols and only the ``x0`` value is the
argument. `argument_targets` keeps only the final register, so the anchor is
never chosen.

Uniqueness: each available wrapper must pass exactly one address as argument
0, and when both are available they must name the same one. The candidate
must then look like an idle `atomic_notifier_head`: its arch spinlock word
reads 0 (unlocked) and its ``head`` is NULL or a `notifier_block` whose
``notifier_call`` is a non-NULL (and, given a predicate, text) address.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_path_offset, btf_member_path_type, btf_named_container
from pakunoda.recovery._reads import hex_list
from pakunoda.recovery.code_anchored import argument_targets

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.module_symbols import ModuleReads
    from pakunoda.recovery.swept_bodies import SweptBodies

logger = logging.getLogger(__name__)

#: The exported wrappers that pass the head as argument 0.
_WRAPPERS: tuple[str, ...] = ("register_keyboard_notifier", "unregister_keyboard_notifier")

#: Paths to the word an unlocked spinlock holds as zero, most specific first.
#:
#: ``lock.rlock.raw_lock`` is the arch lock word itself; the whole ``lock`` is
#: the fallback for a layout without that nesting. The whole lock is not
#: tried first because ``CONFIG_DEBUG_SPINLOCK`` initialises ``magic`` and
#: ``owner_cpu`` to non-zero values beside an unlocked lock word.
_LOCK_WORD_PATHS: tuple[str, ...] = ("lock.rlock.raw_lock", "lock")

#: Recorded when neither wrapper's body could be read.
KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING = (
    "'keyboard_notifier_list' was not recovered: neither "
    "register_keyboard_notifier nor unregister_keyboard_notifier could be "
    "read, so nothing names the notifier head."
)

#: Recorded when a wrapper does not pass exactly one address as argument 0.
KEYBOARD_NOTIFIER_LIST_AMBIGUOUS_WARNING = (
    "'keyboard_notifier_list' was withheld: {} passes {} distinct addresses "
    "as its first argument ({}), and a one-call wrapper passes exactly one."
)

#: Recorded when the two wrappers name different heads.
KEYBOARD_NOTIFIER_LIST_DISAGREE_WARNING = (
    "'keyboard_notifier_list' was withheld: register_keyboard_notifier passes "
    "{:#x} and unregister_keyboard_notifier passes {:#x}, and both must name "
    "the same notifier head."
)

#: Recorded when BTF does not describe `struct atomic_notifier_head`.
KEYBOARD_NOTIFIER_LIST_NO_BTF_WARNING = (
    "'keyboard_notifier_list' was not recovered: BTF does not describe "
    "'atomic_notifier_head.lock', 'atomic_notifier_head.head' and "
    "'notifier_block.notifier_call', so the candidate cannot be validated."
)

#: Recorded when the candidate's spinlock is not an unlocked zero word.
KEYBOARD_NOTIFIER_LIST_LOCKED_WARNING = (
    "'keyboard_notifier_list' was withheld: the candidate {:#x}'s spinlock "
    "word is unreadable or non-zero, and an idle atomic_notifier_head holds "
    "an unlocked (zero) lock."
)

#: Recorded when the candidate's head is not NULL or a plausible notifier_block.
KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING = (
    "'keyboard_notifier_list' was withheld: the candidate {:#x}'s head is "
    "unreadable or names a notifier_block whose notifier_call is not a "
    "kernel text address."
)


@dataclass(frozen=True)
class _HeadLayout:
    """The BTF offsets and sizes the shape check reads."""

    lock_word: int
    lock_word_size: int
    head: int
    notifier_call: int


def recover_keyboard_notifier_list(
    *,
    bodies: SweptBodies,
    reads: ModuleReads,
    btf_table: BTFTypeTable,
    is_text: Callable[[int], bool] | None = None,
) -> tuple[int | None, str]:
    """Return `keyboard_notifier_list`'s runtime VA, or None and the refusal.

    *is_text*, when given, must accept the first chained notifier's
    ``notifier_call``; without it a non-NULL value is all that is required.
    """
    candidate = _wrapper_argument(bodies)
    if isinstance(candidate, str):
        return None, candidate
    layout = _head_layout(btf_table)
    if layout is None:
        return None, KEYBOARD_NOTIFIER_LIST_NO_BTF_WARNING
    refusal = _shape_refusal(candidate, layout, reads, is_text)
    if refusal:
        return None, refusal
    logger.debug("keyboard_notifier_list=%#x", candidate)
    return candidate, ""


def _wrapper_argument(bodies: SweptBodies) -> int | str:
    """The one head every readable wrapper passes as argument 0, or a refusal."""
    named: dict[str, int] = {}
    for name in _WRAPPERS:
        body = bodies.by_name(name)
        if body is None:
            continue
        targets = argument_targets(body, bodies.arg_registers, 0)
        if len(targets) != 1:
            listed = hex_list(targets) or "none"
            return KEYBOARD_NOTIFIER_LIST_AMBIGUOUS_WARNING.format(name, len(targets), listed)
        named[name] = targets[0]
    if not named:
        return KEYBOARD_NOTIFIER_LIST_NO_BODY_WARNING
    if len(set(named.values())) != 1:
        return KEYBOARD_NOTIFIER_LIST_DISAGREE_WARNING.format(*(named[n] for n in _WRAPPERS))
    return next(iter(named.values()))


def _head_layout(btf_table: BTFTypeTable) -> _HeadLayout | None:
    """Resolve the lock word, ``head`` and ``notifier_call`` from BTF."""
    container = btf_named_container(btf_table, "atomic_notifier_head")
    head = btf_member_path_offset(btf_table, "atomic_notifier_head", "head")
    call = btf_member_path_offset(btf_table, "notifier_block", "notifier_call")
    if container is None or head is None or call is None:
        return None
    for path in _LOCK_WORD_PATHS:
        found = btf_member_path_type(btf_table, container, path)
        size = 0 if found is None else btf_table.resolve_type(found[1]).size
        if found is not None and size > 0:
            return _HeadLayout(found[0], size, head, call)
    return None


def _shape_refusal(
    candidate: int,
    layout: _HeadLayout,
    reads: ModuleReads,
    is_text: Callable[[int], bool] | None,
) -> str:
    """Why *candidate* is not an idle `atomic_notifier_head`, or ``""``."""
    lock = reads.raw(candidate + layout.lock_word, layout.lock_word_size)
    if lock is None or len(lock) != layout.lock_word_size or any(lock):
        return KEYBOARD_NOTIFIER_LIST_LOCKED_WARNING.format(candidate)
    first = reads.ptr(candidate + layout.head)
    if first is None:
        return KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING.format(candidate)
    if first == 0:
        return ""
    call = reads.ptr(first + layout.notifier_call)
    if not call or (is_text is not None and not is_text(call)):
        return KEYBOARD_NOTIFIER_LIST_BAD_HEAD_WARNING.format(candidate)
    return ""
