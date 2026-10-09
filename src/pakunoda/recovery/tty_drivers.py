"""Recover `tty_drivers` from the exported function that adds to it.

`tty_drivers` is a ``LIST_HEAD`` in drivers/tty/tty_io.c, so with
``CONFIG_KALLSYMS_ALL=n`` it has no symbol. ``tty_register_driver`` is
exported, so it is readable even under ``CONFIG_KALLSYMS=n``, and it ends in::

    mutex_lock(&tty_mutex);
    list_add(&driver->tty_drivers, &tty_drivers);
    mutex_unlock(&tty_mutex);

`list_add` reads ``head->next`` and writes it back, so the head is the one
address the body both LOADs and STOREs. That is the rule. The tempting
alternative -- the reference ``tty_register_driver`` shares with
``tty_unregister_driver`` -- is a trap: the shared reference is `tty_mutex`
(passed as argument 0 to ``mutex_lock``), and ``tty_unregister_driver`` uses
`list_del`, which never names the head. Measured: 6.8 tty_drivers
``…8350dcc0`` beside tty_mutex ``…8350dca0``; 6.1 ``…82dca5e0`` beside
``…82dca5c0``. As a decoy filter, any address the body passes as argument 0
(the mutex) is dropped before the uniqueness test.

The survivor must be unique, and must head a closed `list_head` ring:
``next(head).prev == head`` and a bounded walk by `next` returns to the head.
The ring is walked by `list_sentinels.walk_ring_tolerant`, whose uniqueness
argument for this ring is the code route itself: the walk only corroborates
an address the code already singled out, it never chooses among nodes. An
empty list (``next == prev == head``) is accepted -- it is what a kernel with
no registered tty driver holds.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_path_offset
from pakunoda.recovery._reads import hex_list
from pakunoda.recovery.code_anchored import argument_targets, loaded_and_stored
from pakunoda.recovery.list_sentinels import walk_ring_tolerant

if TYPE_CHECKING:
    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.module_symbols import ModuleReads
    from pakunoda.recovery.swept_bodies import SweptBodies

logger = logging.getLogger(__name__)

#: The exported function whose `list_add` names the head.
_REGISTER = "tty_register_driver"

#: Ceiling on the ring walk. A machine registers tens of tty drivers; 4096
#: is far past that and still a bounded walk when the ring never closes.
_MAX_TTY_DRIVERS: int = 4096

#: Recorded when tty_register_driver could not be read.
TTY_DRIVERS_NO_BODY_WARNING = (
    "'tty_drivers' was not recovered: tty_register_driver could not be read, "
    "so nothing names the tty driver list head."
)

#: Recorded when BTF does not describe `list_head.prev`.
TTY_DRIVERS_NO_BTF_WARNING = (
    "'tty_drivers' was not recovered: BTF does not describe 'list_head.prev', "
    "so the candidate ring cannot be validated."
)

#: Recorded when the number of read-and-written addresses is not one.
TTY_DRIVERS_AMBIGUOUS_WARNING = (
    "'tty_drivers' was withheld: tty_register_driver both loads and stores "
    "{} addresses other than its mutex argument ({}), and list_add touches "
    "exactly one list head that way."
)

#: Recorded when the candidate does not head a closed list_head ring.
TTY_DRIVERS_NOT_A_RING_WARNING = (
    "'tty_drivers' was withheld: the candidate {:#x} does not head a closed "
    "list_head ring (next/prev unreadable, next->prev not the head, or the "
    "walk by next does not return to it)."
)


def recover_tty_drivers(
    *,
    bodies: SweptBodies,
    reads: ModuleReads,
    btf_table: BTFTypeTable,
) -> tuple[int | None, str]:
    """Return `tty_drivers`' runtime VA, or None and the refusal."""
    body = bodies.by_name(_REGISTER)
    if body is None:
        return None, TTY_DRIVERS_NO_BODY_WARNING
    prev_off = btf_member_path_offset(btf_table, "list_head", "prev")
    if prev_off is None:
        return None, TTY_DRIVERS_NO_BTF_WARNING
    decoys = set(argument_targets(body, bodies.arg_registers, 0))
    heads = [t for t in _read_and_written(body) if t not in decoys]
    if len(heads) != 1:
        listed = hex_list(heads) or "none"
        return None, TTY_DRIVERS_AMBIGUOUS_WARNING.format(len(heads), listed)
    if not _heads_ring(heads[0], prev_off, reads):
        return None, TTY_DRIVERS_NOT_A_RING_WARNING.format(heads[0])
    logger.debug("tty_drivers=%#x", heads[0])
    return heads[0], ""


def _read_and_written(body: DecodedFunction) -> tuple[int, ...]:
    """Distinct targets *body* refers to with both a LOAD and a STORE, in order."""
    both = loaded_and_stored(body)
    return tuple(dict.fromkeys(r.target for r in body.refs if r.target in both))


def _heads_ring(head: int, prev_off: int, reads: ModuleReads) -> bool:
    """Whether *head* is the head of a closed, walkable list_head ring."""
    nxt = reads.ptr(head)
    prev = reads.ptr(head + prev_off)
    if not nxt or not prev or reads.ptr(nxt + prev_off) != head:
        return False
    return walk_ring_tolerant(head, prev_off, reads.ptr, max_nodes=_MAX_TTY_DRIVERS) is not None
