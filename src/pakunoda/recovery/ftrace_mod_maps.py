"""Recover `ftrace_mod_maps` from the two functions that walk it.

`ftrace_mod_maps` is a static ``LIST_HEAD`` in kernel/trace/ftrace.c (one
`struct ftrace_mod_map` per loaded module that has ftrace records), so with
``CONFIG_KALLSYMS_ALL=n`` it has no symbol. Volatility's ``pscallstack``
reads it to name module text. Two text functions only ever read it::

    ftrace_mod_address_lookup: list_for_each_entry_rcu(mod_map, &ftrace_mod_maps, list)
    ftrace_mod_get_kallsym:    list_for_each_entry_rcu(mod_map, &ftrace_mod_maps, list)

Each walk starts by loading ``head->next``, a pointer-width LOAD of the head.
The rule is the pointer-width LOAD target the two bodies share. Neither body
alone suffices: ``ftrace_mod_get_kallsym`` also walks
``ftrace_ops_trampoline_list`` (6.8 x86_64) or reads per-symbol words (6.1
arm64), and ``ftrace_free_mem``, the one body that also STOREs the head, both
loads and stores a one-byte ``__already_done`` flag too. Measured 6.8.12
x86_64 S2alln: ``ftrace_mod_address_lookup`` loads only ``…833f9ca0``, the
intersection is exactly that address, the System.map value. Measured 6.1.0-28
arm64 (runtime frame): the intersection is ``…98fd3c8``, GT ``…98bd3c8`` plus
the measured 0x40000 shift.

The survivor must be unique and head a closed `list_head` ring, walked by
`list_sentinels.walk_ring_tolerant`; the walk only corroborates the address
the code singled out. Every node past the head must be a `ftrace_mod_map`
whose ``mod`` is non-NULL: an entry exists only for a module. An empty list is
accepted -- a kernel with no traced module holds one. Neither function is
exported, so under ``CONFIG_KALLSYMS=n`` this refuses with the no-body reason.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_path_offsets
from pakunoda.recovery._reads import hex_list
from pakunoda.recovery.code_anchored import loads_of_width
from pakunoda.recovery.list_sentinels import walk_ring_tolerant
from pakunoda.recovery.swept_bodies import named_bodies

if TYPE_CHECKING:
    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.module_symbols import ModuleReads
    from pakunoda.recovery.swept_bodies import SweptBodies

logger = logging.getLogger(__name__)

#: The two read-only walkers of the list, each starting with ``head->next``.
_WALKERS = ("ftrace_mod_address_lookup", "ftrace_mod_get_kallsym")

#: Ceiling on the ring walk: one entry per loaded module, and a machine loads
#: hundreds at most. Still a bounded walk when the ring never closes.
_MAX_MOD_MAPS: int = 8192

#: Recorded when either walker could not be read.
FTRACE_MOD_MAPS_NO_BODY_WARNING = (
    "'ftrace_mod_maps' was not recovered: ftrace_mod_address_lookup or "
    "ftrace_mod_get_kallsym could not be read, so nothing names the ftrace "
    "module-map list head."
)

#: Recorded when BTF lacks the list or element layout.
FTRACE_MOD_MAPS_NO_BTF_WARNING = (
    "'ftrace_mod_maps' was not recovered: BTF does not describe "
    "'list_head.prev', 'ftrace_mod_map.list' and 'ftrace_mod_map.mod', so the "
    "candidate ring cannot be validated."
)

#: Recorded when the walkers do not share exactly one pointer-width load.
FTRACE_MOD_MAPS_AMBIGUOUS_WARNING = (
    "'ftrace_mod_maps' was withheld: ftrace_mod_address_lookup and "
    "ftrace_mod_get_kallsym share {} pointer-width loaded addresses ({}), and "
    "the list head is the one both walks start from."
)

#: Recorded when the candidate does not head a ring of module maps.
FTRACE_MOD_MAPS_NOT_A_RING_WARNING = (
    "'ftrace_mod_maps' was withheld: the candidate {:#x} does not head a closed "
    "list_head ring of ftrace_mod_map entries (next/prev unreadable, next->prev "
    "not the head, the walk by next does not return to it, or an entry's mod "
    "is NULL)."
)


def recover_ftrace_mod_maps(
    *,
    bodies: SweptBodies,
    reads: ModuleReads,
    btf_table: BTFTypeTable,
) -> tuple[int | None, str]:
    """Return `ftrace_mod_maps`' runtime VA, or None and the refusal."""
    walkers = named_bodies(bodies, _WALKERS)
    if len(walkers) != len(_WALKERS):
        return None, FTRACE_MOD_MAPS_NO_BODY_WARNING
    layout = _ModMapLayout.from_btf(btf_table)
    if layout is None:
        return None, FTRACE_MOD_MAPS_NO_BTF_WARNING
    heads = _shared_loads(walkers, width=layout.prev)
    if len(heads) != 1:
        listed = hex_list(heads) or "none"
        return None, FTRACE_MOD_MAPS_AMBIGUOUS_WARNING.format(len(heads), listed)
    if not _heads_mod_map_ring(heads[0], layout, reads):
        return None, FTRACE_MOD_MAPS_NOT_A_RING_WARNING.format(heads[0])
    logger.debug("ftrace_mod_maps=%#x", heads[0])
    return heads[0], ""


@dataclass(frozen=True)
class _ModMapLayout:
    """The BTF offsets the ring check needs.

    *prev* is ``offsetof(list_head, prev)``, which is also the pointer width;
    *entry_list* and *mod* are the ``ftrace_mod_map`` member offsets.
    """

    prev: int
    entry_list: int
    mod: int

    @classmethod
    def from_btf(cls, btf_table: BTFTypeTable) -> _ModMapLayout | None:
        """The layout, or None when BTF lacks any of the three members."""
        offsets = btf_member_path_offsets(
            btf_table,
            (("list_head", "prev"), ("ftrace_mod_map", "list"), ("ftrace_mod_map", "mod")),
        )
        return None if offsets is None else cls(*offsets)


def _shared_loads(walkers: list[DecodedFunction], *, width: int) -> tuple[int, ...]:
    """The *width*-byte LOAD targets every walker has, in the first walker's order.

    *width* is ``offsetof(list_head, prev)``: the pointer width, from BTF.
    """
    select = loads_of_width(width)
    first, *rest = (select(walker) for walker in walkers)
    return tuple(t for t in first if all(t in others for others in rest))


def _heads_mod_map_ring(head: int, layout: _ModMapLayout, reads: ModuleReads) -> bool:
    """Whether *head* heads a closed ring whose every entry names a module."""
    nxt = reads.ptr(head)
    prev = reads.ptr(head + layout.prev)
    if not nxt or not prev or reads.ptr(nxt + layout.prev) != head:
        return False
    nodes = walk_ring_tolerant(head, layout.prev, reads.ptr, max_nodes=_MAX_MOD_MAPS)
    if nodes is None:
        return False
    mod_from_node = layout.mod - layout.entry_list
    return all(reads.ptr(node + mod_from_node) for node in nodes if node != head)
