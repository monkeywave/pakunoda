"""Recover `prog_idr`, the `struct idr` of loaded eBPF programs, without its symbol.

`prog_idr` is a ``static DEFINE_IDR`` in kernel/bpf/syscall.c, so with
``CONFIG_KALLSYMS_ALL=n`` it has no symbol and Volatility's eBPF plugin cannot
start. Two independent routes find it.

*Shape.* ``struct idr { struct xarray idr_rt; unsigned int idr_base, idr_next; }``
with ``idr_rt = { spinlock_t xa_lock; gfp_t xa_flags; void *xa_head; }``. A
static idr is unlocked, has ``idr_base == 0``, and its ``xa_flags`` is
``ROOT_IS_IDR | XA_FLAGS_MARK(IDR_FREE)`` -- 4 plus one bit that tracks
``__GFP_BITS_SHIFT`` (measured ``0x8000004`` on 6.1, ``0x4000004`` on 6.8), so
any single bit in `_FREE_MARK_BITS` is accepted. ``xa_head`` is NULL, a tagged
node pointer, or a direct leaf.

*Closure.* The shape is shared by ``map_idr``, ``link_idr`` and ``btf_idr``.
What separates ``prog_idr`` is that every entry *P* at index *i* is a
``struct bpf_prog`` whose ``aux`` points back: ``P->aux->prog == P`` and
``P->aux->id == i``. ``xa_node.array == &idr`` is checked too, but it holds for
every populated xarray, so it validates and never discriminates.

The structural route scans the data window for shape, then closure, and wants
exactly one non-empty survivor. The code route reads ``bpf_prog_by_id`` and
``bpf_prog_get_curr_or_next`` (``KALLSYMS_ALL=n`` only: neither is exported)
and keeps the address operands that pass the shape test -- ``prog_idr_lock``,
a bare spinlock, fails it. Under ``KALLSYMS=n`` neither anchor has a name, so
the route falls back to the exported `PROG_IDR_EXPORT_ROOTS` and the bodies
they reach by direct calls: ``bpf_prog_put`` → ``__bpf_prog_put`` →
``bpf_prog_free_id`` → ``idr_remove(&prog_idr, id)``. Measured on the 6.1
nokallsyms, 6.1 kallsymsn and 6.8 S2n vmlinux images, with exact and 4096-byte
sweeps, that walk names exactly one shaped object, ``prog_idr``: the map
release that reaches ``map_idr`` runs from deferred work through an indirect
call, so it is not on a direct-call path. An empty IDR has no closure to test, and 6.1 holds
12--17 empty IDR-shaped slots, so only the code route may name an empty one;
without it the recovery declines rather than guesses. When both routes answer
they must agree.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_path_offsets, btf_named_container
from pakunoda.recovery._reads import hex_list
from pakunoda.recovery._scan import iter_window_chunks
from pakunoda.recovery.code_anchored import address_targets
from pakunoda.recovery.swept_bodies import named_bodies, reachable_bodies
from pakunoda.recovery.xarray import (
    XaNodeLayout,
    is_leaf_entry,
    is_node_entry,
    node_va,
    walk_xarray,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.module_symbols import ModuleReads
    from pakunoda.recovery.swept_bodies import SweptBodies

logger = logging.getLogger(__name__)

#: ``ROOT_IS_IDR`` (``__GFP_BITS_SHIFT``-independent, ``(__force gfp_t)4``).
_ROOT_IS_IDR = 4

#: Bits ``XA_FLAGS_MARK(IDR_FREE)`` may sit at. It is ``1 << __GFP_BITS_SHIFT``,
#: measured bit 27 (``0x8000004``) on 6.1 and bit 26 (``0x4000004``) on 6.8; the
#: range leaves room for the shift to move again. Data, not a branch.
_FREE_MARK_BITS = range(20, 32)

#: Every ``xa_flags`` value a static, never-locked IDR root may hold.
_IDR_FLAGS = frozenset(_ROOT_IS_IDR | (1 << bit) for bit in _FREE_MARK_BITS)

#: The `_IDR_FLAGS` values as 4-byte strings in either byte order, matched as
#: a lookahead so an unaligned hit never consumes an aligned one.
_FLAGS_PATTERN = re.compile(b"(?=" + b"|".join(
    re.escape(encoded) for v in sorted(_IDR_FLAGS)
    for encoded in (v.to_bytes(4, "little"), v.to_bytes(4, "big"))
) + b")")

#: The functions whose bodies name ``prog_idr`` (neither is exported).
PROG_IDR_CODE_ANCHORS = ("bpf_prog_by_id", "bpf_prog_get_curr_or_next")

#: Exported functions (``KALLSYMS=n`` keeps their names) whose direct-call
#: closure frees a program id from ``prog_idr`` (``bpf_prog_free_id``).
PROG_IDR_EXPORT_ROOTS = ("bpf_prog_put",)

#: How deep and how wide the walk from `PROG_IDR_EXPORT_ROOTS` may go; the
#: measured path is three calls deep and reaches 8-13 bodies.
_EXPORT_WALK_DEPTH = 3
_EXPORT_WALK_BUDGET = 32

#: More programs than any IDR walk is prepared to believe.
_MAX_PROGS = 1 << 16

#: How many candidate addresses an ambiguity refusal quotes.
_MAX_LISTED_CANDIDATES = 8

#: Recorded when BTF does not describe the structures the routes need.
PROG_IDR_NO_BTF_WARNING = (
    "'prog_idr' was not recovered: BTF does not describe struct idr "
    "(idr_rt.xa_lock/xa_flags/xa_head, idr_base), struct xa_node, "
    "bpf_prog.aux and bpf_prog_aux.prog/id."
)

#: Recorded when neither route finds an IDR-shaped object with eBPF closure.
PROG_IDR_NOT_FOUND_WARNING = (
    "'prog_idr' was not recovered: no IDR-shaped object in the scanned window "
    "holds bpf_progs whose aux points back at them, and no code route named one."
)

#: Recorded when the IDR is empty and no code route can say which one it is.
PROG_IDR_EMPTY_UNDECIDABLE_WARNING = (
    "'prog_idr' was withheld, not merely absent: {} IDR-shaped objects exist "
    "in the scanned window but none holds bpf_progs that point back at it "
    "(no eBPF program is loaded), so prog_idr cannot be told from "
    "map_idr/link_idr/btf_idr, and no code route (bpf_prog_by_id, "
    "bpf_prog_get_curr_or_next) was available."
)

#: Recorded when more than one populated IDR passes the closure.
PROG_IDR_AMBIGUOUS_WARNING = (
    "'prog_idr' was withheld, not merely absent: {} IDR-shaped objects ({}) "
    "hold bpf_progs that point back at them, and only one prog_idr exists."
)

#: Recorded when the code anchors name more than one IDR-shaped object.
PROG_IDR_CODE_AMBIGUOUS_WARNING = (
    "'prog_idr' was withheld, not merely absent: the code route "
    "(bpf_prog_by_id, bpf_prog_get_curr_or_next) names {} IDR-shaped "
    "objects ({})."
)

#: Recorded when the exported-root walk names more than one IDR-shaped object.
PROG_IDR_EXPORT_AMBIGUOUS_WARNING = (
    "'prog_idr' was withheld, not merely absent: the code route from the "
    "exported bpf_prog_put (and the bodies it calls) names {} IDR-shaped "
    "objects ({})."
)

#: Recorded when the structural and code routes name different objects.
PROG_IDR_DISAGREE_WARNING = (
    "'prog_idr' was withheld, not merely absent: the structural route found "
    "{:#x} but the code route names {:#x}."
)


@dataclass(frozen=True)
class _IdrLayout:
    """BTF byte offsets inside `struct idr`, `bpf_prog` and `bpf_prog_aux`."""

    node: XaNodeLayout
    size: int
    xa_lock: int
    xa_flags: int
    xa_head: int
    idr_base: int
    prog_aux: int
    aux_prog: int
    aux_id: int


@dataclass(frozen=True)
class _Routes:
    """What one route concluded: its unique answer (or None), or its refusal."""

    answer: int | None
    refusal: str


def recover_prog_idr(
    *,
    btf_table: BTFTypeTable,
    reads: ModuleReads,
    data_window: tuple[int, int] | None,
    bodies: SweptBodies | None,
) -> tuple[int | None, str]:
    """Return `prog_idr`'s runtime VA, or None and the refusal.

    *data_window* is ``(start, end)`` in runtime VAs, end exclusive (None
    skips the structural route); *bodies* supplies the code route (None skips
    it). Empty refusal on success.
    """
    layout = _idr_layout(btf_table)
    if layout is None:
        return None, PROG_IDR_NO_BTF_WARNING
    shaped = _shaped_candidates(layout, reads, data_window) if data_window else []
    structural = _structural(layout, reads, shaped)
    code = _code_route(layout, reads, bodies) if bodies is not None else None
    return _select(structural, code, len(shaped))


def _idr_layout(btf_table: BTFTypeTable) -> _IdrLayout | None:
    """Resolve every offset both routes need from BTF, or None if any is missing."""
    idr = btf_named_container(btf_table, "idr")
    node = XaNodeLayout.from_btf(btf_table)
    offsets = btf_member_path_offsets(btf_table, (
        ("idr", "idr_rt.xa_lock"), ("idr", "idr_rt.xa_flags"), ("idr", "idr_rt.xa_head"),
        ("idr", "idr_base"), ("bpf_prog", "aux"), ("bpf_prog_aux", "prog"),
        ("bpf_prog_aux", "id"),
    ))
    if idr is None or node is None or offsets is None:
        return None
    return _IdrLayout(node, idr.size, *offsets)


def _select(structural: _Routes, code: _Routes | None, n_shaped: int) -> tuple[int | None, str]:
    """Combine the routes: refusals win, answers must agree, empty needs code."""
    for route in (structural, code):
        if route is not None and route.refusal:
            return None, route.refusal
    found = structural.answer
    named = None if code is None else code.answer
    if found is not None and named is not None and found != named:
        return None, PROG_IDR_DISAGREE_WARNING.format(found, named)
    answer = found if found is not None else named
    if answer is not None:
        logger.debug("prog_idr=%#x", answer)
        return answer, ""
    if n_shaped and code is None:
        return None, PROG_IDR_EMPTY_UNDECIDABLE_WARNING.format(n_shaped)
    return None, PROG_IDR_NOT_FOUND_WARNING


def _structural(layout: _IdrLayout, reads: ModuleReads, shaped: list[int]) -> _Routes:
    """The unique shaped candidate with a non-empty closure, else a refusal."""
    closed = [va for va in shaped if _closure(layout, reads, va)]
    if len(closed) > 1:
        listed = hex_list(closed, _MAX_LISTED_CANDIDATES)
        return _Routes(None, PROG_IDR_AMBIGUOUS_WARNING.format(len(closed), listed))
    return _Routes(closed[0] if closed else None, "")


def _code_route(layout: _IdrLayout, reads: ModuleReads, bodies: SweptBodies) -> _Routes | None:
    """The unique shaped operand of the code anchors; None when none was readable.

    The non-exported anchors are read when the dump names them; otherwise
    the exported roots and the bodies they reach. A target whose IDR is
    populated must also close; an empty one is accepted on the code's word
    alone, which is why only this route may name an empty `prog_idr`.
    Several targets are narrowed by `_populated_if_unique` before the route
    calls them ambiguous.
    """
    decoded, ambiguous = _code_route_bodies(bodies)
    if not decoded:
        return None
    targets = sorted({va for d in decoded for va in address_targets(d)})
    named = _populated_if_unique(
        layout, reads, [va for va in targets if _code_candidate_ok(layout, reads, va)],
    )
    if len(named) > 1:
        return _Routes(None, ambiguous.format(len(named), hex_list(named, _MAX_LISTED_CANDIDATES)))
    return _Routes(named[0] if named else None, "")


def _populated_if_unique(layout: _IdrLayout, reads: ModuleReads, named: list[int]) -> list[int]:
    """*named* narrowed to its one populated target, when exactly one is populated.

    Every *named* target already passed `_code_candidate_ok`, so a populated
    one has closed: its entries are bpf_progs whose ``aux->id`` is their
    index, a positive identity no other IDR can show. The 5.4 export walk
    (`bpf_prog_put` -> ... -> ``btf_free_id``) also names the empty
    ``btf_idr``, and an empty IDR shows nothing, so it yields to the one that
    closes. Two empty targets, or two populated ones, stay *named* and are
    refused as ambiguous: nothing tells them apart.
    """
    if len(named) < 2:
        return named
    populated = [va for va in named if reads.ptr(va + layout.xa_head)]
    return populated if len(populated) == 1 else named


def _code_route_bodies(bodies: SweptBodies) -> tuple[list[DecodedFunction], str]:
    """The bodies the code route reads, with the refusal its ambiguity records.

    The anchors when the dump names any, with `PROG_IDR_CODE_AMBIGUOUS_WARNING`;
    otherwise `_export_bodies`, with `PROG_IDR_EXPORT_AMBIGUOUS_WARNING`.
    """
    anchors = _named_bodies(bodies, PROG_IDR_CODE_ANCHORS)
    if anchors:
        return anchors, PROG_IDR_CODE_AMBIGUOUS_WARNING
    return _export_bodies(bodies), PROG_IDR_EXPORT_AMBIGUOUS_WARNING


def _named_bodies(bodies: SweptBodies, names: tuple[str, ...]) -> list[DecodedFunction]:
    """The readable swept bodies of *names*, in order."""
    return named_bodies(bodies, names)


def _export_bodies(bodies: SweptBodies) -> list[DecodedFunction]:
    """`PROG_IDR_EXPORT_ROOTS` and every body they reach by direct calls."""
    roots = _named_bodies(bodies, PROG_IDR_EXPORT_ROOTS)
    if not roots:
        return []
    reached = reachable_bodies(
        bodies, roots, depth=_EXPORT_WALK_DEPTH, budget=_EXPORT_WALK_BUDGET,
    )
    return [*roots, *reached]


def _code_candidate_ok(layout: _IdrLayout, reads: ModuleReads, va: int) -> bool:
    """Shape holds, and the IDR is either empty or closes.

    `_has_shape` already requires a readable ``xa_head``, so no None test.
    """
    return _has_shape(layout, reads, va) and (
        reads.ptr(va + layout.xa_head) == 0 or _closure(layout, reads, va)
    )


def _has_shape(layout: _IdrLayout, reads: ModuleReads, va: int) -> bool:
    """Unlocked, IDR flags, zero base, and a head that is NULL, a node or a leaf."""
    head = reads.ptr(va + layout.xa_head)
    return (
        reads.u32(va + layout.xa_lock) == 0
        and reads.u32(va + layout.xa_flags) in _IDR_FLAGS
        and reads.u32(va + layout.idr_base) == 0
        and head is not None
        and (head == 0 or is_node_entry(head) or is_leaf_entry(head))
    )


def _closure(layout: _IdrLayout, reads: ModuleReads, va: int) -> bool:
    """Whether the IDR at *va* holds >= 1 entry and every entry is a bpf_prog of it."""
    head = reads.ptr(va + layout.xa_head)
    if not head or not _node_names_owner(layout, reads, va, head):
        return False
    entries = walk_xarray(head, reads=reads, layout=layout.node, max_entries=_MAX_PROGS)
    if not entries:
        return False
    return all(_is_prog_at(layout, reads, prog, index) for index, prog in entries)


def _node_names_owner(layout: _IdrLayout, reads: ModuleReads, va: int, head: int) -> bool:
    """Validation only: a root node's ``array`` must name the IDR it hangs off."""
    if not is_node_entry(head):
        return True
    return reads.ptr(node_va(head) + layout.node.array) == va


def _is_prog_at(layout: _IdrLayout, reads: ModuleReads, prog: int, index: int) -> bool:
    """``prog->aux->prog == prog`` and ``prog->aux->id == index``."""
    aux = reads.ptr(prog + layout.prog_aux)
    if not aux:
        return False
    return reads.ptr(aux + layout.aux_prog) == prog and reads.u32(aux + layout.aux_id) == index


def _shaped_candidates(
    layout: _IdrLayout, reads: ModuleReads, window: tuple[int, int],
) -> list[int]:
    """Every pointer-aligned address in *window* that passes the shape test, ascending."""
    found = {
        va for va in _flag_hits(layout, reads, window)
        if va >= window[0] and va % layout.node.stride == 0 and _has_shape(layout, reads, va)
    }
    return sorted(found)


def _flag_hits(layout: _IdrLayout, reads: ModuleReads, window: tuple[int, int]) -> Iterator[int]:
    """Candidate idr addresses whose ``xa_flags`` bytes match an IDR flags value.

    The bytes are searched in both byte orders, since `ModuleReads` hides
    which one the dump uses; `_has_shape` then re-reads through ``u32``. The
    pattern is a lookahead so an unaligned match never hides an aligned one.
    """
    for base, buf in iter_window_chunks(window, layout.size, reads.raw, 4):
        for match in _FLAGS_PATTERN.finditer(buf):
            if match.start() % 4 == 0:
                yield base + match.start() - layout.xa_flags

