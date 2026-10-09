"""Recover `mod_tree` (`struct mod_tree_root`) by its code and by its latch tree.

With ``CONFIG_MODULES_TREE_LOOKUP=y`` the kernel keeps every loaded module's
memory regions in a latch tree::

    struct mod_tree_root {
        struct latch_tree_root root;   /* seq; struct rb_root tree[2] */
        unsigned long addr_min;
        unsigned long addr_max;
    };

Two routes find it, and every offset either route uses comes from BTF.

The *code route* reads ``__module_address`` (a kallsyms text name under
``KALLSYMS_ALL=n``), or, under ``KALLSYMS=n`` where it is not exported, the
functions the exported ``symbol_put_addr`` calls, to depth two (6.8 calls it
directly, 6.1 through ``__module_text_address``). Its bounds check loads
``addr_min`` and ``addr_max``, so a pair of LOAD references exactly
``offsetof(addr_max) - offsetof(addr_min)`` apart names the object. On 6.8 the
same body also builds two tracepoint static-key addresses 0x20 apart into
``rdi``; those are immediates, not loads, and never pair. It works with no
module loaded, where the object holds the never-loaded fingerprint
``{addr_min = ~0UL, addr_max = 0}``.

The *structural route* (the owner's climb-to-root method, design note §5.1 and
§10) needs at least one loaded module. From a module's ``mtn.node.node[0]``
and ``node[1]`` it climbs ``__rb_parent_color & ~3`` to the root of each latch
copy and requires ``R1 == R0 + sizeof(struct rb_node)`` -- a smeared copy fails
that. It then looks, in the image data window only, for the one aligned slot
holding ``R0`` with ``R1`` one ``rb_root`` later (``tree[0]``, ``tree[1]``),
and validates the object: an even seqcount, ``[addr_min, addr_max]``
*containing* every module region (``addr_max`` is a high-water mark, never an
exact end), and an in-order walk of ``tree[0]`` whose every node's
``mtn.mod`` is one of the seed modules.

With modules loaded the structural route is primary and the code route, when
it answers too, must agree. With none, the code route alone answers.
``MODULES_TREE_LOOKUP=n`` leaves no latch tree, and is refused: the
bounds-bracketing search for that layout is deferred.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.data_refs import DataRefKind
from pakunoda.init_task import (
    btf_member_offset,
    btf_member_path_offset,
    btf_member_path_offsets,
    btf_member_path_type,
    btf_named_container,
)
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.recovery._reads import hex_list
from pakunoda.recovery._scan import iter_window_chunks
from pakunoda.recovery.code_anchored import targets_of_kind
from pakunoda.recovery.rbtree import rb_node_offsets, walk_rbtree
from pakunoda.recovery.swept_bodies import reachable_bodies

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.module_symbols import ModuleRegion, WordReads
    from pakunoda.recovery.swept_bodies import SweptBodies

logger = logging.getLogger(__name__)

#: The text symbol whose bounds check reads `mod_tree` (``KALLSYMS_ALL=n``).
MODULE_ADDRESS_FUNCTION = "__module_address"

#: The exported caller the code route starts from under ``KALLSYMS=n``.
EXPORTED_MODULE_ADDRESS_CALLER = "symbol_put_addr"

#: How many calls deep the route follows from the exported caller.
_CALLEE_DEPTH = 2

#: How many bodies the callee walk decodes at most.
_MAX_BODIES = 32

#: How many parent links a climb to the root follows before giving up.
_MAX_CLIMB = 64

#: How many nodes the closure walk of ``tree[0]`` is prepared to believe.
_MAX_TREE_NODES = 1 << 16

#: An rb root's ``__rb_parent_color``: no parent, coloured black.
_BLACK_ROOT = 1

#: The two low bits of ``__rb_parent_color`` carry the colour, not the parent.
_COLOUR_MASK = 3

#: How many candidate addresses an ambiguity refusal quotes.
_MAX_LISTED = 8

#: Seqcount member paths inside `mod_tree_root`, newest layout first
#: (``seqcount_latch_t`` wraps a ``seqcount_t`` since 5.10).
_SEQUENCE_PATHS = ("root.seq.seqcount.sequence", "root.seq.sequence", "root.seq")

#: ``(struct, member)`` pairs linking a module to its rb nodes: the colour
#: word, ``mtn.mod``, ``mtn.node`` and ``latch_tree_node.node[0]``.
_NODE_LINK_PATHS = (
    ("rb_node", "__rb_parent_color"), ("mod_tree_node", "mod"),
    ("mod_tree_node", "node"), ("latch_tree_node", "node"),
)

#: Recorded when BTF has no latch tree to find (``MODULES_TREE_LOOKUP=n``).
MOD_TREE_NO_LATCH_TREE_WARNING = (
    "'mod_tree' was not recovered: BTF does not describe 'struct mod_tree_root' "
    "with a latch-tree 'root' (seq, tree[2]) and addr_min/addr_max, so this "
    "kernel was built without CONFIG_MODULES_TREE_LOOKUP or its layout is "
    "unknown; the bounds-only layout is not searched."
)

#: Recorded when no body the code route can read was found.
MOD_TREE_NO_BODIES_WARNING = (
    "'mod_tree' code route did not answer: neither '__module_address' nor the "
    "exported 'symbol_put_addr' (and its callees) could be decoded."
)

#: Recorded when no load pair survives validation.
MOD_TREE_CODE_NOT_FOUND_WARNING = (
    "'mod_tree' code route did not answer: no pair of loads in the decoded "
    "module-address bodies is addr_min/addr_max apart and names a readable "
    "mod_tree_root with plausible bounds and tree pointers."
)

#: Recorded when more than one validated code-route candidate survives.
MOD_TREE_CODE_AMBIGUOUS_WARNING = (
    "'mod_tree' was withheld, not merely absent: the code route found {} "
    "validated mod_tree_root candidates ({}), and only one exists."
)

#: Recorded when BTF does not locate the module's tree nodes.
MOD_TREE_NO_NODE_BTF_WARNING = (
    "'mod_tree' structural route did not answer: BTF does not describe "
    "struct module's mtn (mem[].mtn or core_layout.mtn), mod_tree_node, "
    "latch_tree_node and rb_node well enough to climb the tree."
)

#: Recorded when no seed climbs to a consistent pair of latch roots.
MOD_TREE_NO_ROOT_WARNING = (
    "'mod_tree' structural route did not answer: no loaded module's tree node "
    "climbs to a black root in both latch copies with R1 == R0 + "
    "sizeof(struct rb_node)."
)

#: Recorded when there is no image data window to search for the slot.
MOD_TREE_NO_DATA_WINDOW_WARNING = (
    "'mod_tree' structural route did not answer: no image data window was "
    "given to search for the tree[0]/tree[1] slot."
)

#: Recorded when the data window holds no slot naming both roots.
MOD_TREE_SLOT_NOT_FOUND_WARNING = (
    "'mod_tree' structural route did not answer: no aligned slot in the image "
    "data window holds the latch roots {:#x} and {:#x} one rb_root apart."
)

#: Recorded when more than one slot names both roots.
MOD_TREE_SLOT_AMBIGUOUS_WARNING = (
    "'mod_tree' was withheld, not merely absent: {} slots in the image data "
    "window hold both latch roots ({}), and only one mod_tree exists."
)

#: Recorded when the located object fails a validator.
MOD_TREE_INVALID_WARNING = (
    "'mod_tree' was withheld, not merely absent: the candidate at {:#x} fails "
    "validation ({})."
)

#: Recorded when the two routes name different objects.
MOD_TREE_ROUTES_DISAGREE_WARNING = (
    "'mod_tree' was withheld, not merely absent: the structural route names "
    "{:#x} and the code route names {:#x}."
)


@dataclass(frozen=True)
class _RootLayout:
    """Byte offsets inside `struct mod_tree_root`, plus the widths they need."""

    word: int
    sequence: int
    tree: int
    rb_root_size: int
    addr_min: int
    addr_max: int

    @property
    def all_ones(self) -> int:
        """``~0UL`` at the kernel's word width (addr_min before any load)."""
        return (1 << (8 * self.word)) - 1


@dataclass(frozen=True)
class _NodeLayout:
    """Where a module's tree nodes live and how an `rb_node` is laid out."""

    mtn_offsets: tuple[int, ...]
    mtn_mod: int
    mtn_node0: int
    rb_node_size: int
    parent_color: int
    left: int
    right: int


@dataclass(frozen=True)
class _Roots:
    """The two latch roots one seed climbed to."""

    r0: int
    r1: int


def recover_mod_tree(
    *,
    btf_table: BTFTypeTable,
    reads: WordReads,
    bodies: SweptBodies | None,
    modules: Sequence[ModuleRegion] | None,
    data_window: tuple[int, int] | None,
    module_range: tuple[int, int] | None,
) -> tuple[int | None, str]:
    """Return `mod_tree`'s runtime VA, or None and the refusal.

    *modules* seeds the structural route (primary when non-empty);
    *bodies* feeds the code route. *data_window* is the image data range
    ``(start, end)``, end exclusive, and *module_range* the module VA
    window; both are runtime VAs and either may be None.
    """
    layout = _root_layout(btf_table)
    if layout is None:
        return None, MOD_TREE_NO_LATCH_TREE_WARNING
    code_va, code_reason = _code_route(layout, reads, bodies, module_range)
    if not modules:
        return code_va, code_reason
    structural_va, reason = _structural_route(
        btf_table, layout, reads, modules, data_window, module_range,
    )
    if structural_va is None:
        return _code_fallback(btf_table, layout, reads, modules, module_range, code_va, reason)
    if code_va is not None and code_va != structural_va:
        return None, MOD_TREE_ROUTES_DISAGREE_WARNING.format(structural_va, code_va)
    logger.debug("mod_tree=%#x (structural, code %s)", structural_va, code_va)
    return structural_va, ""


def _code_fallback(
    btf_table: BTFTypeTable,
    layout: _RootLayout,
    reads: WordReads,
    modules: Sequence[ModuleRegion],
    module_range: tuple[int, int] | None,
    code_va: int | None,
    structural_reason: str,
) -> tuple[int | None, str]:
    """Accept the code route's answer only if it passes the structural validators."""
    nodes = _node_layout(btf_table)
    if code_va is None or nodes is None:
        return None, structural_reason
    failure = _validate(layout, nodes, reads, code_va, modules, module_range)
    if failure:
        return None, MOD_TREE_INVALID_WARNING.format(code_va, failure)
    return code_va, ""


# --- BTF layout ----------------------------------------------------------------


def _root_layout(btf_table: BTFTypeTable) -> _RootLayout | None:
    """Every `mod_tree_root` offset the routes need, or None (no latch tree)."""
    root = btf_named_container(btf_table, "mod_tree_root")
    if root is None:
        return None
    tree = btf_member_path_type(btf_table, root, "root.tree")
    addr_min = btf_member_path_type(btf_table, root, "addr_min")
    addr_max = btf_member_offset(btf_table, "mod_tree_root", "addr_max")
    sequence = _first_offset(btf_table, "mod_tree_root", _SEQUENCE_PATHS)
    if tree is None or addr_min is None or addr_max is None or sequence is None:
        return None
    stride = _array_stride(btf_table, tree[1])
    word = btf_table.resolve_type(addr_min[1]).size
    if not stride or not word:
        return None
    return _RootLayout(word, sequence, tree[0], stride, addr_min[0], addr_max)


def _first_offset(btf_table: BTFTypeTable, struct_name: str, paths: Sequence[str]) -> int | None:
    """The offset of the first of *paths* BTF resolves, or None."""
    for path in paths:
        offset = btf_member_path_offset(btf_table, struct_name, path)
        if offset is not None:
            return offset
    return None


def _array_stride(btf_table: BTFTypeTable, type_id: int) -> int:
    """Element size of the array *type_id* resolves to, or 0 if it is not one."""
    array = btf_table.resolve_type(type_id)
    if array.kind != BTFKind.ARRAY:
        return 0
    return btf_table.resolve_type(array.elem_type).size


def _node_layout(btf_table: BTFTypeTable) -> _NodeLayout | None:
    """Where `struct module` keeps its tree nodes and how they link, or None."""
    rb = rb_node_offsets(btf_table)
    rb_node = btf_named_container(btf_table, "rb_node")
    links = btf_member_path_offsets(btf_table, _NODE_LINK_PATHS)
    mtns = _mtn_offsets(btf_table)
    if rb is None or rb_node is None or links is None or not mtns:
        return None
    parent_color, mtn_mod, node, latch = links
    return _NodeLayout(
        mtns, mtn_mod, node + latch, rb_node.size, parent_color, rb.left, rb.right,
    )


def _mtn_offsets(btf_table: BTFTypeTable) -> tuple[int, ...]:
    """Offsets of every `mod_tree_node` inside `struct module` (6.4+ or older)."""
    module = btf_named_container(btf_table, "module")
    mem = None if module is None else btf_member_path_type(btf_table, module, "mem")
    if mem is not None:
        return _mem_array_mtns(btf_table, mem)
    legacy = (
        btf_member_path_offset(btf_table, "module", f"{layout}.mtn")
        for layout in ("core_layout", "init_layout")
    )
    return tuple(offset for offset in legacy if offset is not None)


def _mem_array_mtns(btf_table: BTFTypeTable, mem: tuple[int, int]) -> tuple[int, ...]:
    """The ``mem[i].mtn`` offsets of a 6.4+ `struct module`."""
    array = btf_table.resolve_type(mem[1])
    stride = _array_stride(btf_table, mem[1])
    inner = btf_member_offset(btf_table, "module_memory", "mtn")
    if not stride or inner is None:
        return ()
    return tuple(mem[0] + i * stride + inner for i in range(array.nelems))


# --- validation ----------------------------------------------------------------


def _plausible_root(
    layout: _RootLayout, reads: WordReads, va: int, module_range: tuple[int, int] | None,
) -> bool:
    """True when *va* reads as a mod_tree_root: bounds, tree pointers, seqcount."""
    if reads.u32(va + layout.sequence) is None:
        return False
    trees = [reads.ptr(va + layout.tree + i * layout.rb_root_size) for i in range(2)]
    if any(t is None or (t and not _inside(t, module_range)) for t in trees):
        return False
    if _never_loaded(layout, reads, va):
        return True
    return _plausible_bounds(reads.ptr(va + layout.addr_min),
                             reads.ptr(va + layout.addr_max), module_range)


def _never_loaded(layout: _RootLayout, reads: WordReads, va: int) -> bool:
    """True when *va* holds the fingerprint ``{addr_min = ~0UL, addr_max = 0}``.

    Read through `reads.word`, not `reads.ptr`: ``~0UL`` is not a kernel
    pointer, and a pointer read may (rightly) refuse it as one.
    """
    return (reads.word(va + layout.addr_min) == layout.all_ones
            and reads.word(va + layout.addr_max) == 0)


def _plausible_bounds(
    low: int | None, high: int | None, module_range: tuple[int, int] | None,
) -> bool:
    """Ordered bounds inside the module window."""
    if low is None or high is None:
        return False
    return low <= high and _inside(low, module_range) and _inside(high, module_range)


def _inside(va: int, window: tuple[int, int] | None) -> bool:
    """True when *va* lies in *window* (inclusive end), or no window is given."""
    return window is None or window[0] <= va <= window[1]


def _validate(
    layout: _RootLayout,
    nodes: _NodeLayout,
    reads: WordReads,
    va: int,
    modules: Sequence[ModuleRegion],
    module_range: tuple[int, int] | None,
) -> str:
    """The first validator *va* fails, as a short phrase, or "" when it passes."""
    sequence = reads.u32(va + layout.sequence)
    if sequence is None or sequence % 2:
        return f"seqcount {sequence} is not even"
    if not _plausible_root(layout, reads, va, module_range):
        return "bounds or tree pointers implausible"
    if not _contains_modules(layout, reads, va, modules):
        return "addr_min/addr_max do not contain every module region"
    return _closure_failure(layout, nodes, reads, va, modules)


def _contains_modules(
    layout: _RootLayout, reads: WordReads, va: int, modules: Sequence[ModuleRegion],
) -> bool:
    """True when ``[addr_min, addr_max]`` contains every non-empty module region."""
    regions = [(base, base + size) for m in modules for base, size in m.regions if size > 0]
    low, high = reads.ptr(va + layout.addr_min), reads.ptr(va + layout.addr_max)
    if not regions or low is None or high is None:
        return False
    return low <= min(r[0] for r in regions) and high >= max(r[1] for r in regions)


def _closure_failure(
    layout: _RootLayout,
    nodes: _NodeLayout,
    reads: WordReads,
    va: int,
    modules: Sequence[ModuleRegion],
) -> str:
    """"" when tree[0] walks finitely and every node's mtn.mod is a seed module."""
    walked = walk_rbtree(
        reads.ptr(va + layout.tree), read_ptr_at=reads.ptr,
        left_off=nodes.left, right_off=nodes.right, max_nodes=_MAX_TREE_NODES,
    )
    if walked is None:
        return "tree[0] is not a finite tree"
    seeds = {m.module_va for m in modules}
    owners = [reads.ptr(node - nodes.mtn_node0 + nodes.mtn_mod) for node in walked]
    if any(owner not in seeds for owner in owners):
        return "a tree node's mtn.mod is not a loaded module"
    if len(walked) < len(modules):
        return f"{len(walked)} tree nodes for {len(modules)} modules"
    return ""


# --- code route ----------------------------------------------------------------


def _code_route(
    layout: _RootLayout,
    reads: WordReads,
    bodies: SweptBodies | None,
    module_range: tuple[int, int] | None,
) -> tuple[int | None, str]:
    """The one validated load-pair candidate across the module-address bodies."""
    decoded = () if bodies is None else _module_address_bodies(bodies)
    if not decoded:
        return None, MOD_TREE_NO_BODIES_WARNING
    candidates = {va for body in decoded for va in _pair_candidates(body, layout)}
    valid = sorted(va for va in candidates if _plausible_root(layout, reads, va, module_range))
    if not valid:
        return None, MOD_TREE_CODE_NOT_FOUND_WARNING
    if len(valid) > 1:
        listed = hex_list(valid, _MAX_LISTED)
        return None, MOD_TREE_CODE_AMBIGUOUS_WARNING.format(len(valid), listed)
    return valid[0], ""


def _module_address_bodies(bodies: SweptBodies) -> tuple[DecodedFunction, ...]:
    """``__module_address`` itself, else ``symbol_put_addr`` and its callees to depth 2."""
    direct = bodies.by_name(MODULE_ADDRESS_FUNCTION)
    if direct is not None:
        return (direct,)
    exported = bodies.by_name(EXPORTED_MODULE_ADDRESS_CALLER)
    if exported is None:
        return ()
    callees = reachable_bodies(bodies, (exported,), depth=_CALLEE_DEPTH, budget=_MAX_BODIES)
    return (exported, *callees)


def _pair_candidates(body: DecodedFunction, layout: _RootLayout) -> Iterator[int]:
    """Yield ``a - off(addr_min)`` for every load pair exactly addr_min/addr_max apart."""
    loads = targets_of_kind(body, DataRefKind.LOAD)
    delta = layout.addr_max - layout.addr_min
    for low in loads:
        if low + delta in loads:
            yield low - layout.addr_min


# --- structural route ----------------------------------------------------------


def _structural_route(
    btf_table: BTFTypeTable,
    layout: _RootLayout,
    reads: WordReads,
    modules: Sequence[ModuleRegion],
    data_window: tuple[int, int] | None,
    module_range: tuple[int, int] | None,
) -> tuple[int | None, str]:
    """Climb to the latch roots, find their one slot, validate the object."""
    nodes = _node_layout(btf_table)
    if nodes is None:
        return None, MOD_TREE_NO_NODE_BTF_WARNING
    roots = _first_roots(nodes, reads, modules)
    if roots is None:
        return None, MOD_TREE_NO_ROOT_WARNING
    if data_window is None:
        return None, MOD_TREE_NO_DATA_WINDOW_WARNING
    va, reason = _unique_slot(layout, reads, data_window, roots)
    if va is None:
        return None, reason
    failure = _validate(layout, nodes, reads, va, modules, module_range)
    return (None, MOD_TREE_INVALID_WARNING.format(va, failure)) if failure else (va, "")


def _first_roots(
    nodes: _NodeLayout, reads: WordReads, modules: Sequence[ModuleRegion],
) -> _Roots | None:
    """The latch roots of the first seed node whose two climbs agree."""
    for module in modules:
        for mtn in nodes.mtn_offsets:
            node0 = module.module_va + mtn + nodes.mtn_node0
            if not reads.ptr(node0 + nodes.parent_color):
                continue  # an unused (zeroed) mtn is in no tree
            roots = _climb_both(nodes, reads, node0)
            if roots is not None:
                return roots
    return None


def _climb_both(nodes: _NodeLayout, reads: WordReads, node0: int) -> _Roots | None:
    """Both latch copies' roots from one node, if ``R1 == R0 + sizeof(rb_node)``."""
    r0 = _climb(nodes, reads, node0)
    r1 = _climb(nodes, reads, node0 + nodes.rb_node_size)
    if r0 is None or r1 is None or r1 != r0 + nodes.rb_node_size:
        return None
    return _Roots(r0, r1)


def _climb(nodes: _NodeLayout, reads: WordReads, node: int) -> int | None:
    """Follow parent links to a black, parentless root; None on a cycle or bad read."""
    seen: set[int] = set()
    for _ in range(_MAX_CLIMB):
        parent_color = reads.ptr(node + nodes.parent_color)
        if parent_color is None or node in seen:
            return None
        seen.add(node)
        parent = parent_color & ~_COLOUR_MASK
        if not parent:
            return node if parent_color == _BLACK_ROOT else None
        node = parent
    return None


def _unique_slot(
    layout: _RootLayout, reads: WordReads, window: tuple[int, int], roots: _Roots,
) -> tuple[int | None, str]:
    """`mod_tree` from the one data-window slot holding tree[0] == R0, tree[1] == R1."""
    hits = sorted(_slot_hits(reads, window, roots, layout))
    if not hits:
        return None, MOD_TREE_SLOT_NOT_FOUND_WARNING.format(roots.r0, roots.r1)
    if len(hits) > 1:
        return None, MOD_TREE_SLOT_AMBIGUOUS_WARNING.format(len(hits), hex_list(hits, _MAX_LISTED))
    return hits[0] - layout.tree, ""


def _slot_hits(
    reads: WordReads, window: tuple[int, int], roots: _Roots, layout: _RootLayout,
) -> set[int]:
    """Aligned addresses in *window* where R0 sits with R1 one rb_root later.

    R0's bytes are searched in both byte orders, so the scan needs none, and
    each hit is then confirmed through `reads.ptr`, which knows the real one.
    """
    word = layout.word
    needles = {roots.r0.to_bytes(word, "little"), roots.r0.to_bytes(word, "big")}
    hits: set[int] = set()
    for base, buf in iter_window_chunks(window, word - 1, reads.raw, word):
        for offset in (o for needle in needles for o in _find_all(buf, needle)):
            slot = base + offset
            if slot % word == 0 and _is_slot(reads, slot, roots, layout.rb_root_size):
                hits.add(slot)
    return hits


def _is_slot(reads: WordReads, slot: int, roots: _Roots, stride: int) -> bool:
    """True when *slot* holds R0 and the next rb_root holds R1."""
    return reads.ptr(slot) == roots.r0 and reads.ptr(slot + stride) == roots.r1


def _find_all(buf: bytes, needle: bytes) -> Iterator[int]:
    """Every offset of *needle* in *buf*, overlapping matches included."""
    offset = buf.find(needle)
    while offset >= 0:
        yield offset
        offset = buf.find(needle, offset + 1)
