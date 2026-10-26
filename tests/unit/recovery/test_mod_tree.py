"""Tests for recovering ``mod_tree`` by its code route and its latch-tree climb.

The BTF fixture mirrors a 6.8 x86_64 layout -- ``mod_tree_root`` wrapping a
``latch_tree_root`` (``seqcount_latch_t`` + ``rb_root tree[2]``), and
``struct module`` holding ``mem[]`` of ``module_memory`` each with an ``mtn``
-- plus the pre-6.4 ``core_layout``/``init_layout`` variant and the
``MODULES_TREE_LOOKUP=n`` bounds-only root. Every offset the recovery uses
must come through BTF; the constants below only place the synthetic bytes.

Memory is a few little-endian segments: the image data window holding
``mod_tree``, an image-like window outside it, and module space holding four
``struct module`` objects whose ``mem[0].mtn`` nodes form a four-node latch
tree, both copies linked.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from pakunoda.arch.data_refs import DataReference, DataRefKind
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.mod_tree import (
    MOD_TREE_CODE_AMBIGUOUS_WARNING,
    MOD_TREE_CODE_NOT_FOUND_WARNING,
    MOD_TREE_NO_BODIES_WARNING,
    MOD_TREE_NO_DATA_WINDOW_WARNING,
    MOD_TREE_NO_LATCH_TREE_WARNING,
    MOD_TREE_NO_NODE_BTF_WARNING,
    MOD_TREE_NO_ROOT_WARNING,
    MOD_TREE_ROUTES_DISAGREE_WARNING,
    recover_mod_tree,
)
from pakunoda.recovery.module_symbols import ModuleRegion
from tests.unit.recovery.synthetic_swept import FakeReads, FakeSweptBodies, body, ref

_DATA = 0xFFFF_FFFF_8300_0000
_DATA_LEN = 0x20000
_IMAGE_OTHER = 0xFFFF_FFFF_8200_0000  # image-like window, outside the data window
_MODS = 0xFFFF_FFFF_C000_0000
_MODULE_RANGE = (0xFFFF_FFFF_C000_0000, 0xFFFF_FFFF_FF00_0000)
_DATA_WINDOW = (_DATA, _DATA + _DATA_LEN)

_MT = _DATA + 0x7980  # the real mod_tree
_ALT = _DATA + 0x9000  # a second, empty-fingerprint mod_tree_root shape
_ALL_ONES = (1 << 64) - 1

#: Fixture layout (what BTF below says), used only to place bytes.
_TREE, _ADDR_MIN, _ADDR_MAX = 8, 24, 32
_RB_NODE = 24
_MEM, _MEM_STRIDE, _MTN_IN_MEM = 64, 72, 16
_CORE_LAYOUT = 64
_NODE_IN_MTN = 8

_REGION_BASE = 0xFFFF_FFFF_C010_0000
_REGION_SIZE = 0x5000
_ADDR_MAX_HWM = 0xFFFF_FFFF_C014_0000  # high-water mark above the last region end

#: Tree over modules 0..3: (parent index or None, black?) -- root 1, 1.left 0,
#: 1.right 2, 2.right 3 (red).
_SHAPE = {0: (1, True), 1: (None, True), 2: (1, True), 3: (2, False)}
_CHILDREN = {1: (0, 2), 2: (None, 3), 0: (None, None), 3: (None, None)}


# --- BTF -----------------------------------------------------------------------


def _m(name: str, type_id: int, byte_offset: int) -> BTFMember:
    return BTFMember(name=name, type_id=type_id, bit_offset=byte_offset * 8)


def _s(type_id: int, name: str, size: int, members: list[BTFMember]) -> BTFType:
    return BTFType(id=type_id, kind=BTFKind.STRUCT, name=name, size=size, members=members)


def _array(type_id: int, elem: int, count: int) -> BTFType:
    return BTFType(
        id=type_id, kind=BTFKind.ARRAY, name="", elem_type=elem, index_type=2, nelems=count
    )


def _btf(*, legacy: bool = False, lookup: bool = True, mtn: bool = True) -> BTFTypeTable:
    """6.8-shaped (or pre-6.4 / LOOKUP=n) mod_tree_root and module types."""
    tree_root = (
        [_m("root", 10, 0), _m("addr_min", 1, 24), _m("addr_max", 1, 32)]
        if lookup
        else [_m("addr_min", 1, 0), _m("addr_max", 1, 8)]
    )
    mem_type = "module_layout" if legacy else "module_memory"
    mem_members = [_m("base", 0, 0), _m("size", 2, 8)] + ([_m("mtn", 14, 16)] if mtn else [])
    module = (
        [_m("state", 2, 0), _m("core_layout", 15, 64), _m("init_layout", 15, 136)]
        if legacy
        else [_m("state", 2, 0), _m("mem", 16, 64)]
    )
    return BTFTypeTable(
        [
            BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
            BTFType(id=1, kind=BTFKind.INT, name="long unsigned int", size=8),
            BTFType(id=2, kind=BTFKind.INT, name="unsigned int", size=4),
            _s(
                3,
                "rb_node",
                24,
                [_m("__rb_parent_color", 1, 0), _m("rb_right", 0, 8), _m("rb_left", 0, 16)],
            ),
            _s(4, "rb_root", 8, [_m("rb_node", 0, 0)]),
            _s(5, "seqcount", 4, [_m("sequence", 2, 0)]),
            BTFType(id=6, kind=BTFKind.TYPEDEF, name="seqcount_t", type_id=5),
            _s(7, "seqcount_latch", 4, [_m("seqcount", 6, 0)]),
            BTFType(id=8, kind=BTFKind.TYPEDEF, name="seqcount_latch_t", type_id=7),
            _array(9, 4, 2),
            _s(10, "latch_tree_root", 24, [_m("seq", 8, 0), _m("tree", 9, 8)]),
            _s(11, "mod_tree_root", 40 if lookup else 16, tree_root),
            _array(12, 3, 2),
            _s(13, "latch_tree_node", 48, [_m("node", 12, 0)]),
            _s(14, "mod_tree_node", 56, [_m("mod", 0, 0), _m("node", 13, 8)]),
            _s(15, mem_type, 72, mem_members),
            _array(16, 15, 3),
            _s(17, "module", 280, module),
        ]
    )


# --- memory --------------------------------------------------------------------


@dataclass
class _KernelOnlyImage(FakeReads):
    """A `FakeReads` whose `ptr` refuses non-kernel values, as the pipeline reader does."""

    def ptr(self, va: int, /) -> int | None:
        value = super().ptr(va)
        return None if value == _ALL_ONES else value


def _module_va(i: int) -> int:
    return _MODS + i * 0x1000


def _mtn(i: int, *, legacy: bool = False) -> int:
    return _module_va(i) + (_CORE_LAYOUT + _MTN_IN_MEM if legacy else _MEM + _MTN_IN_MEM)


def _node(i: int, copy: int, *, legacy: bool = False) -> int:
    return _mtn(i, legacy=legacy) + _NODE_IN_MTN + copy * _RB_NODE


def _modules() -> list[ModuleRegion]:
    return [
        ModuleRegion(f"m{i}", ((_REGION_BASE + i * 0x10000, _REGION_SIZE),), _module_va(i))
        for i in range(4)
    ]


def _write_root(
    image: FakeReads, va: int, *, seq: int, trees: tuple[int, int], bounds: tuple[int, int]
) -> None:
    image.put(va, seq, 4)
    image.put(va + _TREE, trees[0])
    image.put(va + _TREE + 8, trees[1])
    image.put(va + _ADDR_MIN, bounds[0])
    image.put(va + _ADDR_MAX, bounds[1])


def _link_tree(image: FakeReads, *, legacy: bool) -> None:
    """Link both latch copies of the four-node tree through the mtn nodes."""
    for i, (parent, black) in _SHAPE.items():
        image.put(_mtn(i, legacy=legacy), _module_va(i))  # mtn.mod
        for copy in (0, 1):
            node = _node(i, copy, legacy=legacy)
            up = 0 if parent is None else _node(parent, copy, legacy=legacy)
            image.put(node, up | int(black))
            left, right = _CHILDREN[i]
            image.put(node + 8, 0 if right is None else _node(right, copy, legacy=legacy))
            image.put(node + 16, 0 if left is None else _node(left, copy, legacy=legacy))


def _image(*, legacy: bool = False, seq: int = 4) -> FakeReads:
    image = FakeReads()
    image.map(_DATA, _DATA_LEN)
    image.map(_IMAGE_OTHER, 0x1000)
    image.map(_MODS, 0x10000)
    _link_tree(image, legacy=legacy)
    roots = (_node(1, 0, legacy=legacy), _node(1, 1, legacy=legacy))
    _write_root(image, _MT, seq=seq, trees=roots, bounds=(_REGION_BASE, _ADDR_MAX_HWM))
    return image


def _empty_image() -> FakeReads:
    """No module loaded: mod_tree holds the never-loaded fingerprint."""
    image = FakeReads()
    image.map(_DATA, _DATA_LEN)
    _write_root(image, _MT, seq=0, trees=(0, 0), bounds=(_ALL_ONES, 0))
    return image


# --- bodies --------------------------------------------------------------------


def _imm(target: int) -> DataReference:
    """An immediate address into ``rdi``: never a load, so never a bound."""
    return ref(target, DataRefKind.IMMEDIATE_ADDRESS, "rdi", None)


def _bounds_loads(va: int) -> tuple[DataReference, DataReference]:
    return ref(va + _ADDR_MIN), ref(va + _ADDR_MAX)


def _module_address(*refs: DataReference) -> FakeSweptBodies:
    return FakeSweptBodies(named={"__module_address": body(*refs)})


def _recover(
    image: FakeReads,
    *,
    btf: BTFTypeTable | None = None,
    bodies: FakeSweptBodies | None = None,
    modules: list[ModuleRegion] | None = None,
    data_window: tuple[int, int] | None = _DATA_WINDOW,
) -> tuple[int | None, str]:
    return recover_mod_tree(
        btf_table=btf or _btf(),
        reads=image,
        bodies=bodies,
        modules=modules,
        data_window=data_window,
        module_range=_MODULE_RANGE,
    )


# --- structural route ----------------------------------------------------------


class TestStructuralRoute:
    def test_climbs_both_copies_to_the_unique_slot(self) -> None:
        assert _recover(_image(), modules=_modules()) == (_MT, "")

    def test_pre_6_4_core_layout(self) -> None:
        image = _image(legacy=True)
        assert _recover(image, btf=_btf(legacy=True), modules=_modules()) == (_MT, "")

    def test_slot_with_r0_but_not_r1_is_not_a_hit(self) -> None:
        image = _image()
        image.put(_DATA + 0x100, _node(1, 0))  # tree[0] lookalike
        image.put(_DATA + 0x108, _node(1, 0) + 1)  # wrong tree[1]
        assert _recover(image, modules=_modules()) == (_MT, "")

    def test_image_window_hit_outside_data_window_is_ignored(self) -> None:
        image = _image()
        image.put(_IMAGE_OTHER + 0x40, _node(1, 0))
        image.put(_IMAGE_OTHER + 0x48, _node(1, 1))
        assert _recover(image, modules=_modules()) == (_MT, "")

    def test_two_slots_in_the_data_window_refuse(self) -> None:
        image = _image()
        image.put(_DATA + 0x200, _node(1, 0))
        image.put(_DATA + 0x208, _node(1, 1))
        va, reason = _recover(image, modules=_modules())
        assert va is None and "2 slots" in reason

    def test_smeared_copy_refuses(self) -> None:
        image = _image()
        stray = _MODS + 0x8000  # a black, parentless node that is not R0 + 24
        image.put(stray, 1)
        for i in range(4):
            if _SHAPE[i][0] is None:
                image.put(_node(i, 1), stray | 1)
        assert _recover(image, modules=_modules()) == (None, MOD_TREE_NO_ROOT_WARNING)

    def test_odd_seqcount_refuses(self) -> None:
        va, reason = _recover(_image(seq=5), modules=_modules())
        assert va is None and "seqcount 5" in reason

    def test_bounds_must_contain_every_region(self) -> None:
        image = _image()
        image.put(_MT + _ADDR_MAX, _REGION_BASE + 0x30000)  # below the last region end
        va, reason = _recover(image, modules=_modules())
        assert va is None and "contain every module region" in reason

    def test_node_owned_by_an_unseeded_module_refuses(self) -> None:
        image = _image()
        image.put(_mtn(3), _MODS + 0xF000)
        va, reason = _recover(image, modules=_modules())
        assert va is None and "mtn.mod" in reason

    def test_fewer_nodes_than_modules_refuses(self) -> None:
        modules = [*_modules(), ModuleRegion("m4", ((_REGION_BASE, 0x10),), _module_va(0))]
        va, reason = _recover(_image(), modules=modules)
        assert va is None and "4 tree nodes for 5 modules" in reason

    def test_no_data_window_refuses(self) -> None:
        image = _image()
        assert _recover(image, modules=_modules(), data_window=None) == (
            None,
            MOD_TREE_NO_DATA_WINDOW_WARNING,
        )

    def test_no_mtn_in_btf_refuses(self) -> None:
        result = _recover(_image(), btf=_btf(mtn=False), modules=_modules())
        assert result == (None, MOD_TREE_NO_NODE_BTF_WARNING)


# --- code route ----------------------------------------------------------------


class TestCodeRoute:
    def test_empty_tree_fingerprint(self) -> None:
        assert _recover(_empty_image(), bodies=_module_address(*_bounds_loads(_MT))) == (_MT, "")

    def test_immediates_and_wrong_spacing_never_pair(self) -> None:
        image = _empty_image()
        decoys = (
            _imm(_ALT + _ADDR_MIN),
            _imm(_ALT + _ADDR_MAX),  # same spacing, immediates
            ref(_ALT + _ADDR_MIN),
            ref(_ALT + _ADDR_MIN + 0x20),
        )  # loads 0x20 apart
        _write_root(image, _ALT, seq=0, trees=(0, 0), bounds=(_ALL_ONES, 0))
        assert _recover(image, bodies=_module_address(*decoys)) == (
            None,
            MOD_TREE_CODE_NOT_FOUND_WARNING,
        )
        both = _module_address(*decoys, *_bounds_loads(_MT))
        assert _recover(image, bodies=both) == (_MT, "")

    def test_two_validated_pairs_refuse(self) -> None:
        image = _empty_image()
        _write_root(image, _ALT, seq=0, trees=(0, 0), bounds=(_ALL_ONES, 0))
        bodies = _module_address(*_bounds_loads(_MT), *_bounds_loads(_ALT))
        expected = MOD_TREE_CODE_AMBIGUOUS_WARNING.format(2, f"{_MT:#x}, {_ALT:#x}")
        assert _recover(image, bodies=bodies) == (None, expected)

    def test_bounds_outside_module_range_fail_validation(self) -> None:
        image = _empty_image()
        image.put(_MT + _ADDR_MIN, 0x1000)
        image.put(_MT + _ADDR_MAX, 0x2000)
        bodies = _module_address(*_bounds_loads(_MT))
        assert _recover(image, bodies=bodies) == (None, MOD_TREE_CODE_NOT_FOUND_WARNING)

    def test_kallsyms_n_follows_symbol_put_addr_to_depth_two(self) -> None:
        text_address, module_address = 0xFFFF_FFFF_8120_0000, 0xFFFF_FFFF_8130_0000
        bodies = FakeSweptBodies(
            named={"symbol_put_addr": body(calls=(text_address,))},
            located={
                text_address: body(tail=module_address),
                module_address: body(*_bounds_loads(_MT)),
            },
        )
        assert _recover(_empty_image(), bodies=bodies) == (_MT, "")

    def test_depth_three_is_out_of_reach(self) -> None:
        a, b, c = 0xFFFF_FFFF_8120_0000, 0xFFFF_FFFF_8130_0000, 0xFFFF_FFFF_8140_0000
        bodies = FakeSweptBodies(
            named={"symbol_put_addr": body(calls=(a,))},
            located={a: body(calls=(b,)), b: body(calls=(c,)), c: body(*_bounds_loads(_MT))},
        )
        assert _recover(_empty_image(), bodies=bodies) == (None, MOD_TREE_CODE_NOT_FOUND_WARNING)

    def test_overrun_exported_sweep_still_reaches_depth_two(self) -> None:
        """A capped `symbol_put_addr` sweep lists many neighbour callees after its own.

        Breadth first, the neighbours' depth-1 bodies exhausted the body budget
        before ``__module_address`` (depth two) was decoded: measured on 6.1.
        """
        text_address, module_address = 0xFFFF_FFFF_8120_0000, 0xFFFF_FFFF_8130_0000
        neighbours = tuple(0xFFFF_FFFF_8140_0000 + i * 0x100 for i in range(40))
        vas = {va: body(calls=(va + 0x10,)) for va in neighbours}
        vas |= {
            text_address: body(calls=(module_address,)),
            module_address: body(*_bounds_loads(_MT)),
        }
        bodies = FakeSweptBodies(
            named={"symbol_put_addr": body(calls=(neighbours[0], text_address, *neighbours))},
            located=vas,
        )
        assert _recover(_empty_image(), bodies=bodies) == (_MT, "")

    def test_callee_met_deep_first_is_expanded_when_met_shallower(self) -> None:
        a, b, c = 0xFFFF_FFFF_8120_0000, 0xFFFF_FFFF_8130_0000, 0xFFFF_FFFF_8140_0000
        bodies = FakeSweptBodies(
            named={"symbol_put_addr": body(calls=(a, b))},
            located={a: body(calls=(b,)), b: body(calls=(c,)), c: body(*_bounds_loads(_MT))},
        )
        assert _recover(_empty_image(), bodies=bodies) == (_MT, "")

    def test_fingerprint_read_without_ptr_accepting_all_ones(self) -> None:
        """``~0UL`` is not a kernel pointer; a reader refusing it must not hide mod_tree."""
        image = _KernelOnlyImage(segments=_empty_image().segments)
        assert _recover(image, bodies=_module_address(*_bounds_loads(_MT))) == (_MT, "")

    def test_no_bodies_refuses(self) -> None:
        no_bodies = _recover(_empty_image(), bodies=FakeSweptBodies())
        assert no_bodies == (None, MOD_TREE_NO_BODIES_WARNING)
        assert _recover(_empty_image()) == (None, MOD_TREE_NO_BODIES_WARNING)


# --- selection -----------------------------------------------------------------


class TestSelection:
    def test_routes_agree(self) -> None:
        bodies = _module_address(*_bounds_loads(_MT))
        assert _recover(_image(), bodies=bodies, modules=_modules()) == (_MT, "")

    def test_routes_disagree_refuse(self) -> None:
        image = _image()
        _write_root(image, _ALT, seq=0, trees=(0, 0), bounds=(_ALL_ONES, 0))
        bodies = _module_address(*_bounds_loads(_ALT))
        expected = MOD_TREE_ROUTES_DISAGREE_WARNING.format(_MT, _ALT)
        assert _recover(image, bodies=bodies, modules=_modules()) == (None, expected)

    def test_code_answer_must_pass_structural_validators(self) -> None:
        bodies = _module_address(*_bounds_loads(_MT))
        assert _recover(_image(), bodies=bodies, modules=_modules(), data_window=None) == (_MT, "")

    def test_code_fallback_rejects_a_root_that_misses_the_modules(self) -> None:
        image = _image()
        _write_root(image, _ALT, seq=0, trees=(0, 0), bounds=(_ALL_ONES, 0))
        bodies = _module_address(*_bounds_loads(_ALT))
        va, reason = _recover(image, bodies=bodies, modules=_modules(), data_window=None)
        assert va is None and f"{_ALT:#x}" in reason

    @pytest.mark.parametrize("modules", [None, []])
    def test_neither_route_refuses(self, modules: list[ModuleRegion] | None) -> None:
        assert _recover(_image(), modules=modules) == (None, MOD_TREE_NO_BODIES_WARNING)

    def test_modules_tree_lookup_n_refuses(self) -> None:
        bodies = _module_address(*_bounds_loads(_MT))
        result = _recover(_image(), btf=_btf(lookup=False), bodies=bodies, modules=_modules())
        assert result == (None, MOD_TREE_NO_LATCH_TREE_WARNING)
