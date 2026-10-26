"""Tests for recovering ``prog_idr`` by IDR shape, eBPF closure and code operands.

The window holds the static IDRs a 6.x image has side by side: ``prog_idr``,
plus ``map_idr`` / ``link_idr`` decoys of identical shape whose entries do not
point back through ``aux``, plus empty IDR-shaped slots. The code route is a
fake `SweptBodies` whose anchors reference ``prog_idr_lock`` (a bare
spinlock, failing the flags test) beside ``prog_idr``, as measured on 6.8.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from pakunoda.arch.data_refs import DataRefKind, DecodedFunction
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.prog_idr import (
    PROG_IDR_AMBIGUOUS_WARNING,
    PROG_IDR_CODE_AMBIGUOUS_WARNING,
    PROG_IDR_DISAGREE_WARNING,
    PROG_IDR_EMPTY_UNDECIDABLE_WARNING,
    PROG_IDR_EXPORT_AMBIGUOUS_WARNING,
    PROG_IDR_NO_BTF_WARNING,
    PROG_IDR_NOT_FOUND_WARNING,
    recover_prog_idr,
)
from tests.unit.recovery.synthetic_swept import FakeSweptBodies, body, ref
from tests.unit.recovery.test_xarray import Memory, put_node, xa_btf_types

_WINDOW = (0xFFFF_FFFF_8340_0000, 0xFFFF_FFFF_8341_0000)
PROG_IDR = 0xFFFF_FFFF_8340_E620
MAP_IDR = PROG_IDR + 0x20
LINK_IDR = PROG_IDR - 0x20
EMPTY_IDRS = (0xFFFF_FFFF_8340_1000, 0xFFFF_FFFF_8340_2018, 0xFFFF_FFFF_8340_3040)
PROG_IDR_LOCK = 0xFFFF_FFFF_8340_E600

_HEAP = 0xFFFF_8880_0400_0000
_FLAGS_6_8 = 0x400_0004
_FLAGS_6_1 = 0x800_0004

#: Offsets implied by the BTF fixture below.
_XA_FLAGS, _XA_HEAD, _IDR_BASE = 4, 8, 16
_PROG_AUX, _AUX_ID, _AUX_PROG = 0x38, 0x1C, 0x80


def _m(name: str, type_id: int, byte_offset: int) -> BTFMember:
    return BTFMember(name=name, type_id=type_id, bit_offset=byte_offset * 8)


def _btf(*, with_aux_prog: bool = True) -> BTFTypeTable:
    """`xa_node` (ids 1-5), `xarray`, `idr`, `bpf_prog`, `bpf_prog_aux`."""
    u32, ptr = 6, 3
    aux_members = [_m("id", u32, _AUX_ID)]
    if with_aux_prog:
        aux_members.append(_m("prog", ptr, _AUX_PROG))
    return BTFTypeTable(
        [
            BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
            *xa_btf_types(),
            BTFType(id=u32, kind=BTFKind.INT, name="unsigned int", size=4),
            BTFType(
                id=7,
                kind=BTFKind.STRUCT,
                name="xarray",
                size=16,
                members=[
                    _m("xa_lock", u32, 0),
                    _m("xa_flags", u32, _XA_FLAGS),
                    _m("xa_head", ptr, _XA_HEAD),
                ],
            ),
            BTFType(
                id=8,
                kind=BTFKind.STRUCT,
                name="idr",
                size=24,
                members=[
                    _m("idr_rt", 7, 0),
                    _m("idr_base", u32, _IDR_BASE),
                    _m("idr_next", u32, 20),
                ],
            ),
            BTFType(
                id=9,
                kind=BTFKind.STRUCT,
                name="bpf_prog",
                size=0x48,
                members=[_m("aux", ptr, _PROG_AUX)],
            ),
            BTFType(
                id=10, kind=BTFKind.STRUCT, name="bpf_prog_aux", size=0x100, members=aux_members
            ),
        ]
    )


@dataclass
class Image:
    """The window's IDRs and their heap objects."""

    mem: Memory = field(default_factory=Memory)
    next_obj: int = _HEAP

    def __post_init__(self) -> None:
        self.mem.put_bytes(_WINDOW[0], bytes(_WINDOW[1] - _WINDOW[0]))

    def obj(self) -> int:
        self.next_obj += 0x1000
        return self.next_obj

    def idr(self, va: int, head: int = 0, flags: int = _FLAGS_6_8) -> None:
        self.mem.put_u32(va, 0)
        self.mem.put_u32(va + _XA_FLAGS, flags)
        self.mem.put_ptr(va + _XA_HEAD, head)
        self.mem.put_u32(va + _IDR_BASE, 0)

    def prog(self, index: int, *, closes: bool = True) -> int:
        prog, aux = self.obj(), self.obj()
        self.mem.put_ptr(prog + _PROG_AUX, aux)
        self.mem.put_ptr(aux + _AUX_PROG, prog if closes else 0)
        self.mem.put_u32(aux + _AUX_ID, index)
        return prog

    def populated(
        self, va: int, indices: tuple[int, ...], *, closes: bool = True, array: int | None = None
    ) -> None:
        slots = {i: self.prog(i, closes=closes) for i in indices}
        head = put_node(self.mem, self.obj(), 0, slots, va if array is None else array)
        self.idr(va, head)


def _decoy_image(*, prog_entries: tuple[int, ...] = (1, 3)) -> Image:
    """prog_idr (populated or empty), map/link decoys, and three empty slots."""
    image = Image()
    if prog_entries:
        image.populated(PROG_IDR, prog_entries)
    else:
        image.idr(PROG_IDR)
    image.populated(MAP_IDR, (1, 2), closes=False)
    image.populated(LINK_IDR, (4,), closes=False)
    for va in EMPTY_IDRS:
        image.idr(va, flags=_FLAGS_6_1)
    return image


def _body(*targets: int) -> DecodedFunction:
    return body(*(ref(t, DataRefKind.IMMEDIATE_ADDRESS, "rdi", None) for t in targets))


def _bodies(*targets: int) -> FakeSweptBodies:
    """Both anchors referencing ``prog_idr_lock`` and *targets*."""
    return FakeSweptBodies(
        {
            "bpf_prog_by_id": _body(PROG_IDR_LOCK, *targets),
            "bpf_prog_get_curr_or_next": _body(PROG_IDR_LOCK, *targets[:1]),
        }
    )


def _recover(
    image: Image,
    bodies: FakeSweptBodies | None = None,
    window: tuple[int, int] | None = _WINDOW,
    btf: BTFTypeTable | None = None,
) -> tuple[int | None, str]:
    return recover_prog_idr(
        btf_table=btf or _btf(), reads=image.mem, data_window=window, bodies=bodies
    )


def test_structural_route_finds_prog_idr_among_decoys() -> None:
    assert _recover(_decoy_image()) == (PROG_IDR, "")


def test_code_route_agreeing_with_structure() -> None:
    assert _recover(_decoy_image(), _bodies(PROG_IDR)) == (PROG_IDR, "")


def test_two_closing_idrs_are_refused() -> None:
    image = _decoy_image()
    image.populated(EMPTY_IDRS[0], (7,))
    found, reason = _recover(image)
    assert found is None
    assert reason == PROG_IDR_AMBIGUOUS_WARNING.format(2, f"{EMPTY_IDRS[0]:#x}, {PROG_IDR:#x}")


def test_empty_idr_named_by_code_route() -> None:
    assert _recover(_decoy_image(prog_entries=()), _bodies(PROG_IDR)) == (PROG_IDR, "")


def test_empty_idr_without_code_route_is_undecidable() -> None:
    found, reason = _recover(_decoy_image(prog_entries=()))
    assert found is None
    assert reason == PROG_IDR_EMPTY_UNDECIDABLE_WARNING.format(6)


def test_empty_idr_with_unnamed_anchors_is_undecidable() -> None:
    found, reason = _recover(_decoy_image(prog_entries=()), FakeSweptBodies({}))
    assert (found, reason) == (None, PROG_IDR_EMPTY_UNDECIDABLE_WARNING.format(6))


def test_code_and_structure_disagreeing_are_refused() -> None:
    found, reason = _recover(_decoy_image(), _bodies(EMPTY_IDRS[1]))
    assert found is None
    assert reason == PROG_IDR_DISAGREE_WARNING.format(PROG_IDR, EMPTY_IDRS[1])


def test_lock_alone_in_code_refs_names_nothing() -> None:
    found, reason = _recover(_decoy_image(prog_entries=()), _bodies())
    assert (found, reason) == (None, PROG_IDR_NOT_FOUND_WARNING)


def test_code_route_naming_two_shaped_idrs_is_refused() -> None:
    found, reason = _recover(_decoy_image(prog_entries=()), _bodies(PROG_IDR, EMPTY_IDRS[0]))
    assert found is None
    assert reason == PROG_IDR_CODE_AMBIGUOUS_WARNING.format(2, f"{EMPTY_IDRS[0]:#x}, {PROG_IDR:#x}")


def test_code_route_rejects_a_populated_idr_that_does_not_close() -> None:
    assert _recover(_decoy_image(), _bodies(MAP_IDR, PROG_IDR)) == (PROG_IDR, "")


def test_code_route_alone_without_window() -> None:
    assert _recover(_decoy_image(), _bodies(PROG_IDR), window=None) == (PROG_IDR, "")


def test_wrong_aux_id_fails_closure() -> None:
    image = _decoy_image(prog_entries=())
    prog = image.prog(5)
    image.idr(PROG_IDR, put_node(image.mem, image.obj(), 0, {2: prog}, PROG_IDR))
    assert _recover(image)[1] == PROG_IDR_EMPTY_UNDECIDABLE_WARNING.format(6)


def test_node_array_not_naming_the_idr_fails_validation() -> None:
    image = _decoy_image(prog_entries=())
    image.populated(PROG_IDR, (1,), array=MAP_IDR)
    assert _recover(image)[1] == PROG_IDR_EMPTY_UNDECIDABLE_WARNING.format(6)


@pytest.mark.parametrize("word, value", [(0, 1), (_XA_FLAGS, 0x4), (_IDR_BASE, 1)])
def test_shape_rejects_locked_unflagged_or_based(word: int, value: int) -> None:
    image = _decoy_image()
    image.mem.put_u32(PROG_IDR + word, value)
    assert _recover(image) == (None, PROG_IDR_EMPTY_UNDECIDABLE_WARNING.format(5))


def test_nothing_shaped_is_not_found() -> None:
    assert _recover(Image()) == (None, PROG_IDR_NOT_FOUND_WARNING)


def test_missing_btf_is_refused() -> None:
    assert _recover(_decoy_image(), btf=_btf(with_aux_prog=False)) == (
        None,
        PROG_IDR_NO_BTF_WARNING,
    )


# -- KALLSYMS=n: the exported bpf_prog_put root --------------------------------

_PUT_BODY = 0xFFFF_FFFF_8120_0000
_FREE_ID = 0xFFFF_FFFF_8120_1000
_MAP_PUT = 0xFFFF_FFFF_8120_2000


def _export_bodies(
    *free_id_targets: int, decoy: int | None = None, extra_depth: int = 0
) -> FakeSweptBodies:
    """``bpf_prog_put`` → ``__bpf_prog_put`` (→ padding) → ``bpf_prog_free_id``.

    *free_id_targets* are what ``bpf_prog_free_id`` materialises (beside
    ``prog_idr_lock``); *decoy* is a further shaped IDR some other reachable
    callee names; *extra_depth* inserts pass-through calls before
    ``bpf_prog_free_id``.
    """
    chain = [_PUT_BODY + 0x100 * i for i in range(extra_depth)]
    successors = [*chain[1:], _FREE_ID]
    located = {va: body(calls=(nxt,)) for va, nxt in zip(chain, successors, strict=False)}
    located[_FREE_ID] = _body(PROG_IDR_LOCK, *free_id_targets)
    calls: tuple[int, ...] = (chain[0] if chain else _FREE_ID,)
    if decoy is not None:
        located[_MAP_PUT] = _body(decoy)
        calls += (_MAP_PUT,)
    located[_PUT_BODY] = body(calls=calls)
    return FakeSweptBodies({"bpf_prog_put": body(calls=(_PUT_BODY,))}, located)


def _all_empty_image() -> Image:
    """prog_idr, map_idr and three more IDRs, all empty, as on the 6.1 nokallsyms dump.

    ``link_idr`` is left out: in this fixture it shares its address with
    ``prog_idr_lock``, which must stay unshaped.
    """
    image = Image()
    for va in (PROG_IDR, MAP_IDR, *EMPTY_IDRS):
        image.idr(va)
    return image


def test_export_route_names_empty_prog_idr() -> None:
    assert _recover(_all_empty_image(), _export_bodies(PROG_IDR)) == (PROG_IDR, "")


def test_export_route_agrees_with_structure() -> None:
    assert _recover(_decoy_image(), _export_bodies(PROG_IDR)) == (PROG_IDR, "")


def test_export_route_reaching_map_idr_is_refused() -> None:
    found, reason = _recover(_all_empty_image(), _export_bodies(PROG_IDR, decoy=MAP_IDR))
    assert found is None
    assert reason == PROG_IDR_EXPORT_AMBIGUOUS_WARNING.format(2, f"{PROG_IDR:#x}, {MAP_IDR:#x}")


def test_export_route_rejects_a_populated_decoy_that_does_not_close() -> None:
    bodies = _export_bodies(PROG_IDR, decoy=MAP_IDR)
    assert _recover(_decoy_image(prog_entries=()), bodies) == (PROG_IDR, "")


def test_export_route_stops_at_its_depth() -> None:
    found, reason = _recover(_all_empty_image(), _export_bodies(PROG_IDR, extra_depth=2))
    assert (found, reason) == (None, PROG_IDR_NOT_FOUND_WARNING)


def test_named_anchors_take_precedence_over_exports() -> None:
    bodies = _export_bodies(EMPTY_IDRS[0])
    bodies.named.update(_bodies(PROG_IDR).named)
    assert _recover(_all_empty_image(), bodies) == (PROG_IDR, "")


def test_without_export_the_empty_idr_stays_undecidable() -> None:
    bodies = FakeSweptBodies({"bpf_prog_inc": body(calls=(_FREE_ID,))}, {_FREE_ID: _body(PROG_IDR)})
    found, reason = _recover(_all_empty_image(), bodies)
    assert (found, reason) == (None, PROG_IDR_EMPTY_UNDECIDABLE_WARNING.format(5))
