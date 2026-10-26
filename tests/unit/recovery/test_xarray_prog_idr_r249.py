"""R249: the Clang word-size spelling and the 5.4 export-route ``btf_idr`` tie.

`XaNodeLayout.from_btf` once looked the pointer width up only under GCC's
``long unsigned int``; Clang BTF (Android GKI) spells it ``unsigned long``,
so `prog_idr` was refused as undescribed. And on 5.4 the exported
``bpf_prog_put`` walk names the empty ``btf_idr`` beside a populated
`prog_idr`; the populated one closes, so it must win, while a genuine tie
(two empty, or two that close) must still be refused.
"""

from __future__ import annotations

import pytest

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.prog_idr import (
    PROG_IDR_CODE_AMBIGUOUS_WARNING,
    PROG_IDR_EXPORT_AMBIGUOUS_WARNING,
    PROG_IDR_NO_BTF_WARNING,
    recover_prog_idr,
)
from pakunoda.recovery.xarray import XaNodeLayout
from tests.unit.recovery.test_prog_idr import (
    _WINDOW,
    EMPTY_IDRS,
    MAP_IDR,
    PROG_IDR,
    Image,
    _all_empty_image,
    _bodies,
    _btf,
    _decoy_image,
    _export_bodies,
)
from tests.unit.recovery.test_xarray import CHUNK, xa_btf_types

#: The empty ``btf_idr`` the 5.4 export walk reaches through ``btf_free_id``.
BTF_IDR = EMPTY_IDRS[0]


def _renamed_word(types: list[BTFType], name: str | None) -> list[BTFType]:
    """*types* with the word integer renamed to *name*, or made anonymous when None."""
    return [
        BTFType(id=t.id, kind=t.kind, name=name or "", size=t.size)
        if t.name == "long unsigned int"
        else t
        for t in types
    ]


def _xa_table(word_name: str | None, *, list_head_size: int | None = None) -> BTFTypeTable:
    """The `test_xarray` BTF with its word renamed, plus an optional `list_head`."""
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
        *_renamed_word(xa_btf_types(), word_name),
    ]
    if list_head_size is not None:
        types.append(_list_head(len(types), list_head_size))
    return BTFTypeTable(types)


def _list_head(type_id: int, size: int) -> BTFType:
    """A `struct list_head` of *size* bytes with ``next`` and ``prev`` pointer members."""
    half = size // 2
    return BTFType(
        id=type_id,
        kind=BTFKind.STRUCT,
        name="list_head",
        size=size,
        members=[
            BTFMember(name="next", type_id=3, bit_offset=0),
            BTFMember(name="prev", type_id=3, bit_offset=half * 8),
        ],
    )


# -- gap 1: the word size does not hang on one compiler's spelling -----------


@pytest.mark.parametrize("spelling", ["long unsigned int", "unsigned long"])
def test_word_size_resolves_under_either_spelling(spelling: str) -> None:
    layout = XaNodeLayout.from_btf(_xa_table(spelling))
    assert layout is not None
    assert (layout.chunk, layout.stride, layout.index_bits) == (CHUNK, 8, 64)


@pytest.mark.parametrize("size", [8, 16])
def test_word_size_falls_back_to_half_a_list_head(size: int) -> None:
    layout = XaNodeLayout.from_btf(_xa_table(None, list_head_size=size))
    assert layout is not None
    assert layout.stride == size // 2


def test_named_integer_is_preferred_over_list_head() -> None:
    layout = XaNodeLayout.from_btf(_xa_table("unsigned long", list_head_size=8))
    assert layout is not None
    assert layout.stride == 8


def test_no_word_and_no_list_head_leaves_the_layout_undescribed() -> None:
    assert XaNodeLayout.from_btf(_xa_table(None)) is None


def _clang_btf() -> BTFTypeTable:
    """The `test_prog_idr` BTF with the word integer spelled the Clang way."""
    return BTFTypeTable(_renamed_word(_btf().types, "unsigned long"))


def test_prog_idr_is_found_on_clang_btf() -> None:
    found = recover_prog_idr(
        btf_table=_clang_btf(), reads=_decoy_image().mem, data_window=_WINDOW, bodies=None
    )
    assert found == (PROG_IDR, "")


def test_prog_idr_without_any_word_is_still_refused() -> None:
    table = BTFTypeTable(_renamed_word(_btf().types, None))
    found = recover_prog_idr(
        btf_table=table, reads=_decoy_image().mem, data_window=_WINDOW, bodies=None
    )
    assert found == (None, PROG_IDR_NO_BTF_WARNING)


# -- gap 2: a populated, closing target beats an empty code-named one --------


def _populated_prog_idr_beside_empty_btf_idr() -> Image:
    """ubuntu2004 5.4: `prog_idr` holds progs that close; ``btf_idr`` is empty."""
    image = Image()
    image.populated(PROG_IDR, (1, 2, 3))
    image.idr(BTF_IDR)
    return image


@pytest.mark.parametrize("window", [_WINDOW, None])
def test_export_route_keeps_the_closing_idr_over_an_empty_btf_idr(
    window: tuple[int, int] | None,
) -> None:
    found = recover_prog_idr(
        btf_table=_btf(),
        reads=_populated_prog_idr_beside_empty_btf_idr().mem,
        data_window=window,
        bodies=_export_bodies(PROG_IDR, decoy=BTF_IDR),
    )
    assert found == (PROG_IDR, "")


def test_named_anchors_keep_the_closing_idr_over_an_empty_one() -> None:
    found = recover_prog_idr(
        btf_table=_btf(),
        reads=_populated_prog_idr_beside_empty_btf_idr().mem,
        data_window=None,
        bodies=_bodies(PROG_IDR, BTF_IDR),
    )
    assert found == (PROG_IDR, "")


def test_two_empty_code_named_idrs_are_still_refused() -> None:
    found = recover_prog_idr(
        btf_table=_btf(),
        reads=_all_empty_image().mem,
        data_window=None,
        bodies=_export_bodies(PROG_IDR, decoy=MAP_IDR),
    )
    assert found == (
        None,
        PROG_IDR_EXPORT_AMBIGUOUS_WARNING.format(2, f"{PROG_IDR:#x}, {MAP_IDR:#x}"),
    )


def test_two_closing_code_named_idrs_are_still_refused() -> None:
    image = _populated_prog_idr_beside_empty_btf_idr()
    image.populated(BTF_IDR, (7,))
    found = recover_prog_idr(
        btf_table=_btf(), reads=image.mem, data_window=None, bodies=_bodies(PROG_IDR, BTF_IDR)
    )
    assert found == (
        None,
        PROG_IDR_CODE_AMBIGUOUS_WARNING.format(2, f"{BTF_IDR:#x}, {PROG_IDR:#x}"),
    )


def test_two_closing_plus_one_empty_are_still_refused() -> None:
    image = _populated_prog_idr_beside_empty_btf_idr()
    image.populated(EMPTY_IDRS[1], (7,))
    found = recover_prog_idr(
        btf_table=_btf(),
        reads=image.mem,
        data_window=None,
        bodies=_bodies(PROG_IDR, BTF_IDR, EMPTY_IDRS[1]),
    )
    assert found[0] is None
    assert found[1].startswith(PROG_IDR_CODE_AMBIGUOUS_WARNING.split("{")[0])
