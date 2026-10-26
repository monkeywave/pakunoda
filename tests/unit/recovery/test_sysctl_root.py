"""Tests for recovering ``sysctl_table_root`` from its initializer's self-pointers.

The BTF fixture mirrors the 6.1 nesting -- ``ctl_table_root.default_set``
(``ctl_table_set``) -> ``dir`` (``ctl_dir``) -> ``header``
(``ctl_table_header``), whose ``ctl_table`` sits inside an anonymous struct
inside an anonymous union -- so every offset the recovery uses has to come
through ``btf_member_path_offset``. The offsets match the measured dump:
``header.root`` at 48 and ``header.set`` at 56 inside ``ctl_table_root``.

Memory is one bytes buffer standing in for the runtime VA window, served
through ``read_window_bytes``; the window spans several scan chunks so a
candidate straddling a chunk boundary is exercised too.
"""

from __future__ import annotations

import struct

import pytest

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.sysctl_root import (
    _CHUNK,
    SYSCTL_TABLE_ROOT_AMBIGUOUS_WARNING,
    SYSCTL_TABLE_ROOT_NO_BTF_WARNING,
    SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING,
    recover_sysctl_table_root,
)

_WINDOW_START = 0xFFFF_FFFF_8200_0000
_WINDOW_LEN = 3 * _CHUNK
_ROOT_TABLE = 0xFFFF_FFFF_8300_0000  # the static root_table array, outside

#: Offsets inside ``ctl_table_root`` implied by the fixture below.
_CTL_TABLE = 8
_CTL_TABLE_ARG = 40
_ROOT = 48
_SET = 56
_DEFAULT_SET = 0
_SIZE = 120


def _m(name: str, type_id: int, byte_offset: int, *, anon: bool = False) -> BTFMember:
    return BTFMember(name=name, type_id=type_id, bit_offset=byte_offset * 8, is_anonymous=anon)


def _t(
    type_id: int, name: str, size: int, members: list[BTFMember], kind: BTFKind = BTFKind.STRUCT
) -> BTFType:
    return BTFType(id=type_id, kind=kind, name=name, size=size, members=members)


def _btf_table(*, header_has_root: bool = True) -> BTFTypeTable:
    """6.1-shaped ``ctl_table_root`` nesting, pointers typed as void."""
    header = [
        _m("", 4, 0, anon=True),
        _m("unregistering", 0, 24),
        _m("ctl_table_arg", 0, 32),
        _m("set", 0, 48),
        _m("parent", 0, 56),
        _m("node", 0, 64),
        _m("inodes", 0, 72),
    ]
    if header_has_root:
        header.append(_m("root", 0, 40))
    return BTFTypeTable(
        [
            BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
            BTFType(id=1, kind=BTFKind.INT, name="int", size=4),
            _t(
                2,
                "",
                24,
                [_m("ctl_table", 0, 0), _m("used", 1, 8), _m("count", 1, 12), _m("nreg", 1, 16)],
            ),
            _t(3, "rcu_head", 16, [_m("next", 0, 0), _m("func", 0, 8)]),
            _t(4, "", 24, [_m("", 2, 0, anon=True), _m("rcu", 3, 0)], BTFKind.UNION),
            _t(5, "ctl_table_header", 80, header),
            _t(6, "rb_root", 8, [_m("rb_node", 0, 0)]),
            _t(7, "ctl_dir", 88, [_m("header", 5, 0), _m("root", 6, 80)]),
            _t(8, "ctl_table_set", 96, [_m("is_seen", 0, 0), _m("dir", 7, 8)]),
            BTFType(id=9, kind=BTFKind.TYPEDEF, name="ctl_table_set_t", type_id=8),
            _t(
                10,
                "ctl_table_root",
                _SIZE,
                [
                    _m("default_set", 9, 0),
                    _m("lookup", 0, 96),
                    _m("permissions", 0, 104),
                    _m("set_ownership", 0, 112),
                ],
            ),
        ]
    )


class _Window:
    """A runtime VA window backed by a bytearray."""

    def __init__(
        self, byte_order: str = "<", pointer_size: int = 8, start: int = _WINDOW_START
    ) -> None:
        self.fmt = byte_order + {4: "I", 8: "Q"}[pointer_size]
        self.start = start
        self.buf = bytearray(_WINDOW_LEN)

    def put(self, va: int, value: int) -> None:
        struct.pack_into(self.fmt, self.buf, va - self.start, value)

    def read(self, va: int, length: int) -> bytes | None:
        offset = va - self.start
        if offset < 0 or offset >= len(self.buf):
            return None
        return bytes(self.buf[offset : offset + length])

    def plant_root(self, a: int, table: int = _ROOT_TABLE, arg: int | None = None) -> None:
        """Write the initializer's shape for a ``ctl_table_root`` at *a*."""
        self.put(a + _CTL_TABLE, table)
        self.put(a + _CTL_TABLE_ARG, table if arg is None else arg)
        self.put(a + _ROOT, a)
        self.put(a + _SET, a + _DEFAULT_SET)


def _is_kernel_va(va: int) -> bool:
    return va >= 0xFFFF_8000_0000_0000


def _recover(
    window: _Window,
    *,
    btf_table: BTFTypeTable | None = None,
    byte_order: str = "<",
    pointer_size: int = 8,
) -> tuple[int | None, str]:
    return recover_sysctl_table_root(
        btf_table=btf_table if btf_table is not None else _btf_table(),
        window=(window.start, window.start + _WINDOW_LEN),
        read_window_bytes=window.read,
        is_kernel_va=_is_kernel_va,
        pointer_size=pointer_size,
        byte_order=byte_order,
    )


_REAL = _WINDOW_START + 0x12_3450
_DECOY = _WINDOW_START + 0x20_0000


class TestRecovery:
    def test_finds_the_planted_root(self) -> None:
        window = _Window()
        window.plant_root(_REAL)
        assert _recover(window) == (_REAL, "")

    def test_root_straddling_a_chunk_boundary(self) -> None:
        window = _Window()
        a = _WINDOW_START + _CHUNK - 40
        window.plant_root(a)
        assert _recover(window) == (a, "")

    def test_cgroup_roots_list_ring_decoy_is_rejected(self) -> None:
        """A two-node self-ring passes root/set and ctl_table==arg, then fails."""
        window = _Window()
        window.plant_root(_REAL)
        window.plant_root(_DECOY, table=_DECOY + 48)
        window.put(_DECOY, _DECOY + 48)
        assert _recover(window) == (_REAL, "")

    def test_leading_word_into_own_extent_is_rejected(self) -> None:
        """The list-ring rule alone: ctl_table is external, word 0 is not."""
        window = _Window()
        window.plant_root(_REAL)
        window.put(_REAL, _REAL + _ROOT)
        assert _recover(window) == (None, SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING)

    def test_ctl_table_mismatch_is_rejected(self) -> None:
        window = _Window()
        window.plant_root(_REAL, arg=_ROOT_TABLE + 0x40)
        assert _recover(window) == (None, SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING)

    def test_null_ctl_table_is_rejected(self) -> None:
        window = _Window()
        window.plant_root(_REAL, table=0)
        assert _recover(window) == (None, SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING)

    def test_non_kernel_ctl_table_is_rejected(self) -> None:
        window = _Window()
        window.plant_root(_REAL, table=0x7FFF_0000_1000)
        assert _recover(window) == (None, SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING)

    def test_wrong_set_pointer_is_rejected(self) -> None:
        window = _Window()
        window.plant_root(_REAL)
        window.put(_REAL + _SET, _REAL + 8)
        assert _recover(window) == (None, SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING)

    def test_empty_window_finds_nothing(self) -> None:
        assert _recover(_Window()) == (None, SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING)

    def test_two_genuine_looking_hits_refuse_and_list_both(self) -> None:
        window = _Window()
        window.plant_root(_REAL)
        window.plant_root(_DECOY)
        found, refusal = _recover(window)
        assert found is None
        assert refusal == SYSCTL_TABLE_ROOT_AMBIGUOUS_WARNING.format(
            2,
            f"{_REAL:#x}, {_DECOY:#x}",
        )

    def test_missing_btf_member_declines(self) -> None:
        window = _Window()
        window.plant_root(_REAL)
        found = _recover(window, btf_table=_btf_table(header_has_root=False))
        assert found == (None, SYSCTL_TABLE_ROOT_NO_BTF_WARNING)

    def test_missing_btf_struct_declines(self) -> None:
        window = _Window()
        window.plant_root(_REAL)
        empty = BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="", size=0)])
        assert _recover(window, btf_table=empty) == (None, SYSCTL_TABLE_ROOT_NO_BTF_WARNING)

    def test_unmapped_chunks_are_skipped(self) -> None:
        window = _Window()
        window.plant_root(_REAL)
        found = recover_sysctl_table_root(
            btf_table=_btf_table(),
            window=(_WINDOW_START - _CHUNK, _WINDOW_START + _WINDOW_LEN),
            read_window_bytes=window.read,
            is_kernel_va=_is_kernel_va,
            pointer_size=8,
            byte_order="<",
        )
        assert found == (_REAL, "")


class TestByteOrderAndWidth:
    def test_big_endian_words(self) -> None:
        window = _Window(byte_order=">")
        window.plant_root(_REAL)
        assert _recover(window, byte_order=">") == (_REAL, "")

    def test_little_endian_reader_misses_big_endian_root(self) -> None:
        window = _Window(byte_order=">")
        window.plant_root(_REAL)
        assert _recover(window) == (None, SYSCTL_TABLE_ROOT_NOT_FOUND_WARNING)

    def test_unsupported_pointer_size_raises(self) -> None:
        with pytest.raises(ValueError, match="pointer size"):
            _recover(_Window(), pointer_size=2)
