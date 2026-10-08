"""Tests for recovering the four ``*_seq_afinfo`` symbols from /proc/net.

The fixture is a synthetic init_net whose ``proc_net`` directory holds a
balanced rb-tree of seven children -- the four targets plus three decoys --
laid out with the offsets measured on a real 6.1 x86_64 dump. Pointers use an
LA57-shaped prefix on purpose: nothing under test may test addresses by prefix.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pakunoda.recovery.proc_net as proc_net
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.proc_net import (
    AF_INET,
    AF_INET6,
    SEQ_AFINFO_SYMBOLS,
    recover_seq_afinfo,
)

if TYPE_CHECKING:
    import pytest

_PROC_NET_OFF = 168
_DATA_OFF = 80
_SUBDIR_OFF = 128
_SUBDIR_NODE_OFF = 136
_NAME_OFF = 160
_INLINE_NAME_OFF = 172
_RB_RIGHT = 8
_RB_LEFT = 16

_IMAGE_BASE = 0xFF30_FFFF_8000_0000
_INIT_NET = _IMAGE_BASE + 0x0300_0000
_PROC_NET_PDE = 0xFF30_0000_2000_0000
_CHILD_BASE = 0xFF30_0000_3000_0000
_MODULE_VA = 0xFF30_FFFF_C000_0000  # below the image here: in_image() says no

_CHILDREN = ("arp", "raw", "tcp", "tcp6", "udp", "udp6", "udplite")
_TARGET_FAMILY = {"tcp": AF_INET, "tcp6": AF_INET6, "udp": AF_INET, "udp6": AF_INET6}
_SYMBOL = {"tcp": "tcp4_seq_afinfo", "tcp6": "tcp6_seq_afinfo",
           "udp": "udp4_seq_afinfo", "udp6": "udp6_seq_afinfo"}


def _afinfo_va(name: str) -> int:
    return _IMAGE_BASE + 0x0200_0000 + _CHILDREN.index(name) * 0x40


def _in_image(va: int) -> bool:
    return _IMAGE_BASE <= va < _IMAGE_BASE + 0x4000_0000


# --- BTF -------------------------------------------------------------------

def _btf(
    *, inline_name: bool = False, rb_subdir: bool = True, with_afinfo: bool = True,
) -> BTFTypeTable:
    """BTF for net / proc_dir_entry / rb_root / rb_node / *_seq_afinfo."""
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name=""),
        BTFType(id=1, kind=BTFKind.INT, name="char", size=1, bits=8),
        BTFType(id=2, kind=BTFKind.CONST, name="", type_id=1),
        BTFType(id=3, kind=BTFKind.PTR, name="", type_id=2),          # const char *
        BTFType(id=4, kind=BTFKind.ARRAY, name="", elem_type=1, nelems=0),  # char[]
        BTFType(id=5, kind=BTFKind.STRUCT, name="rb_node", size=24, members=[
            BTFMember("__rb_parent_color", 0, 0),
            BTFMember("rb_right", 0, _RB_RIGHT * 8),
            BTFMember("rb_left", 0, _RB_LEFT * 8),
        ]),
        BTFType(id=6, kind=BTFKind.STRUCT, name="rb_root", size=8, members=[
            BTFMember("rb_node", 0, 0),
        ]),
        BTFType(id=7, kind=BTFKind.PTR, name="", type_id=8),          # proc_dir_entry *
        BTFType(id=8, kind=BTFKind.STRUCT, name="proc_dir_entry", size=192, members=[
            BTFMember("data", 0, _DATA_OFF * 8),
            BTFMember("subdir", 6 if rb_subdir else 7, _SUBDIR_OFF * 8),
            BTFMember("subdir_node", 5, _SUBDIR_NODE_OFF * 8),
            BTFMember("name", 4 if inline_name else 3, _NAME_OFF * 8),
        ]),
        BTFType(id=9, kind=BTFKind.STRUCT, name="net", size=4096, members=[
            BTFMember("proc_net", 7, _PROC_NET_OFF * 8),
        ]),
        BTFType(id=10, kind=BTFKind.INT, name="short unsigned int", size=2, bits=16),
        BTFType(id=11, kind=BTFKind.TYPEDEF, name="sa_family_t", type_id=10),
    ]
    if with_afinfo:
        for struct in ("tcp_seq_afinfo", "udp_seq_afinfo"):
            types.append(BTFType(id=len(types), kind=BTFKind.STRUCT, name=struct, size=16,
                                 members=[BTFMember("family", 11, 0)]))
    return BTFTypeTable(types)


# --- Memory ----------------------------------------------------------------

@dataclass
class _Memory:
    ptrs: dict[int, int] = field(default_factory=dict)
    blobs: dict[int, bytes] = field(default_factory=dict)
    u16s: dict[int, int] = field(default_factory=dict)

    def read_bytes(self, va: int, size: int) -> bytes | None:
        blob = self.blobs.get(va)
        return None if blob is None else blob.ljust(size, b"\x00")[:size]


def _pde(index: int) -> int:
    return _CHILD_BASE + index * 0x1000


def _store_tree(mem: _Memory, indices: list[int]) -> int:
    """Balanced rb-tree over child *indices*; returns the root rb_node VA."""
    if not indices:
        return 0
    mid = len(indices) // 2
    node = _pde(indices[mid]) + _SUBDIR_NODE_OFF
    mem.ptrs[node + _RB_LEFT] = _store_tree(mem, indices[:mid])
    mem.ptrs[node + _RB_RIGHT] = _store_tree(mem, indices[mid + 1:])
    return node


def _store_child(mem: _Memory, index: int, name: str, *, inline_name: bool) -> None:
    pde = _pde(index)
    if inline_name:
        mem.blobs[pde + _NAME_OFF] = name.encode() + b"\x00"
    else:
        mem.ptrs[pde + _NAME_OFF] = pde + _INLINE_NAME_OFF
        mem.blobs[pde + _INLINE_NAME_OFF] = name.encode() + b"\x00"
    data = _afinfo_va(name)
    mem.ptrs[pde + _DATA_OFF] = data
    if name in _TARGET_FAMILY:
        mem.u16s[data] = _TARGET_FAMILY[name]


def _memory(names: tuple[str, ...] = _CHILDREN, *, inline_name: bool = False) -> _Memory:
    mem = _Memory()
    for index, name in enumerate(names):
        _store_child(mem, index, name, inline_name=inline_name)
    mem.ptrs[_INIT_NET + _PROC_NET_OFF] = _PROC_NET_PDE
    mem.ptrs[_PROC_NET_PDE + _SUBDIR_OFF] = _store_tree(mem, list(range(len(names))))
    return mem


def _recover(
    mem: _Memory, btf: BTFTypeTable | None = None,
) -> tuple[dict[str, int], dict[str, str]]:
    return recover_seq_afinfo(
        _INIT_NET,
        btf_table=btf if btf is not None else _btf(),
        read_ptr_at_va=mem.ptrs.get,
        read_bytes_at_va=mem.read_bytes,
        read_u16_at_va=mem.u16s.get,
        in_image=_in_image,
    )


def _expected() -> dict[str, int]:
    return {_SYMBOL[name]: _afinfo_va(name) for name in _TARGET_FAMILY}


# --- Tests -----------------------------------------------------------------

class TestRecovery:
    def test_all_four_found_via_name_pointer(self) -> None:
        found, refused = _recover(_memory())
        assert found == _expected()
        assert refused == {}

    def test_all_four_found_with_inline_name_array(self) -> None:
        found, refused = _recover(_memory(inline_name=True), _btf(inline_name=True))
        assert found == _expected()
        assert refused == {}

    def test_symbol_tuple_lists_the_four_names(self) -> None:
        assert set(SEQ_AFINFO_SYMBOLS) == set(_SYMBOL.values())

    def test_every_name_lands_in_exactly_one_dict(self) -> None:
        mem = _memory()
        mem.u16s[_afinfo_va("udp6")] = AF_INET
        found, refused = _recover(mem)
        assert set(found) | set(refused) == set(SEQ_AFINFO_SYMBOLS)
        assert not set(found) & set(refused)


class TestPerNameRefusal:
    def test_family_mismatch_refused(self) -> None:
        mem = _memory()
        mem.u16s[_afinfo_va("tcp6")] = AF_INET
        found, refused = _recover(mem)
        assert "tcp6_seq_afinfo" not in found
        assert "has family 2 (expected 10)" in refused["tcp6_seq_afinfo"]
        assert len(found) == 3

    def test_unreadable_family_refused(self) -> None:
        mem = _memory()
        del mem.u16s[_afinfo_va("udp")]
        found, refused = _recover(mem)
        assert "has family None" in refused["udp4_seq_afinfo"]
        assert len(found) == 3

    def test_data_outside_image_refused(self) -> None:
        mem = _memory()
        mem.ptrs[_pde(_CHILDREN.index("tcp6")) + _DATA_OFF] = _MODULE_VA
        found, refused = _recover(mem)
        assert "outside the kernel image" in refused["tcp6_seq_afinfo"]
        assert "module" in refused["tcp6_seq_afinfo"]
        assert len(found) == 3

    def test_null_data_refused(self) -> None:
        mem = _memory()
        mem.ptrs[_pde(_CHILDREN.index("udp")) + _DATA_OFF] = 0
        _, refused = _recover(mem)
        assert "NULL data" in refused["udp4_seq_afinfo"]

    def test_missing_child_refused_individually(self) -> None:
        names = tuple(n for n in _CHILDREN if n not in ("tcp6", "udp6"))
        found, refused = _recover(_memory(names))
        assert set(found) == {"tcp4_seq_afinfo", "udp4_seq_afinfo"}
        assert refused["tcp6_seq_afinfo"] == "no /proc/net/tcp6 entry under init_net"
        assert refused["udp6_seq_afinfo"] == "no /proc/net/udp6 entry under init_net"

    def test_duplicate_name_refused(self) -> None:
        names = ("arp", "raw", "tcp", "tcp6", "udp", "udp6", "udp")
        found, refused = _recover(_memory(names))
        assert "appears 2 times" in refused["udp4_seq_afinfo"]
        assert "tcp4_seq_afinfo" in found

    def test_non_ascii_name_is_skipped(self) -> None:
        mem = _memory()
        pde = _pde(_CHILDREN.index("tcp"))
        mem.blobs[pde + _INLINE_NAME_OFF] = b"tc\xffp\x00"
        _, refused = _recover(mem)
        assert "no /proc/net/tcp entry" in refused["tcp4_seq_afinfo"]


class TestWholeRefusal:
    def test_cyclic_rbtree_refuses_all(self) -> None:
        mem = _memory()
        root = mem.ptrs[_PROC_NET_PDE + _SUBDIR_OFF]
        mem.ptrs[_pde(len(_CHILDREN) - 1) + _SUBDIR_NODE_OFF + _RB_RIGHT] = root
        found, refused = _recover(mem)
        assert found == {}
        assert set(refused) == set(SEQ_AFINFO_SYMBOLS)
        assert all("could not be walked" in r for r in refused.values())

    def test_max_nodes_exceeded_refuses_all(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(proc_net, "_MAX_PROC_NET_CHILDREN", 6)
        found, refused = _recover(_memory())
        assert found == {}
        assert "more than 6 children" in refused["tcp4_seq_afinfo"]

    def test_unreadable_proc_net_refuses_all(self) -> None:
        mem = _memory()
        del mem.ptrs[_INIT_NET + _PROC_NET_OFF]
        found, refused = _recover(mem)
        assert found == {}
        assert len(refused) == 4

    def test_linked_list_subdir_refuses_all(self) -> None:
        found, refused = _recover(_memory(), _btf(rb_subdir=False))
        assert found == {}
        assert all("not a struct rb_root" in r for r in refused.values())

    def test_missing_afinfo_type_refuses(self) -> None:
        found, refused = _recover(_memory(), _btf(with_afinfo=False))
        assert found == {}
        assert refused["tcp4_seq_afinfo"] == (
            "BTF has no struct tcp_seq_afinfo.family; the candidate cannot be validated"
        )
        assert "udp_seq_afinfo" in refused["udp6_seq_afinfo"]

    def test_missing_layout_refuses_all(self) -> None:
        btf = BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="")])
        found, refused = _recover(_memory(), btf)
        assert found == {}
        assert all("cannot be walked" in r for r in refused.values())
