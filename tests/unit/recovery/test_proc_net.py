"""Tests for recovering ``*_seq_afinfo`` and ``*_seq_ops`` symbols from /proc/net.

The fixture is a synthetic init_net whose ``proc_net`` directory holds a
balanced rb-tree of ten children -- every afinfo and seq_ops target plus a decoy --
laid out with the offsets measured on a real 6.1 x86_64 dump. Pointers use an
LA57-shaped prefix on purpose: nothing under test may test addresses by prefix.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any

import pytest

import pakunoda.recovery.proc_net as proc_net
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.proc_net import (
    AF_INET,
    AF_INET6,
    SEQ_AFINFO_SYMBOLS,
    SEQ_OPERATIONS_MEMBERS,
    SEQ_OPS_BY_PROC_NAME,
    SEQ_OPS_SYMBOLS,
    ProcNetObjects,
    ProcNetWalk,
    read_seq_ops_callbacks,
    recover_proc_net_objects,
    recover_seq_afinfo,
    recover_seq_ops,
    resolve_seq_ops,
    seq_operations_offsets,
    walk_proc_net,
)
from pakunoda.recovery.rbtree import walk_rbtree

_PROC_NET_OFF = 168
_DATA_OFF = 80
_SUBDIR_OFF = 128
_SUBDIR_NODE_OFF = 136
_NAME_OFF = 160
_INLINE_NAME_OFF = 172
_RB_RIGHT = 8
_RB_LEFT = 16
_SEQ_OPS_OFF = 56  # inside proc_dir_entry's anonymous {seq_ops, single_show} union
_CALLBACK_OFFS = {"start": 0, "stop": 8, "next": 16, "show": 24}

_IMAGE_BASE = 0xFF30_FFFF_8000_0000
_INIT_NET = _IMAGE_BASE + 0x0300_0000
_PROC_NET_PDE = 0xFF30_0000_2000_0000
_CHILD_BASE = 0xFF30_0000_3000_0000
_MODULE_VA = 0xFF30_FFFF_C000_0000  # below the image here: in_image() says no

_CHILDREN = ("arp", "packet", "raw", "raw6", "tcp", "tcp6", "udp", "udp6", "udplite", "unix")
_TARGET_FAMILY = {"tcp": AF_INET, "tcp6": AF_INET6, "udp": AF_INET, "udp6": AF_INET6}
_SYMBOL = {
    "tcp": "tcp4_seq_afinfo",
    "tcp6": "tcp6_seq_afinfo",
    "udp": "udp4_seq_afinfo",
    "udp6": "udp6_seq_afinfo",
}


def _afinfo_va(name: str) -> int:
    return _IMAGE_BASE + 0x0200_0000 + _CHILDREN.index(name) * 0x40


def _in_image(va: int) -> bool:
    return _IMAGE_BASE <= va < _IMAGE_BASE + 0x4000_0000


_TEXT_BASE = _IMAGE_BASE + 0x0100_0000


def _ops_va(name: str) -> int:
    return _IMAGE_BASE + 0x0210_0000 + _CHILDREN.index(name) * 0x40


def _callback_va(name: str, member: str) -> int:
    return _TEXT_BASE + _CHILDREN.index(name) * 0x100 + _CALLBACK_OFFS[member] * 2


def _is_text(va: int) -> bool:
    return _TEXT_BASE <= va < _TEXT_BASE + 0x10_0000


_SYMBOL_STARTS = frozenset(
    _callback_va(name, member) for name in _CHILDREN for member in _CALLBACK_OFFS
)


# --- BTF -------------------------------------------------------------------


def _btf(
    *,
    inline_name: bool = False,
    rb_subdir: bool = True,
    with_afinfo: bool = True,
    with_pde_seq_ops: bool = True,
    with_seq_operations: bool = True,
) -> BTFTypeTable:
    """BTF for net / proc_dir_entry / rb_root / rb_node / *_seq_afinfo / seq_operations."""
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name=""),
        BTFType(id=1, kind=BTFKind.INT, name="char", size=1, bits=8),
        BTFType(id=2, kind=BTFKind.CONST, name="", type_id=1),
        BTFType(id=3, kind=BTFKind.PTR, name="", type_id=2),  # const char *
        BTFType(id=4, kind=BTFKind.ARRAY, name="", elem_type=1, nelems=0),  # char[]
        BTFType(
            id=5,
            kind=BTFKind.STRUCT,
            name="rb_node",
            size=24,
            members=[
                BTFMember("__rb_parent_color", 0, 0),
                BTFMember("rb_right", 0, _RB_RIGHT * 8),
                BTFMember("rb_left", 0, _RB_LEFT * 8),
            ],
        ),
        BTFType(
            id=6,
            kind=BTFKind.STRUCT,
            name="rb_root",
            size=8,
            members=[
                BTFMember("rb_node", 0, 0),
            ],
        ),
        BTFType(id=7, kind=BTFKind.PTR, name="", type_id=8),  # proc_dir_entry *
        BTFType(
            id=8,
            kind=BTFKind.STRUCT,
            name="proc_dir_entry",
            size=192,
            members=[
                BTFMember("data", 0, _DATA_OFF * 8),
                BTFMember("subdir", 6 if rb_subdir else 7, _SUBDIR_OFF * 8),
                BTFMember("subdir_node", 5, _SUBDIR_NODE_OFF * 8),
                BTFMember("name", 4 if inline_name else 3, _NAME_OFF * 8),
                *(
                    [BTFMember("", 13, _SEQ_OPS_OFF * 8, is_anonymous=True)]
                    if with_pde_seq_ops
                    else []
                ),
            ],
        ),
        BTFType(
            id=9,
            kind=BTFKind.STRUCT,
            name="net",
            size=4096,
            members=[
                BTFMember("proc_net", 7, _PROC_NET_OFF * 8),
            ],
        ),
        BTFType(id=10, kind=BTFKind.INT, name="short unsigned int", size=2, bits=16),
        BTFType(id=11, kind=BTFKind.TYPEDEF, name="sa_family_t", type_id=10),
        BTFType(id=12, kind=BTFKind.PTR, name="", type_id=0),
        BTFType(
            id=13,
            kind=BTFKind.UNION,
            name="",
            size=8,
            members=[
                BTFMember("seq_ops", 12, 0),
                BTFMember("single_show", 12, 0),
            ],
        ),
    ]
    if with_seq_operations:
        types.append(
            BTFType(
                id=len(types),
                kind=BTFKind.STRUCT,
                name="seq_operations",
                size=32,
                members=[BTFMember(m, 12, off * 8) for m, off in _CALLBACK_OFFS.items()],
            )
        )
    if with_afinfo:
        for struct in ("tcp_seq_afinfo", "udp_seq_afinfo"):
            types.append(
                BTFType(
                    id=len(types),
                    kind=BTFKind.STRUCT,
                    name=struct,
                    size=16,
                    members=[BTFMember("family", 11, 0)],
                )
            )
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
    mem.ptrs[node + _RB_RIGHT] = _store_tree(mem, indices[mid + 1 :])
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
    mem.ptrs[pde + _SEQ_OPS_OFF] = _ops_va(name)
    for member, offset in _CALLBACK_OFFS.items():
        mem.ptrs[_ops_va(name) + offset] = _callback_va(name, member)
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
    mem: _Memory,
    btf: BTFTypeTable | None = None,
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


# --- *_seq_ops -------------------------------------------------------------


def _recover_ops(
    mem: _Memory,
    btf: BTFTypeTable | None = None,
    *,
    starts: frozenset[int] | None = None,
) -> ProcNetObjects:
    return recover_seq_ops(
        _INIT_NET,
        btf_table=btf if btf is not None else _btf(),
        read_ptr_at_va=mem.ptrs.get,
        read_bytes_at_va=mem.read_bytes,
        in_image=_in_image,
        is_kernel_text=_is_text,
        text_symbol_starts=starts,
    )


def _expected_ops() -> dict[str, int]:
    return {symbol: _ops_va(name) for name, symbol in SEQ_OPS_BY_PROC_NAME.items()}


class TestSeqOps:
    def test_all_nine_found(self) -> None:
        result = _recover_ops(_memory(), starts=_SYMBOL_STARTS)
        assert result.found == _expected_ops()
        assert result.refused == {}
        assert result.module_resident == {}

    def test_symbol_tuple_omits_tcp_seq_ops(self) -> None:
        assert len(SEQ_OPS_SYMBOLS) == 9
        assert "tcp_seq_ops" not in SEQ_OPS_SYMBOLS
        assert SEQ_OPS_BY_PROC_NAME["tcp"] == "tcp4_seq_ops"

    def test_symbol_starts_are_optional(self) -> None:
        assert _recover_ops(_memory()).found == _expected_ops()

    def test_result_is_frozen(self) -> None:
        result = _recover_ops(_memory())
        with pytest.raises(dataclasses.FrozenInstanceError):
            result.found = {}  # type: ignore[misc]

    def test_pde_seq_ops_absent_in_btf_refuses_all(self) -> None:
        result = _recover_ops(_memory(), _btf(with_pde_seq_ops=False))
        assert result.found == {}
        assert set(result.refused) == set(SEQ_OPS_SYMBOLS)
        assert all("no proc_dir_entry.seq_ops" in r for r in result.refused.values())

    def test_seq_operations_absent_in_btf_refuses_all(self) -> None:
        result = _recover_ops(_memory(), _btf(with_seq_operations=False))
        assert result.found == {}
        assert all("struct seq_operations" in r for r in result.refused.values())

    def test_callback_not_text_refused(self) -> None:
        mem = _memory()
        mem.ptrs[_ops_va("tcp") + _CALLBACK_OFFS["show"]] = _afinfo_va("tcp")
        result = _recover_ops(mem)
        assert result.refused["tcp4_seq_ops"] == (
            f"/proc/net/tcp seq_ops {_ops_va('tcp'):#x}: "
            f".show {_afinfo_va('tcp'):#x} is not kernel text"
        )
        assert len(result.found) == 8

    def test_callback_not_symbol_start_refused(self) -> None:
        mem = _memory()
        mem.ptrs[_ops_va("udp6") + _CALLBACK_OFFS["next"]] = _callback_va("udp6", "next") + 4
        result = _recover_ops(mem, starts=_SYMBOL_STARTS)
        assert ".next" in result.refused["udp6_seq_ops"]
        assert result.refused["udp6_seq_ops"].endswith("is not a text symbol start")
        assert len(result.found) == 8

    def test_null_callback_refused(self) -> None:
        mem = _memory()
        mem.ptrs[_ops_va("arp") + _CALLBACK_OFFS["stop"]] = 0
        assert ".stop is NULL" in _recover_ops(mem).refused["arp_seq_ops"]

    def test_unreadable_callback_refused(self) -> None:
        mem = _memory()
        del mem.ptrs[_ops_va("raw") + _CALLBACK_OFFS["start"]]
        assert ".start could not be read" in _recover_ops(mem).refused["raw_seq_ops"]

    def test_module_resident_refused_and_reported(self) -> None:
        mem = _memory()
        mem.ptrs[_pde(_CHILDREN.index("packet")) + _SEQ_OPS_OFF] = _MODULE_VA
        result = _recover_ops(mem)
        assert result.refused["packet_seq_ops"] == (
            f"/proc/net/packet seq_ops {_MODULE_VA:#x} lives outside the kernel image "
            "(module-resident, e.g. ipv6 or af_packet built as a module)"
        )
        assert result.module_resident == {"packet_seq_ops": _MODULE_VA}
        assert "packet_seq_ops" not in result.found

    def test_null_and_unreadable_seq_ops_pointer_refused(self) -> None:
        mem = _memory()
        mem.ptrs[_pde(_CHILDREN.index("unix")) + _SEQ_OPS_OFF] = 0
        del mem.ptrs[_pde(_CHILDREN.index("raw6")) + _SEQ_OPS_OFF]
        result = _recover_ops(mem)
        assert result.refused["unix_seq_ops"] == "/proc/net/unix has a NULL seq_ops pointer"
        assert "could not be read" in result.refused["raw6_seq_ops"]

    def test_missing_entry_refused_individually(self) -> None:
        names = tuple(n for n in _CHILDREN if n != "packet")
        result = _recover_ops(_memory(names))
        assert result.refused == {"packet_seq_ops": "no /proc/net/packet entry under init_net"}

    def test_walk_failure_refuses_all(self) -> None:
        mem = _memory()
        del mem.ptrs[_INIT_NET + _PROC_NET_OFF]
        result = _recover_ops(mem)
        assert set(result.refused) == set(SEQ_OPS_SYMBOLS)
        assert all("could not be walked" in r for r in result.refused.values())

    def test_resolve_from_walk_refusal_string(self) -> None:
        result = resolve_seq_ops(
            "walk refused",
            btf_table=_btf(),
            read_ptr_at_va=dict[int, int]().get,
            in_image=_in_image,
            is_kernel_text=_is_text,
            text_symbol_starts=None,
        )
        assert result.refused == dict.fromkeys(SEQ_OPS_SYMBOLS, "walk refused")

    def test_symbols_limit_the_classification(self) -> None:
        mem = _memory()
        walk = walk_proc_net(
            _INIT_NET,
            btf_table=_btf(),
            read_ptr_at_va=mem.ptrs.get,
            read_bytes_at_va=mem.read_bytes,
        )
        result = resolve_seq_ops(
            walk,
            btf_table=_btf(),
            read_ptr_at_va=mem.ptrs.get,
            in_image=_in_image,
            is_kernel_text=_is_text,
            text_symbol_starts=_SYMBOL_STARTS,
            symbols=frozenset({"udp_seq_ops"}),
        )
        assert result.found == {"udp_seq_ops": _expected_ops()["udp_seq_ops"]}
        assert result.refused == {}

    def test_refuse_names_each_symbol_once(self) -> None:
        assert proc_net._refuse(("a", "b"), "why") == {"a": "why", "b": "why"}
        assert proc_net._refuse_all("x") == dict.fromkeys(SEQ_AFINFO_SYMBOLS, "x")
        assert proc_net._refuse_all_seq_ops("y") == dict.fromkeys(SEQ_OPS_SYMBOLS, "y")


class TestSharedWalk:
    def test_walk_lists_pde_per_name(self) -> None:
        mem = _memory()
        walk = walk_proc_net(
            _INIT_NET,
            btf_table=_btf(),
            read_ptr_at_va=mem.ptrs.get,
            read_bytes_at_va=mem.read_bytes,
        )
        assert isinstance(walk, ProcNetWalk)
        assert walk.children["tcp"] == (_pde(_CHILDREN.index("tcp")),)
        assert walk.data_offset == _DATA_OFF

    def test_combined_recovery_walks_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[int | None] = []

        def counting(root: int | None, **kwargs: Any) -> tuple[int, ...] | None:
            calls.append(root)
            return walk_rbtree(root, **kwargs)

        monkeypatch.setattr(proc_net, "walk_rbtree", counting)
        mem = _memory()
        afinfo, ops = recover_proc_net_objects(
            _INIT_NET,
            btf_table=_btf(),
            read_ptr_at_va=mem.ptrs.get,
            read_bytes_at_va=mem.read_bytes,
            read_u16_at_va=mem.u16s.get,
            in_image=_in_image,
            is_kernel_text=_is_text,
            text_symbol_starts=_SYMBOL_STARTS,
        )
        assert len(calls) == 1
        assert afinfo.found == _expected()
        assert ops.found == _expected_ops()

    def test_afinfo_module_resident_is_reported(self) -> None:
        mem = _memory()
        mem.ptrs[_pde(_CHILDREN.index("tcp6")) + _DATA_OFF] = _MODULE_VA
        afinfo, _ = recover_proc_net_objects(
            _INIT_NET,
            btf_table=_btf(),
            read_ptr_at_va=mem.ptrs.get,
            read_bytes_at_va=mem.read_bytes,
            read_u16_at_va=mem.u16s.get,
            in_image=_in_image,
            is_kernel_text=_is_text,
            text_symbol_starts=None,
        )
        assert afinfo.module_resident == {"tcp6_seq_afinfo": _MODULE_VA}
        assert "module-resident" in afinfo.refused["tcp6_seq_afinfo"]


class TestSeqOperationsHelpers:
    """R4: the callback layout and read shared with the module route."""

    def test_offsets_follow_btf_member_order(self) -> None:
        offsets = seq_operations_offsets(_btf())
        assert offsets is not None
        assert [member for member, _ in offsets] == list(SEQ_OPERATIONS_MEMBERS)

    def test_callbacks_need_all_four_non_null(self) -> None:
        values = {0x100: 1, 0x108: 2, 0x110: 3, 0x118: 4}
        callbacks = (("start", 0), ("stop", 8), ("next", 0x10), ("show", 0x18))
        assert read_seq_ops_callbacks(0x100, callbacks, values.get) == (1, 2, 3, 4)
        values[0x118] = 0
        assert read_seq_ops_callbacks(0x100, callbacks, values.get) is None
