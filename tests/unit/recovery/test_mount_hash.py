"""Tests for recovering the fs/namespace.c mount hash tables.

The xref route runs the real x86_64 decoder over the real `__lookup_mnt` body
measured on a 6.1 LA57 dump (loaded at 0xffffffffb76a5c40). The same bytes
loaded 8 bytes lower stand in for `lookup_mountpoint`: every RIP-relative
target moves by -8 and lands on the ``mp_*`` triple, which matches the
measured layout (mountpoint_hashtable@+0, mount_hashtable@+8, mp pair @+0x10,
m pair @+0x18).

Memory is a sparse byte map plus a contiguous data window; unset bytes read
as zero. Heap pointers live in the LA57 direct map (0xff30...), which a
``0xffff8...`` prefix test would reject -- the predicate is always injected.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.mount_hash import (
    ALL_NAMES,
    MOUNT_HASHTABLE,
    MOUNTPOINT_HASHTABLE,
    SCAN_NOTE,
    MountHashMemory,
    recover_mount_hashtables,
)
from pakunoda.recovery.mount_hash_scan import (
    BucketReads,
    TableKind,
    bucket_layout,
    classify_table,
    find_clusters,
    is_shift_mask,
    pointer_format,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.data_refs import DecodedFunction

_LOOKUP_MNT = bytes.fromhex(
    "48 89 fa 48 89 f0 8b 0d 5c cd c0 01 48 c1 ea 06 48 c1 e8 06 48 01 d0 48 89 c2"
    " 48 d3 ea 48 01 d0 48 8b 15 31 cd c0 01 23 05 3f cd c0 01 48 8d 04 c2 48 8b 00"
    " 48 85 c0 74 13 48 8b 48 10 48 8d 51 20 48 39 d7 75 eb 48 39 70 18 75 e5 c3"
)
_LOOKUP_MNT_VA = 0xFFFF_FFFF_B76A_5C40
_LOOKUP_MOUNTPOINT_VA = _LOOKUP_MNT_VA - 8

_BASE = 0xFFFF_FFFF_B92B_2990  # mountpoint_hashtable in the measured layout
_MEASURED = {
    MOUNTPOINT_HASHTABLE: _BASE,
    MOUNT_HASHTABLE: _BASE + 0x8,
    "mp_hash_shift": _BASE + 0x10,
    "mp_hash_mask": _BASE + 0x14,
    "m_hash_shift": _BASE + 0x18,
    "m_hash_mask": _BASE + 0x1C,
}
_DECOY = _BASE - 8  # an adjacent kmem_cache pointer such as mnt_cache

_WINDOW = (_BASE - 0x1000, _BASE + 0x1000)

_MOUNT_TABLE = 0xFF30_8FEF_8016_0000
_MP_TABLE = 0xFF30_8FEF_8015_0000
_HEAP = 0xFF30_8FEF_9000_0000


def _is_la57_heap(va: int) -> bool:
    return 0xFF30_0000_0000_0000 <= va < 0xFF40_0000_0000_0000


def _is_4level_heap(va: int) -> bool:
    return 0xFFFF_8800_0000_0000 <= va < 0xFFFF_C900_0000_0000


class _Mem:
    """Sparse little/big-endian memory with a contiguous image data window."""

    def __init__(self, byte_order: str = "<") -> None:
        self.order = byte_order
        self.window = bytearray(_WINDOW[1] - _WINDOW[0])
        self.sparse: dict[int, int] = {}

    def write(self, va: int, data: bytes) -> None:
        if _WINDOW[0] <= va < _WINDOW[1]:
            off = va - _WINDOW[0]
            self.window[off : off + len(data)] = data
            return
        for i, b in enumerate(data):
            self.sparse[va + i] = b

    def read(self, va: int, length: int) -> bytes:
        if _WINDOW[0] <= va and va + length <= _WINDOW[1]:
            off = va - _WINDOW[0]
            return bytes(self.window[off : off + length])
        return bytes(self.sparse.get(va + i, 0) for i in range(length))

    def put_ptr(self, va: int, value: int) -> None:
        self.write(va, struct.pack(self.order + "Q", value))

    def put_u32(self, va: int, value: int) -> None:
        self.write(va, struct.pack(self.order + "I", value))

    def read_ptr(self, va: int) -> int | None:
        return int(struct.unpack(self.order + "Q", self.read(va, 8))[0])

    def read_u32(self, va: int) -> int | None:
        return int(struct.unpack(self.order + "I", self.read(va, 4))[0])

    def read_window(self, va: int, length: int) -> bytes | None:
        lo, hi = max(va, _WINDOW[0]), min(va + length, _WINDOW[1])
        return self.read(lo, hi - lo) if lo < hi else None


def _m(name: str, type_id: int, byte_offset: int) -> BTFMember:
    return BTFMember(name=name, type_id=type_id, bit_offset=byte_offset * 8)


def _btf() -> BTFTypeTable:
    """6.1-shaped `struct mount` / `struct mountpoint` / `struct vfsmount`."""
    return BTFTypeTable(
        [
            BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
            BTFType(id=1, kind=BTFKind.INT, name="int", size=4),
            BTFType(
                id=2,
                kind=BTFKind.STRUCT,
                name="hlist_node",
                size=16,
                members=[_m("next", 0, 0), _m("pprev", 0, 8)],
            ),
            BTFType(
                id=3,
                kind=BTFKind.STRUCT,
                name="vfsmount",
                size=32,
                members=[_m("mnt_root", 0, 0), _m("mnt_sb", 0, 8), _m("mnt_flags", 1, 16)],
            ),
            BTFType(
                id=4,
                kind=BTFKind.STRUCT,
                name="mount",
                size=320,
                members=[
                    _m("mnt_hash", 2, 0),
                    _m("mnt_parent", 0, 16),
                    _m("mnt_mountpoint", 0, 24),
                    _m("mnt", 3, 32),
                ],
            ),
            BTFType(
                id=5,
                kind=BTFKind.STRUCT,
                name="mountpoint",
                size=40,
                members=[
                    _m("m_hash", 2, 0),
                    _m("m_dentry", 0, 16),
                    _m("m_list", 0, 24),
                    _m("m_count", 1, 32),
                ],
            ),
        ]
    )


def _plant_vars(mem: _Mem, layout: dict[str, int], *, shift: int = 13) -> None:
    mask = (1 << shift) - 1
    mem.put_ptr(layout[MOUNT_HASHTABLE], _MOUNT_TABLE)
    mem.put_ptr(layout[MOUNTPOINT_HASHTABLE], _MP_TABLE)
    for prefix in ("m", "mp"):
        mem.put_u32(layout[f"{prefix}_hash_shift"], shift)
        mem.put_u32(layout[f"{prefix}_hash_mask"], mask)


def _plant_mounts(mem: _Mem, table: int, buckets: tuple[int, ...] = (3, 100, 500)) -> None:
    for i, bucket in enumerate(buckets):
        node = _HEAP + i * 0x1000
        mem.put_ptr(table + bucket * 8, node)
        mem.put_ptr(node + 8, table + bucket * 8)  # pprev
        mem.put_ptr(node + 16, _HEAP + 0x80000)  # mnt_parent
        mem.put_ptr(node + 32, _HEAP + 0x90000)  # mnt.mnt_root
        mem.put_ptr(node + 40, _HEAP + 0xA0000)  # mnt.mnt_sb


def _plant_mountpoints(mem: _Mem, table: int, buckets: tuple[int, ...] = (7, 42)) -> None:
    for i, bucket in enumerate(buckets):
        node = _HEAP + 0x40000 + i * 0x1000
        mem.put_ptr(table + bucket * 8, node)
        mem.put_ptr(node + 8, table + bucket * 8)  # pprev
        mem.put_ptr(node + 16, _HEAP + 0xB0000)  # m_dentry
        mem.put_u32(node + 32, 1)  # m_count


def _world(byte_order: str = "<", layout: dict[str, int] | None = None) -> _Mem:
    mem = _Mem(byte_order)
    _plant_vars(mem, layout or _MEASURED)
    mem.put_ptr(_DECOY, _HEAP + 0xC0000)
    _plant_mounts(mem, _MOUNT_TABLE)
    _plant_mountpoints(mem, _MP_TABLE)
    return mem


def _functions(*names: str) -> Callable[[str], tuple[bytes, int] | None]:
    bodies = {
        "__lookup_mnt": (_LOOKUP_MNT, _LOOKUP_MNT_VA),
        "lookup_mountpoint": (_LOOKUP_MNT, _LOOKUP_MOUNTPOINT_VA),
        "get_mountpoint": (_LOOKUP_MNT, _LOOKUP_MOUNTPOINT_VA),
    }
    return lambda name: bodies[name] if name in names else None


def _recover(
    mem: _Mem,
    *,
    functions: tuple[str, ...] = ("__lookup_mnt", "lookup_mountpoint"),
    scan: bool = False,
    btf: BTFTypeTable | None = None,
    predicate: Callable[[int], bool] = _is_la57_heap,
    byte_order: str = "<",
) -> tuple[dict[str, int], dict[str, str]]:
    decode: Callable[[bytes, int], DecodedFunction] = X86_64Arch().decode_data_references
    return recover_mount_hashtables(
        btf_table=btf,
        read_function=_functions(*functions) if functions else None,
        decode=decode if functions else None,
        memory=MountHashMemory(
            read_ptr_at_va=mem.read_ptr,
            read_u32_at_va=mem.read_u32,
            is_table_pointer=predicate,
            read_window_bytes=mem.read_window,
            pointer_size=8,
            byte_order=byte_order,
        ),
        scan_window=_WINDOW if scan else None,
    )


class TestXrefRoute:
    def test_both_families_found(self) -> None:
        found, notes = _recover(_world())
        assert found == _MEASURED
        assert notes["m_hash_mask"] == "xref:__lookup_mnt"
        assert notes[MOUNTPOINT_HASHTABLE] == "xref:lookup_mountpoint"

    def test_get_mountpoint_stands_in_for_an_inlined_lookup_mountpoint(self) -> None:
        found, notes = _recover(_world(), functions=("__lookup_mnt", "get_mountpoint"))
        assert found == _MEASURED
        assert notes["mp_hash_shift"] == "xref:get_mountpoint"
        assert "lookup_mountpoint: no text symbol" not in notes["mp_hash_shift"]

    def test_shift_and_mask_are_classified_by_value_not_order(self) -> None:
        mem = _world()
        mem.put_u32(_MEASURED["m_hash_shift"], 8191)  # first load now reads the mask
        mem.put_u32(_MEASURED["m_hash_mask"], 13)
        found, _ = _recover(mem)
        assert found["m_hash_shift"] == _MEASURED["m_hash_mask"]
        assert found["m_hash_mask"] == _MEASURED["m_hash_shift"]

    def test_invariant_violation_refuses_the_family(self) -> None:
        mem = _world()
        mem.put_u32(_MEASURED["m_hash_mask"], 8190)
        found, notes = _recover(mem)
        assert set(found) == {MOUNTPOINT_HASHTABLE, "mp_hash_shift", "mp_hash_mask"}
        assert "0 4-byte load pairs" in notes[MOUNT_HASHTABLE]

    def test_image_va_table_pointer_is_refused(self) -> None:
        mem = _world()
        mem.put_ptr(_MEASURED[MOUNT_HASHTABLE], 0xFFFF_FFFF_B900_0000)
        found, notes = _recover(mem)
        assert MOUNT_HASHTABLE not in found and "m_hash_shift" not in found
        assert "0 pointer-width loads hold a table pointer" in notes[MOUNT_HASHTABLE]

    def test_la57_values_fail_a_four_level_prefix_predicate(self) -> None:
        found, _ = _recover(_world(), predicate=_is_4level_heap)
        assert found == {}

    def test_shared_address_between_families_refuses_both(self) -> None:
        both_mnt = ("__lookup_mnt", "get_mountpoint")
        bodies = dict.fromkeys(both_mnt, (_LOOKUP_MNT, _LOOKUP_MNT_VA))
        found, notes = recover_mount_hashtables(
            btf_table=None,
            read_function=bodies.get,
            decode=X86_64Arch().decode_data_references,
            memory=MountHashMemory(
                read_ptr_at_va=_world().read_ptr,
                read_u32_at_va=_world().read_u32,
                is_table_pointer=_is_la57_heap,
                read_window_bytes=lambda va, n: None,
                pointer_size=8,
                byte_order="<",
            ),
            scan_window=None,
        )
        assert found == {}
        assert all("shared address" in notes[n] for n in ALL_NAMES)


class TestScanRoute:
    def test_missing_functions_fall_back_to_the_scan(self) -> None:
        found, notes = _recover(_world(), functions=("unrelated",), scan=True, btf=_btf())
        assert found == {
            MOUNT_HASHTABLE: _MEASURED[MOUNT_HASHTABLE],
            MOUNTPOINT_HASHTABLE: _MEASURED[MOUNTPOINT_HASHTABLE],
        }
        assert "no text symbol" in notes["m_hash_shift"]
        assert notes[MOUNT_HASHTABLE].startswith("scan:")

    def test_decoy_heap_pointer_is_in_the_cluster_but_not_named(self) -> None:
        _, notes = _recover(_world(), functions=(), scan=True, btf=_btf())
        assert f"{_DECOY:#x}" in notes[SCAN_NOTE]

    def test_reordered_layout_is_still_named_by_bucket_contents(self) -> None:
        reordered = {
            "m_hash_mask": _BASE,
            "m_hash_shift": _BASE + 4,
            "mp_hash_shift": _BASE + 8,
            "mp_hash_mask": _BASE + 0xC,
            MOUNT_HASHTABLE: _BASE + 0x10,
            MOUNTPOINT_HASHTABLE: _BASE + 0x18,
        }
        found, _ = _recover(_world(layout=reordered), functions=(), scan=True, btf=_btf())
        assert found == {MOUNT_HASHTABLE: _BASE + 0x10, MOUNTPOINT_HASHTABLE: _BASE + 0x18}

    def test_no_btf_reports_the_cluster_but_withholds_names(self) -> None:
        found, notes = _recover(_world(), functions=(), scan=True, btf=None)
        assert found == {}
        assert "names withheld" in notes[SCAN_NOTE]

    def test_empty_buckets_leave_the_classifier_inconclusive(self) -> None:
        mem = _Mem()
        _plant_vars(mem, _MEASURED)
        found, notes = _recover(mem, functions=(), scan=True, btf=_btf())
        assert found == {}
        assert "0 mount and 0 mountpoint" in notes[SCAN_NOTE]

    def test_two_clusters_refuse(self) -> None:
        mem = _world()
        _plant_vars(mem, {k: v + 0x400 for k, v in _MEASURED.items()})
        found, notes = _recover(mem, functions=(), scan=True, btf=_btf())
        assert found == {}
        assert notes[SCAN_NOTE].startswith("2 clusters")

    def test_big_endian_scan(self) -> None:
        found, _ = _recover(_world(">"), functions=(), scan=True, btf=_btf(), byte_order=">")
        assert found[MOUNT_HASHTABLE] == _MEASURED[MOUNT_HASHTABLE]

    def test_little_endian_reader_misses_a_big_endian_cluster(self) -> None:
        mem = _world(">")
        assert find_clusters(_WINDOW, mem.read_window, _is_la57_heap, 8, "<") == []


class TestReconcile:
    def test_agreeing_routes_publish_all_six(self) -> None:
        found, notes = _recover(_world(), scan=True, btf=_btf())
        assert found == _MEASURED
        assert notes[MOUNT_HASHTABLE].endswith("corroborated by scan")

    def test_disagreeing_routes_refuse_everything(self) -> None:
        mem = _Mem()
        _plant_vars(mem, _MEASURED)
        _plant_mountpoints(mem, _MOUNT_TABLE)  # bucket contents contradict the xref
        _plant_mounts(mem, _MP_TABLE)
        found, notes = _recover(mem, scan=True, btf=_btf())
        assert found == {}
        assert all("disagree" in notes[n] for n in ALL_NAMES)

    def test_scan_cluster_that_excludes_the_xref_table_conflicts(self) -> None:
        mem = _world()
        mem.put_ptr(_MEASURED[MOUNT_HASHTABLE], 0)  # scan no longer sees this slot
        mem.put_ptr(_BASE + 0x20, _MOUNT_TABLE)
        bodies = {"__lookup_mnt": (_LOOKUP_MNT, _LOOKUP_MNT_VA)}
        found, notes = recover_mount_hashtables(
            btf_table=None,
            read_function=bodies.get,
            decode=X86_64Arch().decode_data_references,
            memory=MountHashMemory(
                read_ptr_at_va=lambda va: (
                    _MOUNT_TABLE if va == _MEASURED[MOUNT_HASHTABLE] else mem.read_ptr(va)
                ),
                read_u32_at_va=mem.read_u32,
                is_table_pointer=_is_la57_heap,
                read_window_bytes=mem.read_window,
                pointer_size=8,
                byte_order="<",
            ),
            scan_window=_WINDOW,
        )
        assert found == {}
        assert "outside the scan cluster" in notes[MOUNT_HASHTABLE]


class TestHelpers:
    @pytest.mark.parametrize(
        ("shift", "mask", "ok"),
        [
            (13, 8191, True),
            (1, 1, True),
            (31, 0x7FFF_FFFF, True),
            (0, 0, False),
            (32, 0xFFFF_FFFF, False),
            (13, 8190, False),
        ],
    )
    def test_is_shift_mask(self, shift: int, mask: int, ok: bool) -> None:
        assert is_shift_mask(shift, mask) is ok

    def test_pointer_format_rejects_unknown_width(self) -> None:
        with pytest.raises(ValueError, match="unsupported pointer size"):
            pointer_format("<", 2)

    def test_bucket_layout_needs_every_member(self) -> None:
        empty = BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="", size=0)])
        assert bucket_layout(empty) is None
        assert bucket_layout(None) is None

    def test_classify_table_kinds(self) -> None:
        mem = _world()
        layout = bucket_layout(_btf())
        assert layout is not None
        reads = BucketReads(mem.read_ptr, mem.read_u32, _is_la57_heap, 8)
        assert classify_table(_MOUNT_TABLE, 8192, layout, reads) is TableKind.MOUNT
        assert classify_table(_MP_TABLE, 8192, layout, reads) is TableKind.MOUNTPOINT
        assert classify_table(_HEAP + 0x500000, 8192, layout, reads) is TableKind.UNKNOWN

    def test_node_with_wrong_pprev_does_not_vote(self) -> None:
        mem = _world()
        for i in range(3):
            mem.put_ptr(_HEAP + i * 0x1000 + 8, 0)
        layout = bucket_layout(_btf())
        assert layout is not None
        reads = BucketReads(mem.read_ptr, mem.read_u32, _is_la57_heap, 8)
        assert classify_table(_MOUNT_TABLE, 8192, layout, reads) is TableKind.UNKNOWN

    def test_cluster_found_across_a_chunk_boundary(self) -> None:
        from pakunoda.recovery import mount_hash_scan

        mem = _world()
        start = _BASE + 0x10 - mount_hash_scan._CHUNK  # pairs straddle chunk two
        window = (start, _WINDOW[1])

        def reader(va: int, length: int) -> bytes | None:
            out = bytearray(length)
            lo, hi = max(va, _WINDOW[0]), min(va + length, _WINDOW[1])
            if lo < hi:
                out[lo - va : hi - va] = mem.read(lo, hi - lo)
            return bytes(out)

        clusters = find_clusters(window, reader, _is_la57_heap, 8, "<")
        assert len(clusters) == 1
        assert set(clusters[0].tables) == {_DECOY, _BASE, _BASE + 8}

    def test_unreadable_bucket_ends_the_sample(self) -> None:
        mem = _world()
        layout = bucket_layout(_btf())
        assert layout is not None
        reads = BucketReads(lambda va: None, mem.read_u32, _is_la57_heap, 8)
        assert classify_table(_MOUNT_TABLE, 8192, layout, reads) is TableKind.UNKNOWN

    def test_sample_stops_after_max_nodes(self) -> None:
        from pakunoda.recovery import mount_hash_scan

        mem = _Mem()
        _plant_mounts(mem, _MOUNT_TABLE, tuple(range(mount_hash_scan.MAX_NODES + 4)))
        _plant_mountpoints(mem, _MOUNT_TABLE, (mount_hash_scan.MAX_NODES + 10,))
        layout = bucket_layout(_btf())
        assert layout is not None
        reads = BucketReads(mem.read_ptr, mem.read_u32, _is_la57_heap, 8)
        # The contrary mountpoint node sits past the cap, so it never votes.
        assert classify_table(_MOUNT_TABLE, 8192, layout, reads) is TableKind.MOUNT

    def test_node_matching_both_shapes_does_not_vote(self) -> None:
        mem = _world()
        for i in range(3):
            mem.put_u32(_HEAP + i * 0x1000 + 32, 1)  # mnt_root low half reads as m_count
        layout = bucket_layout(_btf())
        assert layout is not None
        reads = BucketReads(mem.read_ptr, mem.read_u32, _is_la57_heap, 8)
        assert classify_table(_MOUNT_TABLE, 8192, layout, reads) is TableKind.UNKNOWN
