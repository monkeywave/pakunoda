"""R249: the mount-hash xref route's whole-body sweep fallback and its tie-break.

Measured on a Pixel 7 Android 6.1 AArch64 (Clang) image: the default AArch64
decoder stops `get_mountpoint` at an unconditional ``b`` it takes for a tail
call, so the ``mp_*`` loads past it are never seen. The fallback sweeps the
same body (`ArchDefinition.sweep_data_references`), which also sees a
`kmalloc_caches` load; the tie-break keeps only a closed ``hlist_head`` array
whose chains hold `struct mountpoint` nodes.

The bodies below are real AArch64 encodings run through the real decoders:
``b`` over a ``nop``, then ``adrp``/``ldr`` pairs for each load, then ``ret``.
Memory and BTF come from the established `test_mount_hash` world.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.recovery import mount_hash
from pakunoda.recovery.mount_hash import (
    MOUNT_HASHTABLE,
    MOUNTPOINT_HASHTABLE,
    MountHashMemory,
    recover_mount_hashtables,
)
from pakunoda.recovery.mount_hash_scan import TableKind, bucket_layout
from tests.unit.recovery.test_mount_hash import (
    _HEAP,
    _MEASURED,
    _MP_TABLE,
    _btf,
    _is_la57_heap,
    _Mem,
    _world,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.parsers.btf.parser import BTFTypeTable

_ARCH = AArch64Arch()
_GET_MOUNTPOINT_VA = 0xFFFF_FFFF_B76A_5C00
_LOOKUP_MNT_VA = 0xFFFF_FFFF_B76A_6000

#: A `kmalloc_caches`-like variable: a pointer to an array of `kmem_cache *`.
_KMALLOC_CACHES = _MEASURED[MOUNTPOINT_HASHTABLE] + 0x100
_KMALLOC_ARRAY = _HEAP + 0x20_0000
_KMEM_CACHE = _HEAP + 0x30_0000

_MP_LOADS = (
    (_MEASURED["mp_hash_shift"], 4),
    (_MEASURED["mp_hash_mask"], 4),
    (_MEASURED[MOUNTPOINT_HASHTABLE], 8),
)
_M_LOADS = (
    (_MEASURED["m_hash_shift"], 4),
    (_MEASURED["m_hash_mask"], 4),
    (_MEASURED[MOUNT_HASHTABLE], 8),
)


def _adrp(rd: int, pc: int, target: int) -> int:
    imm = ((target >> 12) - (pc >> 12)) & 0x1F_FFFF
    return 0x9000_0000 | ((imm & 3) << 29) | ((imm >> 2) << 5) | rd


def _ldr(rt: int, rn: int, target: int, width: int) -> int:
    base = 0xB940_0000 if width == 4 else 0xF940_0000
    return base | (((target & 0xFFF) // width) << 10) | (rn << 5) | rt


def _body(va: int, loads: tuple[tuple[int, int], ...], *, branch_first: bool) -> bytes:
    """``[b +8; nop;] (adrp x8; ldr) per load; ret`` encoded at *va*."""
    words = [0x1400_0002, 0xD503_201F] if branch_first else []
    for index, (target, width) in enumerate(loads):
        pc = va + 4 * len(words)
        words += [_adrp(8, pc, target), _ldr(9 + index, 8, target, width)]
    words.append(0xD65F_03C0)
    return b"".join(struct.pack("<I", w) for w in words)


def _plant_kmalloc_caches(mem: _Mem) -> None:
    """`kmalloc_caches[]`: heap `kmem_cache` pointers whose +8 is a flags word."""
    mem.put_ptr(_KMALLOC_CACHES, _KMALLOC_ARRAY)
    for index in range(1, 12):
        cache = _KMEM_CACHE + index * 0x100
        mem.put_ptr(_KMALLOC_ARRAY + index * 8, cache)
        mem.put_ptr(cache + 8, 0x4000_0000)
        mem.put_ptr(cache + 16, _HEAP + 0xB0000)
        mem.put_u32(cache + 32, 1)


class _Spy:
    """A decoder wrapper that records every body it was asked to decode."""

    def __init__(self, decode: Callable[[bytes, int], DecodedFunction]) -> None:
        self.decode = decode
        self.calls: list[int] = []

    def __call__(self, code: bytes, va: int) -> DecodedFunction:
        self.calls.append(va)
        return self.decode(code, va)


def _recover(
    mem: _Mem,
    mp_loads: tuple[tuple[int, int], ...],
    *,
    branch_first: bool = True,
    sweep: Callable[[bytes, int], DecodedFunction] | None = None,
    btf: BTFTypeTable | None = None,
) -> tuple[dict[str, int], dict[str, str]]:
    bodies = {
        "__lookup_mnt": (_body(_LOOKUP_MNT_VA, _M_LOADS, branch_first=False), _LOOKUP_MNT_VA),
        "get_mountpoint": (
            _body(_GET_MOUNTPOINT_VA, mp_loads, branch_first=branch_first),
            _GET_MOUNTPOINT_VA,
        ),
    }
    return recover_mount_hashtables(
        btf_table=btf,
        read_function=bodies.get,
        decode=_ARCH.decode_data_references,
        memory=MountHashMemory(
            read_ptr_at_va=mem.read_ptr,
            read_u32_at_va=mem.read_u32,
            is_table_pointer=_is_la57_heap,
            read_window_bytes=mem.read_window,
            pointer_size=8,
            byte_order="<",
        ),
        scan_window=None,
        sweep=sweep,
    )


class TestDefaultDecodeUnchanged:
    def test_unique_default_answer_never_sweeps(self) -> None:
        spy = _Spy(_ARCH.sweep_data_references)
        found, notes = _recover(_world(), _MP_LOADS, branch_first=False, sweep=spy, btf=_btf())
        assert found == _MEASURED
        assert spy.calls == []
        assert notes[MOUNTPOINT_HASHTABLE] == "xref:get_mountpoint"

    def test_output_identical_with_and_without_the_sweep(self) -> None:
        mem = _world()
        _plant_kmalloc_caches(mem)
        without = _recover(mem, _MP_LOADS, branch_first=False)
        with_sweep = _recover(
            mem, _MP_LOADS, branch_first=False, sweep=_ARCH.sweep_data_references, btf=_btf()
        )
        assert with_sweep == without

    def test_a_default_tie_is_what_lets_the_sweep_run(self) -> None:
        mem = _world()
        _plant_kmalloc_caches(mem)
        loads = (*_MP_LOADS, (_KMALLOC_CACHES, 8))
        found, _ = _recover(mem, loads, branch_first=False)
        assert MOUNTPOINT_HASHTABLE not in found
        swept, notes = _recover(
            mem, loads, branch_first=False, sweep=_ARCH.sweep_data_references, btf=_btf()
        )
        assert swept == _MEASURED
        assert notes[MOUNTPOINT_HASHTABLE] == "xref-sweep:get_mountpoint"

    def test_without_a_sweep_the_tail_branch_hides_the_family(self) -> None:
        found, notes = _recover(_world(), _MP_LOADS)
        assert MOUNTPOINT_HASHTABLE not in found
        assert "sweep fallback" not in notes[MOUNTPOINT_HASHTABLE]


class TestSweepFallback:
    def test_sweep_finds_the_loads_past_the_branch(self) -> None:
        found, notes = _recover(_world(), _MP_LOADS, sweep=_ARCH.sweep_data_references, btf=_btf())
        assert found == _MEASURED
        assert notes[MOUNTPOINT_HASHTABLE] == "xref-sweep:get_mountpoint"
        assert notes[MOUNT_HASHTABLE] == "xref:__lookup_mnt"

    def test_sweep_without_btf_layout_withholds(self) -> None:
        found, notes = _recover(_world(), _MP_LOADS, sweep=_ARCH.sweep_data_references)
        assert MOUNTPOINT_HASHTABLE not in found
        assert "BTF lacks" in notes[MOUNTPOINT_HASHTABLE]

    def test_no_function_to_sweep(self) -> None:
        mem = _world()
        result = recover_mount_hashtables(
            btf_table=_btf(),
            read_function=lambda _name: None,
            decode=_ARCH.decode_data_references,
            memory=MountHashMemory(
                read_ptr_at_va=mem.read_ptr,
                read_u32_at_va=mem.read_u32,
                is_table_pointer=_is_la57_heap,
                read_window_bytes=mem.read_window,
                pointer_size=8,
                byte_order="<",
            ),
            scan_window=None,
            sweep=_ARCH.sweep_data_references,
        )
        assert result[0] == {}
        assert "no function to sweep" in result[1][MOUNTPOINT_HASHTABLE]


class TestTieBreak:
    def test_kmalloc_caches_tie_is_broken_for_the_mountpoint_table(self) -> None:
        mem = _world()
        _plant_kmalloc_caches(mem)
        loads = (*_MP_LOADS, (_KMALLOC_CACHES, 8))
        found, _ = _recover(mem, loads, sweep=_ARCH.sweep_data_references, btf=_btf())
        assert found[MOUNTPOINT_HASHTABLE] == _MEASURED[MOUNTPOINT_HASHTABLE]

    def test_the_same_tie_is_refused_by_the_default_classifier(self) -> None:
        mem = _world()
        _plant_kmalloc_caches(mem)
        refs = _ARCH.sweep_data_references(
            _body(_GET_MOUNTPOINT_VA, (*_MP_LOADS, (_KMALLOC_CACHES, 8)), branch_first=True),
            _GET_MOUNTPOINT_VA,
        ).refs
        reads = mount_hash._Reads(mem.read_ptr, mem.read_u32, _is_la57_heap, 8)
        found, why = mount_hash._classify_refs(refs, reads, "test")
        assert found is None
        assert why == "2 pointer-width loads hold a table pointer"

    def test_kmalloc_caches_alone_is_refused(self) -> None:
        mem = _world()
        _plant_kmalloc_caches(mem)
        loads = (_MP_LOADS[0], _MP_LOADS[1], (_KMALLOC_CACHES, 8))
        found, notes = _recover(mem, loads, sweep=_ARCH.sweep_data_references, btf=_btf())
        assert MOUNTPOINT_HASHTABLE not in found
        assert "0 pointer-width loads" in notes[MOUNTPOINT_HASHTABLE]

    def test_a_mount_table_is_the_wrong_kind_for_the_mountpoint_family(self) -> None:
        loads = (*_MP_LOADS, (_MEASURED[MOUNT_HASHTABLE], 8))
        found, _ = _recover(_world(), loads, sweep=_ARCH.sweep_data_references, btf=_btf())
        assert found[MOUNTPOINT_HASHTABLE] == _MEASURED[MOUNTPOINT_HASHTABLE]


class TestClosedHlistArray:
    def _reads(self, mem: _Mem) -> mount_hash._Reads:
        return mount_hash._Reads(mem.read_ptr, mem.read_u32, _is_la57_heap, 8)

    def test_closed_hash_array_passes(self) -> None:
        assert mount_hash._is_closed_hlist_array(_MP_TABLE, 8192, self._reads(_world()))

    def test_kmem_cache_pointer_array_fails(self) -> None:
        mem = _world()
        _plant_kmalloc_caches(mem)
        assert not mount_hash._is_closed_hlist_array(_KMALLOC_ARRAY, 16, self._reads(mem))

    def test_one_open_slot_fails(self) -> None:
        mem = _world()
        mem.put_ptr(_MP_TABLE + 9 * 8, _HEAP + 0x70000)  # pprev left NULL
        assert not mount_hash._is_closed_hlist_array(_MP_TABLE, 8192, self._reads(mem))

    def test_unreadable_slot_fails(self) -> None:
        reads = mount_hash._Reads(lambda _va: None, lambda _va: None, _is_la57_heap, 8)
        assert not mount_hash._is_closed_hlist_array(_MP_TABLE, 4, reads)

    def test_null_table_pointer_is_not_a_family_table(self) -> None:
        mem = _world()
        layout = bucket_layout(_btf())
        assert layout is not None
        assert not mount_hash._is_family_table(
            _KMALLOC_CACHES,
            _MEASURED["mp_hash_mask"],
            TableKind.MOUNTPOINT,
            layout,
            self._reads(mem),
        )
