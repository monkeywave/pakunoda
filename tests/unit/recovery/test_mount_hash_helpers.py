"""Tests for the small helpers the R249 sweep fallback factored out."""

from __future__ import annotations

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.recovery import mount_hash
from pakunoda.recovery.mount_hash import MOUNTPOINT_HASHTABLE, SweepFallback
from pakunoda.recovery.mount_hash_scan import BucketReads, bucket_layout
from tests.unit.recovery.test_mount_hash import _btf, _is_la57_heap, _world
from tests.unit.recovery.test_mount_hash_r249 import _GET_MOUNTPOINT_VA, _MP_LOADS, _body

_ARCH = AArch64Arch()


class TestBucketReads:
    def test_carries_every_read_and_the_pointer_size(self) -> None:
        mem = _world()
        reads = mount_hash._Reads(mem.read_ptr, mem.read_u32, _is_la57_heap, 8)
        assert mount_hash._bucket_reads(reads) == BucketReads(
            mem.read_ptr, mem.read_u32, _is_la57_heap, 8
        )


class TestSweptFamilyLayout:
    def _family(self) -> mount_hash._Family:
        return next(f for f in mount_hash._FAMILIES if f.table == MOUNTPOINT_HASHTABLE)

    def _swept(self, fallback: SweepFallback) -> tuple[object, str]:
        mem = _world()
        reads = mount_hash._Reads(mem.read_ptr, mem.read_u32, _is_la57_heap, 8)
        body = _body(_GET_MOUNTPOINT_VA, _MP_LOADS, branch_first=True)
        return mount_hash._swept_family(
            self._family(), lambda _name: (body, _GET_MOUNTPOINT_VA), fallback, reads
        )

    def test_none_layout_withholds(self) -> None:
        found, why = self._swept(SweepFallback(_ARCH.sweep_data_references, None))
        assert found is None
        assert "BTF lacks" in why

    def test_resolved_layout_is_used_as_given(self) -> None:
        layout = bucket_layout(_btf())
        found, why = self._swept(SweepFallback(_ARCH.sweep_data_references, layout))
        assert found is not None
        assert why == ""
