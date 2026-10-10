"""Tests for the reverse segment lookup and the single checkpoint bounds check."""

from __future__ import annotations

import struct

import pytest

from pakunoda.core import vmware_format
from pakunoda.core.memory_dump import VMwareFormat, _SegmentTable
from pakunoda.core.vmware_format import VMwareRegion
from pakunoda.errors import CorruptedDataError, TruncatedDataError

_Tags = dict[tuple[str, tuple[int, ...]], int | None]


class TestSegmentTableToPhysical:
    def test_inside_a_segment(self) -> None:
        table = _SegmentTable([(0x2000, 0x3000, 0x10), (0, 0x1000, 0x5000)])
        assert table.to_physical(0x10) == 0x2000
        assert table.to_physical(0x5FFF) == 0x0FFF

    def test_end_is_exclusive_and_unmapped_is_none(self) -> None:
        table = _SegmentTable([(0x2000, 0x3000, 0x10)])
        assert table.to_physical(0x1010) is None
        assert table.to_physical(0x0F) is None

    def test_first_match_in_file_order(self) -> None:
        table = _SegmentTable([(0x8000, 0x9000, 0), (0x4000, 0x5000, 0)])
        assert table.to_physical(0x20) == 0x8020


class TestVMwareFormatReverse:
    def test_delegates_and_falls_back_to_identity(self) -> None:
        fmt = VMwareFormat([VMwareRegion(0, 0, 0x3000), VMwareRegion(0x8000, 0x3000, 0x2000)],
                           0x5000)
        assert fmt.file_offset_to_physical(0x3010) == 0x8010
        assert fmt.file_offset_to_physical(0x1234) == 0x1234
        assert fmt.file_offset_to_physical(0x9000) == 0x9000


class TestBoundsCheck:
    def test_bytes_at_rejects_negative_and_past_end(self) -> None:
        with pytest.raises(TruncatedDataError, match="past its end"):
            vmware_format._bytes_at(b"abcd", -1, 2)
        with pytest.raises(TruncatedDataError, match=r"\(0x4\)"):
            vmware_format._bytes_at(b"abcd", 3, 2)
        assert vmware_format._bytes_at(b"abcd", 2, 2) == b"cd"

    def test_unpack_goes_through_bytes_at(self) -> None:
        layout = struct.Struct("<I")
        assert vmware_format._unpack(layout, b"\x01\x00\x00\x00", 0) == (1,)
        with pytest.raises(TruncatedDataError):
            vmware_format._unpack(layout, b"\x01\x00\x00", 0)


class TestRegion:
    def test_scales_pages(self) -> None:
        tags: _Tags = {("regionPPN", (0,)): 2, ("regionPageNum", (0,)): 0,
                       ("regionSize", (0,)): 3}
        assert vmware_format._region(tags, 0) == VMwareRegion(0x2000, 0, 0x3000)

    @pytest.mark.parametrize("size", [None, 0])
    def test_missing_or_empty_is_corrupt(self, size: int | None) -> None:
        tags: _Tags = {("regionPPN", (0,)): 2, ("regionPageNum", (0,)): 0,
                       ("regionSize", (0,)): size}
        with pytest.raises(CorruptedDataError, match="region 0"):
            vmware_format._region(tags, 0)
