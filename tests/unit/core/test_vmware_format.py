"""Tests for the VMware ``.vmem`` + ``.vmsn`` / ``.vmss`` DumpFormat adapter."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda.core.memory_dump import (
    MemoryDump,
    RawFormat,
    VMwareFormat,
    format_from_path,
)
from pakunoda.core.vmware_format import (
    VMwareRegion,
    checkpoint_sibling,
    parse_regions,
)
from pakunoda.errors import CorruptedDataError, OutOfBoundsError, TruncatedDataError

if TYPE_CHECKING:
    from pathlib import Path

_PAGE = 0x1000
_MAGIC_V2 = b"\xd2\xbe\xd2\xbe"


# ── synthetic checkpoint builders ────────────────────────────────────


def _tag(name: str, value: int, *indices: int, width: int = 4) -> bytes:
    flags = (len(indices) << 6) | width
    index_bytes = b"".join(struct.pack("<I", i) for i in indices)
    head = bytes([flags, len(name)]) + name.encode() + index_bytes
    return head + value.to_bytes(width, "little")


def _blob_tag(name: str, payload: bytes) -> bytes:
    """A version-2 blob: size code 62, two 8-byte length words, two pad bytes."""
    head = bytes([62, len(name)]) + name.encode()
    return head + struct.pack("<QQ", len(payload), len(payload)) + b"\x00\x00" + payload


def _region_tags(regions: list[tuple[int, int, int]]) -> bytes:
    """``(ppn, page_num, size)`` pages per region, as VMware writes them."""
    body = _tag("regionsCount", len(regions))
    for i, (ppn, page_num, size) in enumerate(regions):
        body += _tag("regionPageNum", page_num, i) + _tag("regionPPN", ppn, i)
        body += _tag("regionSize", size, i)
    return body


def _checkpoint(memory_tags: bytes, magic: bytes = _MAGIC_V2, group: bytes = b"memory") -> bytes:
    """Header, a decoy group plus the named group, then the tags and a terminator."""
    groups_end = 12 + 2 * 80
    other_tags = _tag("unrelated", 7) + b"\x00\x00"
    memory_at = groups_end + len(other_tags)
    header = struct.pack("<4sII", magic, 0, 2)
    header += struct.pack("<64sQQ", b"cpu", groups_end, 0)
    header += struct.pack("<64sQQ", group, memory_at, 0)
    return header + other_tags + memory_tags + b"\x00\x00"


_TWO_REGIONS = [(0, 0, 3), (8, 3, 2)]  # phys pages 0-3 -> file 0; phys 8-10 -> file 3


def _write_pair(tmp_path: Path, checkpoint: bytes, suffix: str = ".vmsn") -> Path:
    vmem = tmp_path / "memory.vmem"
    vmem.write_bytes(b"".join(bytes([page]) * _PAGE for page in range(5)))
    vmem.with_suffix(suffix).write_bytes(checkpoint)
    return vmem


# ── parser ───────────────────────────────────────────────────────────


class TestParseRegions:
    def test_two_regions_parse_in_page_units(self) -> None:
        data = _checkpoint(_region_tags(_TWO_REGIONS))
        assert parse_regions(data) == [
            VMwareRegion(0, 0, 3 * _PAGE),
            VMwareRegion(8 * _PAGE, 3 * _PAGE, 2 * _PAGE),
        ]

    def test_blob_tags_are_skipped(self) -> None:
        data = _checkpoint(_blob_tag("Memory", b"\xaa" * 37) + _region_tags(_TWO_REGIONS))
        assert len(parse_regions(data)) == 2

    def test_version_zero_blob_uses_four_byte_lengths(self) -> None:
        blob = bytes([62, 1]) + b"M" + struct.pack("<II", 3, 3) + b"\x00\x00" + b"abc"
        data = _checkpoint(blob + _region_tags(_TWO_REGIONS), magic=b"\xd0\xbe\xd2\xbe")
        assert len(parse_regions(data)) == 2

    def test_no_regions_count_means_flat(self) -> None:
        assert parse_regions(_checkpoint(_tag("memSize", 4096))) == []

    def test_wrong_magic_refuses(self) -> None:
        with pytest.raises(CorruptedDataError, match="magic"):
            parse_regions(_checkpoint(_region_tags(_TWO_REGIONS), magic=b"JUNK"))

    def test_missing_memory_group_refuses(self) -> None:
        with pytest.raises(CorruptedDataError, match="memory"):
            parse_regions(_checkpoint(_region_tags(_TWO_REGIONS), group=b"other"))

    def test_incomplete_region_refuses(self) -> None:
        tags = _tag("regionsCount", 1) + _tag("regionPPN", 0, 0) + _tag("regionSize", 1, 0)
        with pytest.raises(CorruptedDataError, match="region 0"):
            parse_regions(_checkpoint(tags))

    def test_empty_region_refuses(self) -> None:
        with pytest.raises(CorruptedDataError, match="region 0"):
            parse_regions(_checkpoint(_region_tags([(0, 0, 0)])))

    @pytest.mark.parametrize("cut", [0, 5, 12, 100, 200])
    def test_truncation_refuses(self, cut: int) -> None:
        data = _checkpoint(_region_tags(_TWO_REGIONS))
        with pytest.raises(TruncatedDataError):
            parse_regions(data[:cut])

    def test_oversized_blob_refuses(self) -> None:
        blob = bytes([62, 1]) + b"M" + struct.pack("<QQ", 1 << 40, 0) + b"\x00\x00"
        with pytest.raises(TruncatedDataError, match="blob"):
            parse_regions(_checkpoint(blob))

    def test_absurd_group_count_refuses(self) -> None:
        with pytest.raises(CorruptedDataError, match="groups"):
            parse_regions(struct.pack("<4sII", _MAGIC_V2, 0, 1 << 30))


# ── sibling lookup ───────────────────────────────────────────────────


class TestCheckpointSibling:
    def test_vmss_preferred_over_vmsn(self, tmp_path: Path) -> None:
        vmem = tmp_path / "m.vmem"
        for suffix in (".vmem", ".vmsn", ".vmss"):
            (tmp_path / f"m{suffix}").write_bytes(b"x")
        assert checkpoint_sibling(vmem) == tmp_path / "m.vmss"

    def test_non_vmem_has_no_sibling(self, tmp_path: Path) -> None:
        (tmp_path / "m.raw").write_bytes(b"x")
        (tmp_path / "m.vmsn").write_bytes(b"x")
        assert checkpoint_sibling(tmp_path / "m.raw") is None


# ── adapter + MemoryDump ─────────────────────────────────────────────


class TestVMwareFormat:
    def test_segments_and_translation(self) -> None:
        fmt = VMwareFormat(parse_regions(_checkpoint(_region_tags(_TWO_REGIONS))), 5 * _PAGE)
        assert fmt.physical_ranges() == [(0, 3 * _PAGE), (8 * _PAGE, 10 * _PAGE)]
        assert fmt.readable_ranges() == fmt.physical_ranges()
        assert fmt.physical_to_file_offset(8 * _PAGE + 5) == 3 * _PAGE + 5
        assert fmt.physical_to_file_offset(4 * _PAGE) is None
        assert fmt.segment_extent(_PAGE) == (_PAGE, 2 * _PAGE)
        assert fmt.file_offset_to_physical(4 * _PAGE) == 9 * _PAGE

    def test_region_past_file_end_is_clamped(self) -> None:
        regions = [VMwareRegion(0, 0, 3 * _PAGE), VMwareRegion(0x10000, 3 * _PAGE, 9 * _PAGE)]
        fmt = VMwareFormat(regions, 4 * _PAGE)
        assert fmt.physical_ranges() == [(0, 3 * _PAGE), (0x10000, 0x10000 + _PAGE)]

    def test_region_wholly_past_file_end_is_dropped(self) -> None:
        regions = [VMwareRegion(0, 0, _PAGE), VMwareRegion(0x10000, 8 * _PAGE, _PAGE)]
        fmt = VMwareFormat(regions, 2 * _PAGE)
        assert fmt.physical_ranges() == [(0, _PAGE)]


class TestMemoryDumpDetection:
    @pytest.mark.parametrize("suffix", [".vmsn", ".vmss"])
    def test_vmem_with_checkpoint_maps_regions(self, tmp_path: Path, suffix: str) -> None:
        vmem = _write_pair(tmp_path, _checkpoint(_region_tags(_TWO_REGIONS)), suffix)
        with MemoryDump(vmem) as dump:
            assert isinstance(dump.format, VMwareFormat)
            assert dump.read(8 * _PAGE, 2) == b"\x03\x03"  # file page 3
            assert dump.read(2 * _PAGE, 1) == b"\x02"
            with pytest.raises(OutOfBoundsError):
                dump.read(3 * _PAGE, 1)  # the hole

    def test_read_does_not_cross_the_region_seam(self, tmp_path: Path) -> None:
        vmem = _write_pair(tmp_path, _checkpoint(_region_tags(_TWO_REGIONS)))
        with MemoryDump(vmem) as dump, pytest.raises(OutOfBoundsError):
            dump.read(3 * _PAGE - 1, 2)

    def test_vmem_without_sibling_is_raw(self, tmp_path: Path) -> None:
        vmem = tmp_path / "memory.vmem"
        vmem.write_bytes(b"\x00" * _PAGE)
        with MemoryDump(vmem) as dump:
            assert isinstance(dump.format, RawFormat)

    def test_flat_checkpoint_is_raw(self, tmp_path: Path) -> None:
        vmem = _write_pair(tmp_path, _checkpoint(_tag("memSize", 1)))
        with MemoryDump(vmem) as dump:
            assert isinstance(dump.format, RawFormat)

    @pytest.mark.parametrize(
        ("checkpoint", "error"),
        [(b"", TruncatedDataError), (b"garbage!" * 4, CorruptedDataError)],
    )
    def test_unparseable_checkpoint_refuses_and_closes(
        self, tmp_path: Path, checkpoint: bytes, error: type[Exception]
    ) -> None:
        vmem = _write_pair(tmp_path, checkpoint)
        dump = MemoryDump(vmem)
        with pytest.raises(error):
            dump.__enter__()
        assert dump._mm is None and dump._file is None

    def test_explicit_format_skips_sibling(self, tmp_path: Path) -> None:
        vmem = _write_pair(tmp_path, b"garbage")
        with MemoryDump(vmem, RawFormat(5 * _PAGE)) as dump:
            assert dump.read(4 * _PAGE, 1) == b"\x04"

    def test_format_from_path_ignores_other_suffixes(self, tmp_path: Path) -> None:
        raw = tmp_path / "memory.raw"
        raw.write_bytes(b"x")
        (tmp_path / "memory.vmsn").write_bytes(b"garbage")
        assert format_from_path(raw, 1) is None
