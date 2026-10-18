"""Tests for the gate that decides whether ``kallsyms_markers`` is published.

Volatility's ``linux.kallsyms.Kallsyms`` resolves a symbol name by reading
``markers_address + (index >> 8) * markers_type_size``. It has no way to tell a
marker array from any other run of integers, so a wrong ``kallsyms_markers``
address makes every name it resolves garbage while the plugin still exits 0.
`KallsymsScanner._validated_markers_phys` therefore withholds the anchor unless
the array at the derived offset has the shape ``scripts/kallsyms.c`` gives it:
starts at 0, never decreases, stays inside ``kallsyms_names``, and -- the check
that carries the weight -- has ``markers[1]`` equal to the byte span of the
first 256 name entries as walked from the names side.

The last test in this file is the reason the gate is shaped that way rather
than as a count comparison: `_count_markers` legitimately under-counts on
kernels that force its Phase 2 forward scan, and the under-count does not move
the offset.
"""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kallsyms_scanner import (
    _MARKER_BLOCK,
    KallsymsScanner,
    MarkersReading,
)

if TYPE_CHECKING:
    from collections.abc import Iterator


def _write_temp(data: bytes) -> Path:
    with tempfile.NamedTemporaryFile(delete=False, suffix=".raw") as handle:
        handle.write(data)
    return Path(handle.name)


def _compressed_names(num_syms: int) -> tuple[bytes, list[int]]:
    """A ``kallsyms_names`` blob and the marker value for each 256-block.

    Each entry is a single length byte followed by that many token bytes, the
    pre-6.6 encoding, which is all the span walk needs to agree on. The first
    three names are the ones `_try_decode_symbols` scores a candidate on, so
    the same blob serves the end-to-end test at the bottom of this file.
    """
    seeded = {0: "T_stext", 1: "T_text", 2: "Dinit_task"}
    names = bytearray()
    markers: list[int] = []
    for index in range(num_syms):
        if index % _MARKER_BLOCK == 0:
            markers.append(len(names))
        text = seeded.get(index, f"Tsym_{index:06d}")
        names.append(len(text))
        names.extend(text.encode("ascii"))
    return bytes(names), markers


class _Region:
    """A dump holding ``[pad][names][markers][token_table]`` and its offsets."""

    def __init__(self, num_syms: int, *, marker_values: list[int] | None = None):
        names, markers = _compressed_names(num_syms)
        self.num_syms = num_syms
        self.values = markers if marker_values is None else marker_values
        body = bytearray(b"\x00" * 0x40)
        self.names_phys = len(body)
        body.extend(names)
        self.markers_phys = len(body)
        body.extend(struct.pack(f"<{len(self.values)}I", *self.values))
        self.token_table_phys = len(body)
        body.extend(b"tok\x00" * 8)
        self.path = _write_temp(bytes(body))

    @property
    def reading(self) -> MarkersReading:
        return MarkersReading(len(self.values), 0, 4)

    def validate(
        self,
        *,
        reading: MarkersReading | None = None,
        names_phys: int | None = None,
        num_syms: int | None = None,
    ) -> int | None:
        with MemoryDump(self.path) as dump:
            return KallsymsScanner()._validated_markers_phys(
                dump,
                token_table_phys=self.token_table_phys,
                markers=self.reading if reading is None else reading,
                names_phys=self.names_phys if names_phys is None else names_phys,
                num_syms=self.num_syms if num_syms is None else num_syms,
                endian="<",
            )


@pytest.fixture
def region() -> Iterator[_Region]:
    built = _Region(1024)
    yield built
    built.path.unlink()


class TestNameLengthAndSpan:
    """`_names_span` measures what `kallsyms_markers` records, using the same
    length decoder `_decode_first_n_symbols` uses, so the two cannot drift."""

    def test_span_of_single_byte_lengths_matches_the_blob(self) -> None:
        names, markers = _compressed_names(_MARKER_BLOCK * 2)
        assert KallsymsScanner._names_span(names, 0, _MARKER_BLOCK) == markers[1]

    def test_uleb128_length_is_decoded_like_the_symbol_decoder(self) -> None:
        # 0x81 0x01 encodes 129: 0x81 sets the continuation bit and carries
        # the low 7 bits (1), 0x01 supplies bit 7 (128).
        data = bytes([0x81, 0x01]) + b"x" * 129
        assert KallsymsScanner._read_name_length(data, 0) == (129, 2)
        assert KallsymsScanner._names_span(data, 0, 1) == 131

    def test_truncated_entry_reports_no_span(self) -> None:
        assert KallsymsScanner._names_span(bytes([9, 1, 2]), 0, 1) is None

    def test_zero_length_entry_reports_no_span(self) -> None:
        assert KallsymsScanner._names_span(bytes([0, 0, 0]), 0, 1) is None

    def test_walk_off_the_end_reports_no_span(self) -> None:
        names, _ = _compressed_names(4)
        assert KallsymsScanner._names_span(names, 0, 8) is None


class TestValidatedMarkersPhysAccepts:
    def test_well_formed_region_publishes_the_derived_offset(
        self, region: _Region
    ) -> None:
        assert region.validate() == region.markers_phys

    def test_single_block_region_needs_no_cross_check(self) -> None:
        built = _Region(100)
        try:
            # ceil(100 / 256) == 1: there is no markers[1] to check against
            # the names walk, and markers[0] == 0 is the whole shape.
            assert built.validate() == built.markers_phys
        finally:
            built.path.unlink()


class TestValidatedMarkersPhysWithholds:
    """Every refusal below leaves the other anchors untouched: the scanner
    passes None to `_assemble_anchors`, and `TableAnchors.as_symbol_offsets`
    omits a None offset rather than publishing a placeholder."""

    def test_offset_shifted_into_the_array_is_refused(
        self, region: _Region
    ) -> None:
        # An under-count of two elements would place the derived offset two
        # entries inside the real array, where markers[0] is not 0.
        short = MarkersReading(len(region.values) - 2, 0, 4)
        assert region.validate(reading=short) is None

    def test_wrong_block_offset_is_refused_by_the_names_cross_check(self) -> None:
        _, values = _compressed_names(1024)
        # markers[0] is still 0 and the array is still monotonic; only the
        # byte offset of symbol 256 is wrong, which nothing but the walk of
        # kallsyms_names can detect.
        values[1] += 4
        built = _Region(1024, marker_values=values)
        try:
            assert built.validate() is None
        finally:
            built.path.unlink()

    def test_decreasing_values_are_refused(self) -> None:
        _, values = _compressed_names(1024)
        values[2] = values[1] - 1
        built = _Region(1024, marker_values=values)
        try:
            assert built.validate() is None
        finally:
            built.path.unlink()

    def test_last_offset_past_the_end_of_names_is_refused(self) -> None:
        _, values = _compressed_names(1024)
        built_reference = _Region(1024, marker_values=values)
        names_size = built_reference.markers_phys - built_reference.names_phys
        built_reference.path.unlink()
        values[-1] = names_size
        built = _Region(1024, marker_values=values)
        try:
            assert built.validate() is None
        finally:
            built.path.unlink()

    def test_implausible_block_size_is_refused(self) -> None:
        _, values = _compressed_names(1024)
        values[1] = 0
        built = _Region(1024, marker_values=values)
        try:
            assert built.validate() is None
        finally:
            built.path.unlink()

    def test_unreadable_array_is_refused(self, region: _Region) -> None:
        # A num_syms far larger than the region demands more marker entries
        # than the dump holds, so the array cannot be read at all.
        assert region.validate(num_syms=4_000_000) is None

    def test_no_markers_reading_publishes_nothing(self, region: _Region) -> None:
        assert region.validate(reading=MarkersReading(0)) is None

    def test_names_at_or_after_the_markers_offset_publishes_nothing(
        self, region: _Region
    ) -> None:
        assert region.validate(names_phys=region.markers_phys) is None

    def test_zero_num_syms_publishes_nothing(self, region: _Region) -> None:
        assert region.validate(num_syms=0) is None


class TestPhase2UndercountDoesNotMoveTheOffset:
    """The comment this replaces claimed a `_count_markers` under-count made
    `_markers_phys` return an address inside the real array. It does not:
    `gap` and `count` come out of one walk, and `count` cancels in
    ``token_table_phys - gap - count * elem_size``. This pins that, because it
    is what makes the shape gate the right gate -- a count comparison would
    withhold a correct address on exactly these kernels.
    """

    def test_walk_stopping_early_still_names_the_array_start(self) -> None:
        # A step below _MIN_MARKER_DIFF at entry 60 stops Phase 2's forward
        # walk there, 10 entries short of the array's real length.
        values = [i * 300 for i in range(60)]
        values.extend(values[-1] + i for i in range(1, 11))
        total_size = 2048
        markers_offset = 64
        buf = bytearray(b"\xab" * total_size)
        packed = struct.pack(f"<{len(values)}I", *values)
        buf[markers_offset : markers_offset + len(packed)] = packed
        path = _write_temp(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                markers = scanner._count_markers(
                    dump, token_table_phys=total_size, endian="<"
                )
            assert markers.count == 60 < len(values), "the under-count is real"
            assert (
                scanner._markers_phys(total_size, markers) == markers_offset
            ), "the offset still names the array's first element"
        finally:
            path.unlink()


class TestEndToEndWithholding:
    """A withheld marker offset must cost only ``kallsyms_markers``.

    Nothing else in `TableAnchors` is derived from the markers walk, so the
    profile keeps ``kallsyms_num_syms``, ``kallsyms_names``,
    ``kallsyms_token_table`` and the address array -- the anchors Volatility
    needs before it ever reads a marker.
    """

    NUM_SYMS = _MARKER_BLOCK * 60
    BASE = 0xFFFF_8000_8000_0000
    TOKENS = [chr(i) if 32 <= i <= 126 else "z" for i in range(256)]

    def _build(self, tmp_path: Path) -> tuple[Path, int, int]:
        names, markers = _compressed_names(self.NUM_SYMS)
        body = bytearray(b"\x00" * 0x1000)
        body.extend(struct.pack(f"<{self.NUM_SYMS}i", *[
            i * 0x1000 for i in range(self.NUM_SYMS)
        ]))
        body.extend(struct.pack("<Q", self.BASE))
        body.extend(struct.pack("<Q", self.NUM_SYMS))
        body.extend(names)
        body.extend(struct.pack(f"<{len(markers)}I", *markers))
        token_table_phys = len(body)
        body.extend(b"tok\x00" * 256)
        body.extend(b"\x00" * 0x2000)
        token_index_phys = len(body)
        body.extend(b"\x00" * 0x2000)
        path = tmp_path / "region.raw"
        path.write_bytes(bytes(body))
        return path, token_table_phys, token_index_phys

    def _anchors(self, tmp_path: Path, *, gap_shift: int) -> object:
        from pakunoda.arch.aarch64 import AArch64Arch
        from pakunoda.config import PakunodaConfig

        path, token_table_phys, token_index_phys = self._build(tmp_path)
        scanner = KallsymsScanner()
        if gap_shift:
            truthful = scanner._count_markers

            def shifted(*args: object, **kwargs: object) -> MarkersReading:
                reading = truthful(*args, **kwargs)  # type: ignore[arg-type]
                return MarkersReading(
                    reading.count, reading.gap + gap_shift, reading.elem_size
                )

            scanner._count_markers = shifted  # type: ignore[method-assign]
        with MemoryDump(path) as dump:
            decoded = scanner._try_decode_symbols(
                dump, token_table_phys, self.TOKENS, AArch64Arch(),
                PakunodaConfig(), token_index_phys,
            )
        assert decoded is not None, "the region must decode either way"
        return decoded.anchors

    def test_intact_region_publishes_the_markers_anchor(
        self, tmp_path: Path
    ) -> None:
        offsets = self._anchors(tmp_path, gap_shift=0).as_symbol_offsets()
        assert "kallsyms_markers" in offsets

    def test_shifted_walk_withholds_only_the_markers_anchor(
        self, tmp_path: Path
    ) -> None:
        # A gap four bytes larger than the walk measured moves the derived
        # offset one element below the array, where markers[0] is the tail of
        # kallsyms_names rather than 0.
        offsets = self._anchors(tmp_path, gap_shift=4).as_symbol_offsets()
        assert "kallsyms_markers" not in offsets
        assert {
            "kallsyms_num_syms", "kallsyms_names", "kallsyms_token_table",
            "kallsyms_token_index", "kallsyms_offsets",
            "kallsyms_relative_base",
        } <= set(offsets)
