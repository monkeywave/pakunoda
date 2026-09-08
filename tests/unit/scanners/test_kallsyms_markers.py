"""Tests for KallsymsScanner._count_markers and _compute_num_syms_candidates.

kallsyms_markers is an array sitting immediately before kallsyms_token_table
in memory.  markers[i] is the cumulative byte offset of the (i*256)-th
symbol in the compressed names section: values are monotonically
non-decreasing, start at 0, and consecutive markers must differ by a
plausible amount (256 symbols x 1..4096 compressed bytes each).

Two variants complicate detection, both exercised below:
  - on kernels <= 4.19 (x86_64) markers are POINTER-sized (u64) rather
    than u32 (the `pointer_size` parameter selects this)
  - on kernels >= 6.1 with CONFIG_KALLSYMS_ALL, kallsyms_seqs_of_names
    (3 bytes per symbol, ~131 KB) can sit between markers and
    token_table, producing a large gap that the adjacent-to-token_table
    fast path (Phase 1) cannot bridge, forcing a full-buffer forward
    scan (Phase 2).
"""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path

import pytest

from pakunoda.core.memory_dump import MemoryDump
from pakunoda.scanners.kallsyms_scanner import (
    _MARKERS_WINDOW,
    _MAX_MARKER_DIFF,
    _MIN_MARKER_DIFF,
    KallsymsScanner,
    MarkersReading,
)


def _write_temp(data: bytes) -> Path:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=".raw")
    f.write(data)
    f.close()
    return Path(f.name)


def _build_markers_buffer(
    *,
    total_size: int,
    marker_values: list[int],
    markers_offset: int,
    elem_size: int = 4,
    endian: str = "<",
    filler: bytes = b"\xab",
) -> bytearray:
    """Build a filler-filled buffer with a packed marker array at an offset.

    `filler` must not itself contain `elem_size` consecutive zero bytes:
    a byte value repeated (0xAB here) reinterprets as a constant, huge
    u32/u64 word, which the scanner's `val >= _MAX_MARKER_VALUE` check
    rejects on first read and its `diff == 0` check rejects on the
    second — so the filler can never masquerade as a marker run. That
    leaves marker_values[0] (always 0 by convention) as the only
    all-zero element in the buffer, giving Phase 2's zero-anchored
    scan exactly one real candidate to walk forward from.
    """
    assert filler * elem_size != b"\x00" * elem_size
    reps = total_size // len(filler) + 1
    buf = bytearray((filler * reps)[:total_size])
    fmt_char = "I" if elem_size == 4 else "Q"
    packed = struct.pack(f"{endian}{len(marker_values)}{fmt_char}", *marker_values)
    buf[markers_offset : markers_offset + len(packed)] = packed
    return buf


class TestCountMarkersReadFailures:
    """_count_markers must fail closed (return 0) when the underlying
    dump.read() cannot service the initial 256KB lookback read."""

    def test_read_beyond_dump_size_returns_zero(self) -> None:
        # File is only 10 bytes; token_table_phys=1000 forces a read of
        # [0, 1000) that dump.read() rejects with OutOfBoundsError before
        # _count_markers ever inspects a single marker value.
        path = _write_temp(b"\x00" * 10)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                markers = scanner._count_markers(
                    dump, token_table_phys=1000, endian="<"
                )
            assert markers.count == 0
        finally:
            path.unlink()


class TestCountMarkersPointerSizedVariant:
    """Kernels <= 4.19 on x86_64 store markers as PTR-sized (u64), not
    u32.  Passing pointer_size=8 must make the scanner try the u64
    element size and detect a purely u64-packed array."""

    def test_u64_markers_detected_when_pointer_size_is_eight(self) -> None:
        n_markers = 60
        step = 2000  # within [_MIN_MARKER_DIFF, _MAX_MARKER_DIFF]
        values = [i * step for i in range(n_markers)]
        markers = struct.pack(f"<{n_markers}Q", *values)
        # Layout: [zero prefix][markers u64[n]] with zero gap before
        # token_table, mirroring the adjacent-to-token_table fast path
        # but with 8-byte elements instead of 4.
        prefix = b"\x00" * 200
        body = prefix + markers
        token_table_phys = len(body)
        path = _write_temp(body)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                markers = scanner._count_markers(
                    dump, token_table_phys, "<", pointer_size=8
                )
            assert markers.count == n_markers
            assert markers.elem_size == 8
            assert markers.gap == 0
        finally:
            path.unlink()


class TestCountMarkersReadWindowSmallerThanMaxGap:
    """When token_table_phys is small, read_size can be smaller than
    elem_size + gap for the larger gaps in Phase 1's 0..63 sweep,
    forcing `pos` negative.  The scanner must skip those gaps rather
    than reading with a negative index, and (absent any real marker
    data) fall through Phase 2 empty-handed to return 0."""

    def test_returns_zero_without_crashing(self) -> None:
        # 30 bytes of constant 0xFF filler: reinterpreted as u32 it is
        # 0xFFFFFFFF, which exceeds _MAX_MARKER_VALUE and so is rejected
        # on the very first read in both phases.
        path = _write_temp(b"\xff" * 30)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                markers = scanner._count_markers(
                    dump, token_table_phys=30, endian="<"
                )
            assert markers.count == 0
        finally:
            path.unlink()


class TestCountMarkersPhase2ForwardScan:
    """Phase 2 (the full-buffer forward scan) only runs when Phase 1's
    small-gap (0-63 byte) sweep fails to find >= 50 markers.  A gap
    >= 64 bytes -- as produced by kallsyms_seqs_of_names on kernels
    >= 6.1 with CONFIG_KALLSYMS_ALL -- forces this path."""

    def test_finds_markers_across_large_seqs_of_names_sized_gap(self) -> None:
        n_markers = 60
        values = [i * 300 for i in range(n_markers)]
        total_size = 2048
        markers_offset = 64
        buf = _build_markers_buffer(
            total_size=total_size, marker_values=values, markers_offset=markers_offset
        )
        path = _write_temp(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                markers = scanner._count_markers(
                    dump, token_table_phys=total_size, endian="<"
                )
            assert markers.count == n_markers
            expected_gap = total_size - (markers_offset + n_markers * 4)
            assert expected_gap >= 64  # confirms Phase 1 could not have found this
            assert markers.gap == expected_gap
            assert markers.elem_size == 4
        finally:
            path.unlink()

    def test_skips_misaligned_zero_before_finding_valid_array(self) -> None:
        # The decoy at offset 101 (101 % 4 == 1, misaligned) is NOT a bare
        # 4-zero-byte run that would fail the walk on its own merits one
        # word later -- it is a genuine, monotonically increasing 60-entry
        # marker sequence (step 300, well within [_MIN_MARKER_DIFF,
        # _MAX_MARKER_DIFF]) that `test_accepts_the_same_values_when_aligned`
        # below proves is independently walkable and would report count=60
        # if the alignment guard did not skip it.  The real array (step
        # 500, 55 entries, offset 3000, 4-byte aligned) has a *different*
        # count, so this assertion can actually tell "the decoy was walked"
        # (count would be 60) apart from "the decoy was skipped and the
        # real array was found instead" (count == 55, asserted below).
        decoy_values = [i * 300 for i in range(60)]
        real_values = [i * 500 for i in range(55)]
        total_size = 4096
        decoy_offset = 101
        real_offset = 3000
        buf = _build_markers_buffer(
            total_size=total_size, marker_values=real_values, markers_offset=real_offset
        )
        packed_decoy = struct.pack(f"<{len(decoy_values)}I", *decoy_values)
        buf[decoy_offset : decoy_offset + len(packed_decoy)] = packed_decoy
        path = _write_temp(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                markers = scanner._count_markers(
                    dump, token_table_phys=total_size, endian="<"
                )
            # count == 55 (the real array), not 60 (what walking the
            # misaligned decoy would report) -- proves the decoy was
            # skipped for being misaligned, not merely "not found".
            assert markers.count == len(real_values)
            expected_gap = total_size - (real_offset + len(real_values) * 4)
            assert markers.gap == expected_gap
        finally:
            path.unlink()

    def test_accepts_the_same_values_when_aligned(self) -> None:
        """Positive control for the test above: the exact decoy values
        (step 300, 60 entries), placed at a 4-byte-aligned offset instead
        of a misaligned one, are accepted and reported with their own
        count of 60.  This is what proves the decoy in the misaligned test
        is genuinely walkable marker data -- not data that fails the walk
        for some unrelated reason -- so its absence from that test's
        result is attributable to the alignment guard specifically, and
        not to the values themselves being implausible.
        """
        decoy_values = [i * 300 for i in range(60)]
        total_size = 4096
        aligned_offset = 100  # 100 % 4 == 0; same values, aligned this time
        buf = _build_markers_buffer(
            total_size=total_size, marker_values=decoy_values, markers_offset=aligned_offset
        )
        path = _write_temp(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                markers = scanner._count_markers(
                    dump, token_table_phys=total_size, endian="<"
                )
            assert markers.count == len(decoy_values)
        finally:
            path.unlink()

    @pytest.mark.parametrize(
        ("values", "reason"),
        [
            pytest.param(
                [0, 300, 600, 900, 1200, 500],
                "ascending for 5 elements then a decrease -- markers must be "
                "monotonically non-decreasing, so the walk must stop at the "
                "decrease (count=5, well under the 50-marker floor) rather "
                "than accept it",
                id="non_monotonic",
            ),
            pytest.param(
                [
                    0,
                    300,
                    600,
                    900,
                    1200,
                    1200 + _MAX_MARKER_DIFF + 1_000_000,
                ],
                "the final jump stays under _MAX_MARKER_VALUE and is still "
                "ascending, so only the per-step diff-ceiling check can "
                "reject it",
                id="implausibly_large_delta",
            ),
            pytest.param(
                [0, 300, 600, 900, 1200, 1200 + _MIN_MARKER_DIFF - 1],
                "the final step is ascending and far under "
                "_MAX_MARKER_VALUE, so only the diff-floor check can reject "
                "it: too few compressed bytes to plausibly hold 256 symbol "
                "names",
                id="implausibly_small_delta",
            ),
        ],
    )
    def test_rejects_anomalous_marker_sequences(
        self, values: list[int], reason: str
    ) -> None:
        total_size = 1024
        buf = _build_markers_buffer(
            total_size=total_size, marker_values=values, markers_offset=100
        )
        path = _write_temp(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                markers = scanner._count_markers(
                    dump, token_table_phys=total_size, endian="<"
                )
            assert markers.count == 0, reason
        finally:
            path.unlink()


class _SequencedDump:
    """Dump test double that serves one scripted response per read() call.

    _compute_num_syms_candidates makes up to two independent dump.read()
    calls (the markers array, then the num_syms search window). This
    lets a test script each call's outcome independently -- succeed,
    return short, or raise -- without constructing a real memory-mapped
    file for every guard clause.
    """

    def __init__(self, script: list[bytes | Exception]) -> None:
        self._script = list(script)
        self._call_count = 0

    def read(self, phys_offset: int, size: int) -> bytes:
        n = self._call_count
        if n >= len(self._script):
            raise AssertionError(
                f"unexpected read #{n}: phys_offset={phys_offset}, size={size}"
            )
        response = self._script[n]
        self._call_count += 1
        if isinstance(response, Exception):
            raise response
        return response[:size]


class TestComputeNumSymsCandidatesMarkersReadGuards:
    """Guards around the first dump.read() call, which fetches the
    markers array itself."""

    def test_markers_read_exception_returns_empty(self) -> None:
        scanner = KallsymsScanner()
        dump = _SequencedDump([OSError("simulated unreadable region")])
        candidates = scanner._compute_num_syms_candidates(
            dump,  # type: ignore[arg-type]
            token_table_phys=100_000,
            markers=MarkersReading(10),
            endian="<",
        )
        assert candidates == []

    def test_markers_read_short_returns_empty(self) -> None:
        scanner = KallsymsScanner()
        # count 10 * elem_size 4 (MarkersReading's default) = 40 bytes
        # expected; hand back 39.
        dump = _SequencedDump([b"\x00" * 39])
        candidates = scanner._compute_num_syms_candidates(
            dump,  # type: ignore[arg-type]
            token_table_phys=100_000,
            markers=MarkersReading(10),
            endian="<",
        )
        assert candidates == []

    def test_last_marker_zero_returns_empty(self) -> None:
        # All-zero markers array: the last marker (approximating the
        # names-section size) is 0, which cannot be a real names size.
        scanner = KallsymsScanner()
        dump = _SequencedDump([b"\x00" * 40])
        candidates = scanner._compute_num_syms_candidates(
            dump,  # type: ignore[arg-type]
            token_table_phys=100_000,
            markers=MarkersReading(10),
            endian="<",
        )
        assert candidates == []

    def test_last_marker_over_sixteen_megabytes_returns_empty(self) -> None:
        # Last 4 bytes hold a names-section size of 20 MB, over the
        # 16 MB sanity ceiling for compressed kallsyms names.
        scanner = KallsymsScanner()
        oversized_last_marker = struct.pack("<I", 20 * 1024 * 1024)
        dump = _SequencedDump([b"\x00" * 36 + oversized_last_marker])
        candidates = scanner._compute_num_syms_candidates(
            dump,  # type: ignore[arg-type]
            token_table_phys=100_000,
            markers=MarkersReading(10),
            endian="<",
        )
        assert candidates == []


class TestComputeNumSymsCandidatesWindowReadGuards:
    """Guards around the second dump.read() call, which fetches the
    num_syms search window once the markers array has already been
    validated successfully."""

    @staticmethod
    def _valid_markers_data() -> bytes:
        # 10 markers, step 300: last=2700, second_last=2400, both well
        # within bounds, so the function proceeds past the markers
        # guards to compute a search window and issue the second read.
        values = [i * 300 for i in range(10)]
        return struct.pack("<10I", *values)

    def test_window_read_exception_returns_empty(self) -> None:
        scanner = KallsymsScanner()
        dump = _SequencedDump(
            [self._valid_markers_data(), OSError("simulated unreadable window")]
        )
        candidates = scanner._compute_num_syms_candidates(
            dump,  # type: ignore[arg-type]
            token_table_phys=100_000,
            markers=MarkersReading(10),
            endian="<",
        )
        assert candidates == []

    def test_window_read_short_returns_empty(self) -> None:
        # A 3-byte window cannot isolate the `len(window) < 8` guard: the
        # candidate loop is `range(align_skew, len(window) - 3, 4)`, and
        # for len(window) == 3 that is `range(align_skew, 0, 4)`, which is
        # empty regardless of the guard (start >= stop for any
        # align_skew >= 0).  A 6-byte window avoids that degeneracy:
        # len(window) - 3 == 3, so the loop range is non-empty (it
        # contains at least `align_skew` itself, since align_skew is
        # always in 0..3) if the guard let it run.  Returning [] here can
        # therefore only be the `< 8` guard firing, not an empty range.
        scanner = KallsymsScanner()
        dump = _SequencedDump([self._valid_markers_data(), b"\x01\x02\x03\x04\x05\x06"])
        candidates = scanner._compute_num_syms_candidates(
            dump,  # type: ignore[arg-type]
            token_table_phys=100_000,
            markers=MarkersReading(10),
            endian="<",
        )
        assert candidates == []


class TestCountMarkersWideRetry:
    """The narrow window stops reaching `kallsyms_markers` on a large kernel.

    Since 6.2's `60443c88f3a8`, `kallsyms_seqs_of_names` -- ``3 * num_syms``
    bytes -- sits between the markers array and `kallsyms_token_table`, so the
    walk-back distance grows at 3.016 bytes per symbol and passes
    `_MARKERS_WINDOW` at roughly 86,900 symbols. Every kernel above that lost
    the symbol silently, which is what `_MARKERS_WINDOW_WIDE` exists to fix.

    Measured on the Pixel 7 image (6.1.134 Android GKI): 101,664 symbols,
    ``seqs_of_names`` 304,992 bytes, so the array sat 306,584 bytes below the
    token table and the 262,144-byte window never saw it.
    """

    @staticmethod
    def _image_with_seqs(num_syms: int) -> tuple[bytes, int]:
        """A markers array pushed below the token table by a seqs_of_names gap.

        Returns the buffer and its `token_table_phys`, laid out exactly as the
        kernel lays it out: markers, then ``3 * num_syms`` bytes of
        `kallsyms_seqs_of_names`, then the token table.

        Built through `_build_markers_buffer` rather than by hand, for the
        assertion it carries: the filler must contain no `elem_size`-aligned
        run of zero bytes, so ``marker_values[0]`` is the only zero word and
        Phase 2's zero-anchored scan has exactly one candidate to walk. Hand-
        rolling the layout re-created that condition without the assertion, and
        a later change to either filler would have made this test pass
        vacuously.
        """
        n_markers = -(-num_syms // 256)
        step = 2000  # inside [_MIN_MARKER_DIFF, _MAX_MARKER_DIFF]
        prefix = 4096
        total = prefix + 4 * n_markers + 3 * num_syms
        buf = _build_markers_buffer(
            total_size=total,
            marker_values=[i * step for i in range(n_markers)],
            markers_offset=prefix,
        )
        return bytes(buf), total

    def test_a_gap_past_the_narrow_window_is_still_found(self) -> None:
        body, token_table_phys = self._image_with_seqs(101_664)
        assert token_table_phys - 4096 > _MARKERS_WINDOW, (
            "fixture must place the array outside the narrow window, or this "
            "test passes without exercising the retry"
        )
        path = _write_temp(body)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                narrow = scanner._count_markers_within(
                    dump, token_table_phys, "<", 8, _MARKERS_WINDOW
                )
                both = scanner._count_markers(dump, token_table_phys, "<", 8)
            assert narrow.count == 0, "the narrow window must not reach it"
            assert both.count == -(-101_664 // 256)
            assert both.gap == 3 * 101_664
        finally:
            path.unlink()

    def test_the_narrow_window_still_answers_an_adjacent_array(self) -> None:
        """The common case must not start paying for the wide read."""
        n_markers = 60
        values = [i * 2000 for i in range(n_markers)]
        body = b"\x00" * 200 + struct.pack(f"<{n_markers}I", *values)
        path = _write_temp(body)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                narrow = scanner._count_markers_within(
                    dump, len(body), "<", 8, _MARKERS_WINDOW
                )
            assert narrow.count == n_markers
            assert narrow.gap == 0
        finally:
            path.unlink()

    def test_no_array_at_all_still_reports_nothing(self) -> None:
        """The retry must not invent a reading out of a wider look."""
        body = b"\xab" * (_MARKERS_WINDOW + 4096)
        path = _write_temp(body)
        try:
            with MemoryDump(path) as dump:
                markers = KallsymsScanner()._count_markers(
                    dump, len(body), "<", 8
                )
            assert markers.count == 0
        finally:
            path.unlink()
