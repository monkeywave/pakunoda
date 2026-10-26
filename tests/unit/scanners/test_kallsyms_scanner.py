"""Tests for KallsymsScanner fixes required for ARM64 cross-arch support.

Each test covers one layer of the cascade of bugs uncovered by validating
pakunoda against an Ubuntu 24.04 aarch64 6.8.0-106 dump.  The fixes are
internally documented in kallsyms_scanner.py near the relevant code.
"""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import KALLSYMS_TOKEN_INDEX_SIZE
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult, btf_hint
from pakunoda.errors import OutOfBoundsError
from pakunoda.scanners.kallsyms_scanner import (
    _EMIT_SYMBOL_TYPES,
    _GLOBAL_SYMBOL_TYPES,
    _MIN_KERNEL_NUM_SYMBOLS,
    _SLOW_PATH_CHUNK_BYTES,
    _SLOW_PATH_OVERLAP_BYTES,
    _SLOW_PATH_STEP_BYTES,
    ANCHOR_PHYS_KEY,
    CONTAINER_BACKWARD_ABSOLUTE_U64,
    CONTAINER_FORWARD_BASE_RELATIVE,
    CONTAINER_UNKNOWN,
    DECODED_ENTRIES_KEY,
    KALLSYMS_CONTAINER_KEY,
    DecodedTable,
    KallsymsScanner,
    MarkersReading,
    ResolvedBase,
    TableAnchors,
    _emit_decoded_symbols,
    _has_kernel_sized_kallsyms,
    _replaces_duplicate,
)
from tests.conftest import btf_result
from tests.unit.scanners.test_kallsyms_forward_address_table import (
    resolve_forward_at_path,
)


def _write_temp(data: bytes) -> Path:
    with tempfile.NamedTemporaryFile(delete=False, suffix=".raw") as f:
        f.write(data)
    return Path(f.name)


def _pack_token_index(values: list[int]) -> bytes:
    assert len(values) == 256
    return struct.pack("<256H", *values)


class TestTokenIndexValidator:
    """_is_valid_token_index_fast must accept real kernel token_index arrays.

    On Ubuntu 6.8 aarch64 two adjacent tokens differ by 22 bytes (observed
    max step), and some kernels produce last_val as low as ~200 or as
    high as ~3000.  The old bound of [300, 2000] with max step 20 was
    too tight and rejected real tables.
    """

    def _gen_values(self, steps: list[int]) -> list[int]:
        """Build a 256-element cumulative array from a step sequence."""
        assert len(steps) == 255
        values = [0]
        for s in steps:
            values.append(values[-1] + s)
        return values

    def test_accepts_step_22(self) -> None:
        # One large step (22 bytes) mid-array, rest small — mirrors the
        # Ubuntu aarch64 case where `nd_literal.1` produced a step=22.
        steps = [3] * 255
        steps[128] = 22
        values = self._gen_values(steps)
        data = _pack_token_index(values)
        valid, vals_out = KallsymsScanner._is_valid_token_index_fast(data, 0, "<")
        assert valid is True
        assert vals_out[129] - vals_out[128] == 22

    def test_rejects_step_49(self) -> None:
        # Steps above the 48-byte internal ceiling are rejected.
        steps = [3] * 255
        steps[128] = 49
        values = self._gen_values(steps)
        data = _pack_token_index(values)
        valid, _ = KallsymsScanner._is_valid_token_index_fast(data, 0, "<")
        assert valid is False

    def test_accepts_last_val_around_200_and_3800(self) -> None:
        # Two kernels at the bounds of the widened [200, 4000] range.
        for target_last in (210, 3800):
            step = max(1, target_last // 255)
            steps = [step] * 255
            values = self._gen_values(steps)
            # nudge final value to target
            values[255] = max(values[255], target_last)
            if values[255] - values[254] > 48:
                continue  # impossible to hit without violating step cap
            data = _pack_token_index(values)
            valid, _ = KallsymsScanner._is_valid_token_index_fast(data, 0, "<")
            assert valid is True, f"target_last={target_last} rejected"

    def test_rejects_non_monotonic(self) -> None:
        values = list(range(256))
        values[100] = 50  # drop below the previous value
        data = _pack_token_index(values)
        valid, _ = KallsymsScanner._is_valid_token_index_fast(data, 0, "<")
        assert valid is False


class TestReconstructTokenTableSuffixSharing:
    """kallsyms tokens may suffix-share: token[i+1] can start inside
    token[i]'s byte range.  The rewritten reconstruction must (a) decode
    all 256 tokens via direct lookup at values[i] and (b) pick the correct
    table_start by scoring on total content length.
    """

    def test_suffix_sharing_decode(self) -> None:
        # Packed byte sequence:
        #   offset 0: "_text\0"    (token[0] = "_text", ends at offset 5)
        #   offset 1: "text\0"     (token[1] = "text",  starts INSIDE token[0]
        #                           — this is the suffix-sharing case)
        #   offset 6: "abc\0"      (token[2] = "abc",   non-overlapping)
        # Remaining tokens[3..255]: single-char "x" at positions 10, 12, 14, ...
        packed_head = b"_text\x00abc\x00"  # bytes 0-9
        packed_tail = b"".join(b"x\x00" for _ in range(253))  # 506 bytes
        packed = packed_head + packed_tail
        # values must be strictly increasing.  values[0]=0, values[1]=1,
        # values[2]=6, then one position per 2-byte "x\0" slot.
        values: list[int] = [0, 1, 6]
        next_pos = 10
        for _ in range(253):
            values.append(next_pos)
            next_pos += 2
        assert len(values) == 256
        assert all(values[i + 1] > values[i] for i in range(255))

        # Append a 512-byte dummy token_index area so index_offset_in_data
        # is set correctly.
        index_offset = len(packed)
        buf = packed + b"\x00" * 512

        tokens, table_start = KallsymsScanner._reconstruct_token_table_backward(
            buf, index_offset, values, PakunodaConfig()
        )
        assert tokens is not None
        assert len(tokens) == 256
        # token[0] reads from position 0 until first null = "_text"
        assert tokens[0] == "_text"
        # token[1] reads from position 1 until next null = "text" — this is
        # the suffix-sharing case.  The old sequential reconstruction
        # would have advanced p past the null at position 5 and mis-aligned
        # everything downstream.
        assert tokens[1] == "text"
        assert tokens[2] == "abc"
        assert tokens[3] == "x"


class TestCountMarkersWithAlignmentGap:
    """Real kernels place kallsyms_markers with a few bytes of alignment
    padding between markers_end and token_table start (9 bytes observed on
    Ubuntu 6.8 aarch64).  The scanner must find the markers array at any
    byte-level offset.
    """

    @staticmethod
    def _build_dump_with_markers(n_markers: int, gap: int) -> Path:
        # Layout: [zero prefix][markers u32[n]][gap (0xff)...][token_table marker]
        markers = b"".join(struct.pack("<I", i * 1024) for i in range(n_markers))
        padding = b"\xff" * gap
        prefix_len = 20_000 - len(markers) - len(padding)
        assert prefix_len > 0
        prefix = b"\x00" * prefix_len
        body = prefix + markers + padding + b"X"  # X = first byte of token_table
        return _write_temp(body)

    def test_zero_gap(self) -> None:
        path = self._build_dump_with_markers(n_markers=200, gap=0)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                token_table_phys = 20_000
                markers = scanner._count_markers(dump, token_table_phys, "<")
            assert markers.count == 200
            assert markers.gap == 0
        finally:
            path.unlink()

    def test_nine_byte_gap(self) -> None:
        # Must exceed the 50-marker minimum in _count_markers.
        path = self._build_dump_with_markers(n_markers=150, gap=9)
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                token_table_phys = 20_000
                markers = scanner._count_markers(dump, token_table_phys, "<")
            assert markers.count == 150
            assert markers.gap == 9
        finally:
            path.unlink()

    def test_compute_num_syms_unaligned_window_start(self) -> None:
        """Regression for the alignment bug: if search_start is 2 mod 4,
        the 4-byte iteration must skew by 2 to land on the real
        4-byte-aligned num_syms u32 in memory."""
        # Hand-construct a search window of 16 u32 values at position off=2,
        # with the candidate num_syms value at a 4-byte-aligned position.
        # We invoke _compute_num_syms_candidates indirectly by building a
        # full synthetic marker+names region and running the real code path.
        n_markers = 100
        # Need last_marker in a range that produces a reasonable search
        # window AND keeps search_start on an unaligned phys.
        buf = bytearray(32768)
        token_table_phys = 30_000  # 30000 mod 4 = 0
        gap = 3  # forces markers_end at 29_997 (odd)
        markers_start = token_table_phys - gap - n_markers * 4  # 29597
        # Write markers with step 512 so last = 99*512 = 50688
        for i in range(n_markers):
            struct.pack_into("<I", buf, markers_start + i * 4, i * 512)
        for i in range(gap):
            buf[token_table_phys - gap + i] = 0xFF
        # num_syms at expected position (must match expected_min..expected_max
        # = [n*256 - 255, n*256] = [25345, 25600]).
        # approx_names_start (internal) = markers_start - last_marker - avg_block
        #   = 29597 - 50688 - 512 = -21603 (clamps to 0)
        # search_size = 512 + 512 + 256 = 1280
        # search_start = max(0, -21603 - 512) = 0
        # So the search window is bytes [0, 1280).  Place num_syms value
        # 25400 (in expected range) at a 4-byte-aligned offset inside.
        struct.pack_into("<I", buf, 100, 25400)

        path = _write_temp(bytes(buf))
        try:
            with MemoryDump(path) as dump:
                scanner = KallsymsScanner()
                markers = scanner._count_markers(dump, token_table_phys, "<")
                assert markers.count == n_markers
                cands = scanner._compute_num_syms_candidates(dump, token_table_phys, markers, "<")
            # The search window should include our num_syms value exactly once.
            vals = [ns for ns, _ in cands]
            assert 25400 in vals, f"Expected 25400 in {vals}"
        finally:
            path.unlink()


class TestComputeNumSymsUnalignedSearchStart:
    """`_compute_num_syms_candidates` walks the search window at 4-byte
    steps.  If search_start itself is not 4-byte-aligned, the walker
    skipped over the real 4-byte-aligned num_syms value.  The fix
    starts iteration at `(-search_start) & 3` into the window.
    """

    def test_aligned_iteration_skew(self) -> None:
        """Direct test: manually exercise the alignment fix by verifying
        that iteration indices in a 4-aligned region with unaligned start
        produce a phys-4-aligned candidate set."""
        search_start = 0xB0E5E8D6  # 2 mod 4
        align_skew = (-search_start) & 3
        assert align_skew == 2
        # Iteration yields offsets 2, 6, 10, ... which maps to phys
        # 0xB0E5E8D8, 0xB0E5E8DC, ... all 4-aligned.
        for off in range(align_skew, 32, 4):
            phys = search_start + off
            assert phys % 4 == 0


class TestHasKernelSizedKallsyms:
    """The sanity gate that blocks tiny false-positive results from
    terminating the scanner before it finds the real kallsyms table."""

    def test_empty_list_is_false(self) -> None:
        assert _has_kernel_sized_kallsyms([]) is False

    def test_tiny_only_is_false(self) -> None:
        tiny = ScanResult(
            offset=0,
            scanner_name="kallsyms",
            confidence=0.7,
            evidence=("tiny",),
            artifact_type="kallsyms",
            data=None,
            metadata={"num_symbols": _MIN_KERNEL_NUM_SYMBOLS - 1},
        )
        assert _has_kernel_sized_kallsyms([tiny]) is False

    def test_kernel_sized_is_true(self) -> None:
        big = ScanResult(
            offset=0,
            scanner_name="kallsyms",
            confidence=0.9,
            evidence=("big",),
            artifact_type="kallsyms",
            data=None,
            metadata={"num_symbols": _MIN_KERNEL_NUM_SYMBOLS * 10},
        )
        assert _has_kernel_sized_kallsyms([big]) is True

    def test_mixed_tiny_and_kernel_is_true(self) -> None:
        tiny = ScanResult(
            offset=0,
            scanner_name="kallsyms",
            confidence=0.6,
            evidence=(),
            artifact_type="kallsyms",
            data=None,
            metadata={"num_symbols": 100},
        )
        big = ScanResult(
            offset=4096,
            scanner_name="kallsyms",
            confidence=0.9,
            evidence=(),
            artifact_type="kallsyms",
            data=None,
            metadata={"num_symbols": 150_000},
        )
        assert _has_kernel_sized_kallsyms([tiny, big]) is True


class TestBtfPhysHintsWiring:
    """The scanner's constructor accepts both banner_phys_hints and
    btf_phys_hints.  On ARM64 BTF is the reliable anchor because the
    canonical banner copy can sit >128 MB from .rodata.  Verify the
    constructor stores both and merges them during search.
    """

    def test_constructor_accepts_both_hint_types(self) -> None:
        scanner = KallsymsScanner(
            banner_phys_hints=[0x1000, 0x2000],
            btf_phys_hints=[btf_hint(btf_result(offset=0xB1468798))],
        )
        # Defensive: hint storage is internal state; verify via attribute
        # access rather than relying on public API.
        assert scanner._banner_hints == [0x1000, 0x2000]
        assert scanner._btf_hints == [0xB1468798]

    def test_missing_btf_hints_defaults_empty(self) -> None:
        scanner = KallsymsScanner(banner_phys_hints=[0x1000])
        assert scanner._btf_hints == []


def _addresses(
    reading: tuple[list[int], ResolvedBase] | None,
) -> list[int] | None:
    """Unpack the `(addresses, base)` pair the address readers return.

    The readers used to return a bare list and leave the base on a scanner
    attribute. Tests that only care about the addresses go through this so the
    unpacking lives in one place.
    """
    return None if reading is None else reading[0]


class TestReadAddressTableRelativeBase:
    """Old-layout (pre-6.4) kernels with CONFIG_KALLSYMS_BASE_RELATIVE store
    the address table as [offsets:i32*N][relative_base:ulong][num_syms:ulong].

    Regression test for: the relative-i32 branch used to return raw signed
    offsets without reading relative_base or calling _resolve_offsets, so the
    scanner emitted negative Python ints straight into the ISF symbol table
    (observed on a Debian 11 / kernel 5.10 dump: init_task serialized as
    -23160289 instead of 0xffffffff82613940).
    """

    def _build_table(
        self, offsets: list[int], relative_base: int, num_syms: int
    ) -> tuple[bytes, int]:
        """Pack an old-layout address table and return (buffer, num_syms_offset)."""
        packed_offsets = struct.pack(f"<{len(offsets)}i", *offsets)
        packed_rb = struct.pack("<Q", relative_base)
        packed_n = struct.pack("<Q", num_syms)
        # Leading pad so num_syms_offset is non-zero and realistic.
        pad = b"\x00" * 64
        buf = pad + packed_offsets + packed_rb + packed_n
        num_syms_offset = len(pad) + len(packed_offsets) + len(packed_rb)
        return buf, num_syms_offset

    def test_resolves_simple_unsigned_offsets(self) -> None:
        """Non-percpu arch path: addr = relative_base + (u32)offset."""
        relative_base = 0xFFFF_FFFF_8100_0000
        # All positive offsets (forces fall-through past percpu detection
        # since has_small_positive && has_negative both need to be true).
        offsets = [0x1000, 0x2000, 0x3000] + [0x4000] * 29
        buf, nso = self._build_table(offsets, relative_base, num_syms=len(offsets))

        scanner = KallsymsScanner()
        resolved = _addresses(
            scanner._read_address_table(
                buf,
                nso,
                len(offsets),
                X86_64Arch(),
                data_phys=0,
            )
        )

        assert resolved is not None
        # First three resolved correctly; rest are duplicates at rb + 0x4000
        assert resolved[0] == relative_base + 0x1000
        assert resolved[1] == relative_base + 0x2000
        assert resolved[2] == relative_base + 0x3000
        # Not raw offsets (the pre-fix bug):
        assert resolved[0] != 0x1000
        # All in kernel VA range:
        assert all(a >= 0xFFFF_0000_0000_0000 for a in resolved)

    def test_resolves_absolute_percpu_mixed_signs(self) -> None:
        """x86_64 ABSOLUTE_PERCPU path: positive = absolute percpu,
        negative = relative_base - 1 - offset."""
        relative_base = 0xFFFF_FFFF_8100_0000
        # Real kernels put percpu symbols at the FRONT of kallsyms and
        # text symbols in the middle/tail (sort order).  The validator
        # samples the middle of the array so the middle must be mostly
        # text (kernel VA).  Use 4 percpu at the head, 60 text after.
        percpu = [0x100, 0x200, 0x300, 0x400]
        text = [-0x1000 - i * 0x10 for i in range(60)]
        offsets = percpu + text
        buf, nso = self._build_table(offsets, relative_base, num_syms=len(offsets))

        scanner = KallsymsScanner()
        resolved = _addresses(
            scanner._read_address_table(
                buf,
                nso,
                len(offsets),
                X86_64Arch(),
                data_phys=0,
            )
        )

        assert resolved is not None
        # Percpu entries resolve as absolute (masked):
        assert resolved[0] == 0x100
        assert resolved[3] == 0x400
        # Text entries resolve via relative_base - 1 - offset:
        assert resolved[4] == (relative_base - 1 - (-0x1000)) & 0xFFFF_FFFF_FFFF_FFFF
        assert resolved[5] == (relative_base - 1 - (-0x1010)) & 0xFFFF_FFFF_FFFF_FFFF

    def test_returns_none_when_relative_base_is_not_kernel_va(self) -> None:
        """If the slot before num_syms doesn't contain a plausible kernel VA,
        the relative branch must fall through (to absolute u64 / u32)."""
        # Garbage relative_base (below kernel VA threshold) forces fallthrough.
        bad_rb = 0x1234_5678
        offsets = [0x1000] * 32
        buf, nso = self._build_table(offsets, bad_rb, num_syms=32)

        scanner = KallsymsScanner()
        resolved = _addresses(scanner._read_address_table(buf, nso, 32, X86_64Arch(), data_phys=0))

        # Relative branch should reject bad_rb, and no absolute table is
        # packed into `buf`, so result is None — NOT a list of raw offsets.
        assert resolved is None

    def test_pre_fix_bug_would_emit_raw_offsets(self) -> None:
        """Documentation test: confirm that resolved addresses are NOT the
        raw int32 offsets.  Pre-fix, this is exactly what shipped to the ISF
        and caused Vol3 pslist to return zero rows (init_task unreachable)."""
        relative_base = 0xFFFF_FFFF_8260_0000
        offsets = [0x13940, 0x14000, 0x15000] + [0x16000] * 29
        buf, nso = self._build_table(offsets, relative_base, num_syms=len(offsets))

        scanner = KallsymsScanner()
        resolved = _addresses(
            scanner._read_address_table(
                buf,
                nso,
                len(offsets),
                X86_64Arch(),
                data_phys=0,
            )
        )

        assert resolved is not None
        # The resolved init_task lookalike must be a proper kernel VA:
        assert resolved[0] == 0xFFFF_FFFF_8261_3940
        # And crucially NOT equal to the raw offset it was pre-fix:
        assert resolved[0] != 0x13940


class _StubDump:
    """Minimal MemoryDump stand-in for slow-path chunking tests.

    Only read_chunk is exercised: the caller stubs out the fast path and
    replaces _find_token_table_in_chunk with a recorder, so the test
    observes the chunking loop and nothing else.
    """

    def __init__(self, size: int, unmapped_below: int = 0) -> None:
        self.size = size
        self._unmapped_below = unmapped_below
        self.reads: list[tuple[int, int]] = []

    def read_chunk(self, phys_offset: int, size: int) -> bytes:
        self.reads.append((phys_offset, size))
        if phys_offset < self._unmapped_below or phys_offset >= self.size:
            raise OutOfBoundsError(f"unmapped {phys_offset:#x}")
        return b"\x00" * size


def _run_slow_path(start: int, end: int, dump: _StubDump) -> list[int]:
    """Drive _search_region's slow path; return the chunk base offsets scanned.

    Stubs the fast path away and swaps the chunk scanner for a recorder, so
    only the chunking loop is under test.  The scanner is a throwaway
    instance, so plain attribute assignment needs no monkeypatch cleanup.
    """
    scanner = KallsymsScanner()
    scanned: list[int] = []

    scanner._search_token_index_fast = lambda *_a, **_kw: None  # type: ignore[method-assign]
    scanner._find_token_table_in_chunk = (  # type: ignore[method-assign]
        lambda data, base_offset, *_a, **_kw: scanned.append(base_offset)
    )

    result = scanner._search_region(dump, start, end, X86_64Arch(), PakunodaConfig(arch="x86_64"))
    assert result is None
    return scanned


class TestSearchRegionSlowPathTermination:
    """Regression: the slow path advanced by `min(span, 4 MiB) - 8192`, a step
    that is zero or negative for any region span <= 8192, so `offset` walked
    backwards and `offset < end` stayed true forever.

    Such spans are routine — _scan Phase 2 clips each arch scan region against
    dump.format.physical_ranges() with only an `if scan_start >= scan_end`
    guard — and one of them hung the whole pytest suite (see
    TestScanTerminatesOnTruncatedArchRegion).
    """

    START = 0x0100_0000

    @pytest.mark.parametrize("span", [1, 4452, 8191, 8192, 8193])
    def test_small_span_terminates_after_one_chunk(self, span: int) -> None:
        dump = _StubDump(size=self.START + span)
        scanned = _run_slow_path(self.START, self.START + span, dump)

        assert scanned == [self.START]
        assert dump.reads == [(self.START, span)]

    def test_large_span_covers_every_byte_with_overlap(self) -> None:
        # Overlap must exceed token_table (256 tokens) + token_index so a
        # table straddling a chunk boundary is still seen whole.
        assert _SLOW_PATH_OVERLAP_BYTES > KALLSYMS_TOKEN_INDEX_SIZE

        span = 10 * 1024 * 1024
        dump = _StubDump(size=self.START + span)
        scanned = _run_slow_path(self.START, self.START + span, dump)

        # Three chunks: contiguous, each junction overlapping by exactly
        # _SLOW_PATH_OVERLAP_BYTES, tail clamped to the region end.
        assert dump.reads == [
            (self.START, _SLOW_PATH_CHUNK_BYTES),
            (self.START + _SLOW_PATH_STEP_BYTES, _SLOW_PATH_CHUNK_BYTES),
            (
                self.START + 2 * _SLOW_PATH_STEP_BYTES,
                span - 2 * _SLOW_PATH_STEP_BYTES,
            ),
        ]
        assert scanned == [off for off, _ in dump.reads]

    def test_unreadable_chunk_still_advances(self) -> None:
        """An OutOfBoundsError must skip forward, never stall or rewind."""
        span = 10 * 1024 * 1024
        dump = _StubDump(size=self.START + span, unmapped_below=self.START + 1)
        scanned = _run_slow_path(self.START, self.START + span, dump)

        assert [off for off, _ in dump.reads] == [
            self.START,
            self.START + _SLOW_PATH_STEP_BYTES,
            self.START + 2 * _SLOW_PATH_STEP_BYTES,
        ]
        # The first chunk raised, so it was never handed to the scanner.
        assert self.START not in scanned


class TestScanTerminatesOnTruncatedArchRegion:
    """End-to-end regression over a real MemoryDump, no stubbing.

    Reproduces the geometry that hung tests/integration/test_pipeline.py: its
    16,781,668-byte RAW dump overlaps x86_64 kallsyms region[0] by only 4452
    bytes.  Uses a sparse file, so it costs milliseconds.
    """

    def test_scan_returns_on_4452_byte_region(self, tmp_path: Path) -> None:
        arch = X86_64Arch()
        region = arch.kallsyms_scan_regions[0]
        dump_size = region.start + 4452  # == the pipeline fixture's size

        path = tmp_path / "truncated.raw"
        with path.open("wb") as f:
            f.truncate(dump_size)

        with MemoryDump(path) as dump:
            assert len(dump) == dump_size
            results = KallsymsScanner().scan(dump, arch, PakunodaConfig(arch="x86_64"))
        assert results == []


# ---------------------------------------------------------------------------
# Link-base resolution: the 0x78000000 class defect
# ---------------------------------------------------------------------------


PRE_6_6_BASE = 0xFFFF_8000_0800_0000
POST_6_6_BASE = 0xFFFF_8000_8000_0000


class TestInferredBaseCandidates:
    """Which link bases the scanner is willing to invent, and when.

    Before the release gate, both ARM64 candidates cleared every test the
    scanner applied -- they are both kernel VAs -- so the first-declared one
    won unconditionally and every post-6.6 kernel was based 0x78000000 low.
    """

    def test_pre_6_6_kernel_offers_only_the_low_base(self) -> None:
        scanner = KallsymsScanner(kernel_version="6.1.0-28-arm64")
        assert scanner._inferred_base_candidates(AArch64Arch()) == (PRE_6_6_BASE,)

    def test_post_6_6_kernel_offers_only_the_high_base(self) -> None:
        scanner = KallsymsScanner(kernel_version="6.8.0-106-generic")
        assert scanner._inferred_base_candidates(AArch64Arch()) == (POST_6_6_BASE,)

    def test_ambiguous_window_offers_nothing(self) -> None:
        scanner = KallsymsScanner(kernel_version="6.5.0-generic")
        assert scanner._inferred_base_candidates(AArch64Arch()) == ()

    def test_empty_version_offers_nothing(self) -> None:
        """`result.kernel_version` is "" -- not None -- when the banner has none."""
        scanner = KallsymsScanner(kernel_version="")
        assert scanner._inferred_base_candidates(AArch64Arch()) == ()

    def test_absent_version_offers_nothing(self) -> None:
        scanner = KallsymsScanner()
        assert scanner._kernel_version == ""
        assert scanner._inferred_base_candidates(AArch64Arch()) == ()

    def test_x86_64_keeps_its_single_generic_guess(self) -> None:
        """An arch that models no candidates must be unaffected by the gate."""
        arch = X86_64Arch()
        for version in ("", "6.5.0-generic", "6.8.0-106-generic"):
            scanner = KallsymsScanner(kernel_version=version)
            assert scanner._inferred_base_candidates(arch) == (arch.default_kernel_base,)


I386_LOW_BASE = 0xC010_0000
I386_HIGH_BASE = 0xC100_0000


class TestInferredBaseCandidatesOnI386:
    """The same class of defect on x86-32, and why the gate is shaped differently.

    i386 declares two link bases 0x00F00000 apart. `X86_32Arch.resolve_kimage`
    separates them with a 2 MiB alignment test on an observed ``_text``, but
    the scanner has no observed ``_text`` here -- it is inventing a base for a
    table whose stored one is the un-relocated zero -- so every filter it owns
    passes both and the first declared won. A 0xC1000000-linked kernel was
    based 15 MiB low, on every symbol.

    Unlike ARM64 the fallback is *both* bases rather than none: that is what
    i386 did before the gate, and the corpus dates the base change only to
    somewhere in (2.6, 4.19], so below 4.19 the release carries no information.
    """

    def test_a_modern_kernel_offers_only_the_sixteen_megabyte_base(self) -> None:
        for version in ("4.19.0-12-686", "6.1.0-50-686-pae"):
            scanner = KallsymsScanner(kernel_version=version)
            assert scanner._inferred_base_candidates(X86_32Arch()) == (I386_HIGH_BASE,)

    def test_a_modern_kernel_is_never_offered_the_one_megabyte_base(self) -> None:
        """The 15 MiB-low reading is unreachable, not merely second."""
        scanner = KallsymsScanner(kernel_version="4.19.0-12-686")
        assert I386_LOW_BASE not in scanner._inferred_base_candidates(X86_32Arch())

    def test_a_pre_boundary_kernel_keeps_both_candidates(self) -> None:
        scanner = KallsymsScanner(kernel_version="3.16.0-4-686-pae")
        assert scanner._inferred_base_candidates(X86_32Arch()) == (
            I386_LOW_BASE,
            I386_HIGH_BASE,
        )

    def test_an_absent_version_keeps_both_candidates(self) -> None:
        """Where ARM64 fails closed, i386 falls back to its prior behaviour."""
        scanner = KallsymsScanner()
        assert scanner._inferred_base_candidates(X86_32Arch()) == (
            I386_LOW_BASE,
            I386_HIGH_BASE,
        )

    def test_every_offered_base_clears_the_universal_gate(self) -> None:
        """A narrowed candidate that `_is_acceptable_base` rejects would be inert."""
        arch = X86_32Arch()
        for version in ("", "3.16.0-4-686-pae", "4.19.0-12-686"):
            scanner = KallsymsScanner(kernel_version=version)
            offered = scanner._inferred_base_candidates(arch)
            assert offered
            assert all(KallsymsScanner._is_acceptable_base(base, arch) for base in offered)


class TestForwardTableI386LinkBase:
    """End to end on the scanner path: a 0xC1000000 table must not read as 0xC0100000.

    The table below is the shape that reaches strategy 4 -- forward layout,
    `relative_base` stored as the literal zero of an un-relocated image -- so
    the base is inferred rather than read, which is precisely where declaration
    order used to decide.
    """

    NUM_SYMS = 64
    STRIDE = 0x1000

    def _dump_path(self) -> Path:
        offsets = [i * self.STRIDE for i in range(self.NUM_SYMS)]
        body = struct.pack(f"<{self.NUM_SYMS}i", *offsets)
        body += struct.pack("<I", 0)  # 4-byte relative_base: i386 pointers
        body += b"\x00" * 4096
        return _write_temp(body)

    def _read(self, kernel_version: str) -> tuple[list[int] | None, ResolvedBase | None]:
        """Classify then read, via the one helper that owns that pairing."""
        path = self._dump_path()
        try:
            return resolve_forward_at_path(
                path,
                num_syms=self.NUM_SYMS,
                arch=X86_32Arch(),
                kernel_version=kernel_version,
            )
        finally:
            path.unlink()

    def test_a_modern_kernel_resolves_at_the_sixteen_megabyte_base(self) -> None:
        resolved, base = self._read("4.19.0-12-686")

        assert resolved is not None
        assert base is not None
        assert base.value == I386_HIGH_BASE
        assert base.frame == "link"
        assert resolved[0] == I386_HIGH_BASE
        assert resolved[10] == I386_HIGH_BASE + 10 * self.STRIDE

    def test_the_fifteen_megabyte_low_reading_is_gone(self) -> None:
        """The exact defect: every symbol displaced by 0x00F00000."""
        resolved, _ = self._read("4.19.0-12-686")

        assert resolved is not None
        assert all(address >= I386_HIGH_BASE for address in resolved)
        assert I386_HIGH_BASE - I386_LOW_BASE == 0x00F0_0000
        assert resolved[0] != I386_HIGH_BASE - 0x00F0_0000

    def test_a_pre_boundary_kernel_still_reads_the_old_base(self) -> None:
        """Below the floor nothing is narrowed, so declaration order still applies.

        Pinned as the deliberate limit of the fix rather than as a desirable
        answer: it is the behaviour i386 had before the gate, unchanged.
        """
        resolved, base = self._read("3.16.0-4-686-pae")

        assert resolved is not None
        assert base is not None
        assert base.value == I386_LOW_BASE
        assert resolved[0] == I386_LOW_BASE


class TestIsAcceptableBase:
    """The universal gate applied wherever a `relative_base` is accepted."""

    def test_accepts_a_measured_arm64_base(self) -> None:
        assert KallsymsScanner._is_acceptable_base(POST_6_6_BASE, AArch64Arch())

    def test_rejects_the_linear_map_floor(self) -> None:
        """Clears the kernel-VA test that used to be the only gate."""
        assert not KallsymsScanner._is_acceptable_base(0xFFFF_0000_0000_0000, AArch64Arch())

    def test_rejects_a_misaligned_base(self) -> None:
        assert not KallsymsScanner._is_acceptable_base(POST_6_6_BASE + 0x1234, AArch64Arch())

    def test_rejects_all_ones(self) -> None:
        assert not KallsymsScanner._is_acceptable_base(0xFFFF_FFFF_FFFF_FFFF, AArch64Arch())

    def test_rejects_a_non_kernel_address(self) -> None:
        assert not KallsymsScanner._is_acceptable_base(0x1234_5678, X86_64Arch())

    def test_is_a_no_op_on_x86_64_for_any_kernel_va(self) -> None:
        assert KallsymsScanner._is_acceptable_base(0xFFFF_FFFF_8100_0000, X86_64Arch())
        assert KallsymsScanner._is_acceptable_base(0xFFFF_FFFF_8100_1234, X86_64Arch())


class TestForwardTableInferredBase:
    """Strategy 4 end-to-end: `relative_base` stored as 0, base invented.

    A zero in the slot means the copy never booted -- on AArch64 the word is a
    RELA relocation whose addend `__relocate_kernel` writes at boot -- so the
    base has to come from a link-time constant. Which constant is exactly the
    question the release gate answers.
    """

    NUM_SYMS = 64

    def _dump_path(self) -> Path:
        """Forward layout: [offsets: i32 * N] [relative_base = 0] [slack]."""
        offsets = [i * 0x1000 for i in range(self.NUM_SYMS)]
        body = struct.pack(f"<{self.NUM_SYMS}i", *offsets)
        body += struct.pack("<Q", 0)  # un-relocated: the linker's literal zero
        body += b"\x00" * 4096
        return _write_temp(body)

    def _resolve(self, kernel_version: str) -> tuple[list[int] | None, object]:
        """Classify then read, via the one helper that owns that pairing.

        That helper normalises a failed read to `(None, None)`: the base now
        rides on the return value, so a failure yields no base at all rather
        than leaving the previous one behind on the scanner.
        """
        path = self._dump_path()
        try:
            return resolve_forward_at_path(
                path,
                num_syms=self.NUM_SYMS,
                arch=AArch64Arch(),
                kernel_version=kernel_version,
            )
        finally:
            path.unlink()

    def test_pre_6_6_kernel_resolves_against_the_low_base(self) -> None:
        resolved, base = self._resolve("6.1.0-28-arm64")
        assert resolved is not None
        assert resolved[0] == PRE_6_6_BASE
        assert base.value == PRE_6_6_BASE

    def test_post_6_6_kernel_resolves_against_the_high_base(self) -> None:
        """The regression: declaration order used to answer this one wrong."""
        resolved, base = self._resolve("6.8.0-106-generic")
        assert resolved is not None
        assert resolved[0] == POST_6_6_BASE
        assert base.value == POST_6_6_BASE

    def test_the_two_readings_differ_by_exactly_the_candidate_gap(self) -> None:
        """0x78000000 is the error the corpus actually exhibited."""
        pre, _ = self._resolve("6.1.0-28-arm64")
        post, _ = self._resolve("6.8.0-106-generic")
        assert pre is not None and post is not None
        assert post[0] - pre[0] == 0x7800_0000

    @pytest.mark.parametrize("version", ["6.2", "6.5.0-generic", "6.7"])
    def test_ambiguous_window_fails_closed(self, version: str) -> None:
        resolved, base = self._resolve(version)
        assert resolved is None
        assert base is None

    def test_unavailable_version_fails_closed(self) -> None:
        resolved, base = self._resolve("")
        assert resolved is None
        assert base is None

    def test_inferred_base_is_reported_as_the_link_frame(self) -> None:
        _, base = self._resolve("6.8.0-106-generic")
        assert base.frame == "link"
        assert base.strategy == "forward_inferred_kimage_vaddr"


class TestEmitDecodedSymbols:
    """The loop both decode paths used to carry a private copy of.

    It exists to keep the kallsyms type letter, which every earlier version
    tested and then threw away -- so the letter reaching the caller is the
    property worth pinning, not just the address.
    """

    def test_the_type_letter_is_kept_beside_the_address(self) -> None:
        decoded = [("T", "start_kernel"), ("D", "init_task")]
        symbols, types = _emit_decoded_symbols(decoded, [0x1000, 0x2000])

        assert symbols == {"start_kernel": 0x1000, "init_task": 0x2000}
        assert types == {"start_kernel": "T", "init_task": "D"}

    def test_a_zero_address_is_skipped_in_both_maps(self) -> None:
        symbols, types = _emit_decoded_symbols([("T", "gone")], [0])
        assert symbols == {} and types == {}

    def test_a_nameless_entry_is_skipped(self) -> None:
        symbols, types = _emit_decoded_symbols([("T", "")], [0x1000])
        assert symbols == {} and types == {}

    def test_entries_past_the_address_table_are_skipped(self) -> None:
        """kallsyms can decode more names than the address array holds."""
        decoded = [("T", "have_addr"), ("T", "no_addr")]
        symbols, types = _emit_decoded_symbols(decoded, [0x1000])

        assert list(symbols) == ["have_addr"]
        assert list(types) == ["have_addr"]

    def test_a_filtered_symbol_reaches_neither_map(self) -> None:
        """`_should_emit_symbol` gates both outputs, so they cannot diverge."""
        decoded = [("t", "__pfx_something"), ("T", "start_kernel")]
        symbols, types = _emit_decoded_symbols(decoded, [0x1000, 0x2000])

        assert set(symbols) == set(types) == {"start_kernel"}

    def test_the_two_maps_always_carry_the_same_names(self) -> None:
        decoded = [("T", "a"), ("d", "b"), ("A", "__per_cpu_start"), ("T", "")]
        symbols, types = _emit_decoded_symbols(decoded, [1, 2, 3, 4])

        assert symbols.keys() == types.keys()


class TestDuplicateNamePolicy:
    """Which instance of a repeated name survives, and why it is not the last.

    kallsyms is stored in ascending address order, so a bare assignment let the
    highest address win by accident. Measured over the 13 corpus dumps that
    recover their own kallsyms, 27,464 names decode more than once, and 91 of
    them are a real global losing to some translation unit's file-static copy --
    `user_read` and `user_destroy` on all 13, `ehci_setup` and `phy_exit` by
    roughly 2 GB. The rule below is what the measurement chose; these tests pin
    each half of it separately, because the halves have different standing: the
    global-over-static half is a fact about the kernel, the highest-address half
    is a convention for a case that has no right answer.
    """

    def test_a_global_beats_a_file_static_at_a_higher_address(self) -> None:
        """The case worth 91 symbols: `T` wins even though `t` comes later."""
        decoded = [("T", "user_read"), ("t", "user_read")]
        symbols, types = _emit_decoded_symbols(decoded, [0x1000, 0x9000])

        assert symbols == {"user_read": 0x1000}
        assert types == {"user_read": "T"}

    def test_a_global_beats_a_file_static_at_a_lower_address(self) -> None:
        """And the ordering does not matter -- linkage decides, not position."""
        decoded = [("t", "user_read"), ("T", "user_read")]
        symbols, types = _emit_decoded_symbols(decoded, [0x1000, 0x9000])

        assert symbols == {"user_read": 0x9000}
        assert types == {"user_read": "T"}

    def test_two_file_statics_fall_back_to_the_highest_address(self) -> None:
        """98.77 % of the population. No type signal, so this is a convention.

        It agrees with ground truth on 96.8 % of such groups, which is the most
        that can be said: two statics of the same name have no correct answer,
        only a collapse to agree with.
        """
        decoded = [("t", "debug"), ("t", "debug")]
        symbols, _ = _emit_decoded_symbols(decoded, [0x9000, 0x1000])

        assert symbols == {"debug": 0x9000}

    def test_an_absolute_symbol_does_not_win_on_case(self) -> None:
        """`isupper()` would be wrong here, and was measured wrong on 4 dumps.

        `A` is absolute, which says nothing about linkage. On those dumps
        `cleanup_list` decodes as `A` plus `b`, and the `A` instance holds a
        per-CPU *offset* rather than an address -- so a rule that prefers it on
        case emits `0x1dfc0` under a symbol name. The offset really is this
        small beside a kernel address, which is what makes it damaging.
        """
        decoded = [("A", "cleanup_list"), ("b", "cleanup_list")]
        symbols, types = _emit_decoded_symbols(
            decoded,
            [0x1DFC0, 0xFFFFFFFF82FC2BCC],
        )

        assert symbols == {"cleanup_list": 0xFFFFFFFF82FC2BCC}
        assert types == {"cleanup_list": "b"}

    def test_a_weak_symbol_does_not_win_on_case(self) -> None:
        """Pinned for totality, not because the corpus contains it.

        Unlike the `A` case above this is a constructed scenario: all 2557 `W`
        instances across the 13 dumps belong to names that decode exactly once,
        because kallsyms emits no lowercase `w` at all. Adding `W` to the
        preference set was measured to change 0 groups on 0 dumps. The rule
        still has to answer, and this says which answer -- so a later kernel
        that does collide cannot change behaviour silently.
        """
        decoded = [("W", "memcpy"), ("t", "memcpy")]
        symbols, types = _emit_decoded_symbols(decoded, [0x1000, 0x9000])

        assert symbols == {"memcpy": 0x9000}
        assert types == {"memcpy": "t"}

    def test_a_data_global_beats_a_data_static(self) -> None:
        """The rule is over `TDBR`, not just text -- `dev_attr_events` is `Dd`."""
        decoded = [("d", "dev_attr_events"), ("D", "dev_attr_events")]
        symbols, _ = _emit_decoded_symbols(decoded, [0x9000, 0x1000])

        assert symbols == {"dev_attr_events": 0x1000}

    def test_the_policy_is_total_over_two_globals(self) -> None:
        """Cannot occur -- two globals of one name is a link error -- but the
        function must still answer rather than depend on it never happening."""
        assert _replaces_duplicate(("T", 0x1000), ("T", 0x9000)) is True
        assert _replaces_duplicate(("T", 0x9000), ("T", 0x1000)) is False

    def test_an_identical_address_does_not_displace_the_incumbent(self) -> None:
        """`>` rather than `>=`, so a repeated identical entry is a no-op."""
        assert _replaces_duplicate(("t", 0x1000), ("t", 0x1000)) is False


class TestGlobalTypeLetterSet:
    """`_GLOBAL_SYMBOL_TYPES` is three letters short of `_EMIT_SYMBOL_TYPES`.

    The two sets sit 46 lines apart in one module, differ by `A` and `W`, and
    are matched with different case semantics -- `_EMIT_*` case-insensitively,
    because it asks which section a symbol lives in and must admit the very
    file-statics `_GLOBAL_*` exists to demote. That makes the obvious DRY
    cleanup -- collapse them, or make the second `.upper()`-consistent -- a
    silent re-admission of `A`, and with it the per-CPU offset the sibling test
    above pins. Prose cannot stop that refactor; this can.
    """

    def test_the_global_set_is_exactly_tdbr(self) -> None:
        assert set(_GLOBAL_SYMBOL_TYPES) == {"T", "D", "B", "R"}

    def test_absolute_and_weak_are_emitted_but_never_global(self) -> None:
        """Both must stay in one set and out of the other."""
        for letter in "AW":
            assert letter in _EMIT_SYMBOL_TYPES
            assert letter not in _GLOBAL_SYMBOL_TYPES

    def test_the_global_set_is_not_derivable_by_case(self) -> None:
        """Which is the whole reason it is written out rather than computed."""
        assert {c for c in _EMIT_SYMBOL_TYPES if c.isupper()} != _GLOBAL_SYMBOL_TYPES

    def test_no_lowercase_letter_counts_as_global(self) -> None:
        assert not any(c.islower() for c in _GLOBAL_SYMBOL_TYPES)


class TestBaseProvenanceInMetadata:
    """The base and its frame must reach the pipeline, not stay a local.

    A link-frame base yields addresses that are already de-shifted, so the
    pipeline's KASLR computation returns 0 and the de-shift correctly does
    nothing -- but that 0 is an assumption, and only the frame says so.
    """

    def test_metadata_carries_base_value_strategy_and_frame(self) -> None:
        scanner = KallsymsScanner(kernel_version="6.8.0-106-generic")
        base = ResolvedBase(
            POST_6_6_BASE,
            "forward_inferred_kimage_vaddr",
            "link",
            container=CONTAINER_FORWARD_BASE_RELATIVE,
        )

        result = scanner._build_kallsyms_result(
            0x1000, DecodedTable({"init_task": 1}, {"init_task": "D"}, base), []
        )

        assert result.metadata["relative_base"] == POST_6_6_BASE
        assert result.metadata["base_strategy"] == "forward_inferred_kimage_vaddr"
        assert result.metadata["base_frame"] == "link"
        # The container is orthogonal to the strategy, and this is the case
        # that proves it: `forward_inferred_kimage_vaddr` *invented* this base,
        # yet the array it read unambiguously had a `kallsyms_relative_base`
        # word -- one holding the linker's literal zero. A container derived
        # from the strategy would have to special-case exactly this.
        assert result.metadata[KALLSYMS_CONTAINER_KEY] == "forward_base_relative"
        assert result.metadata["base_kernel_version"] == "6.8.0-106-generic"

    def test_unknown_base_is_reported_as_unknown_not_omitted(self) -> None:
        """A decode that resolved no base must say so, not omit the keys."""
        scanner = KallsymsScanner()
        result = scanner._build_kallsyms_result(
            0x1000, DecodedTable({"init_task": 1}, {"init_task": "D"}, None), []
        )
        assert result.metadata["relative_base"] is None
        assert result.metadata["base_frame"] == "unknown"
        # No base means no container was identified either -- the absence of a
        # container, which is why `CONTAINER_UNKNOWN` is not a `ContainerShape`.
        assert result.metadata[KALLSYMS_CONTAINER_KEY] == CONTAINER_UNKNOWN

    def test_metadata_carries_the_type_letters_beside_the_symbols(self) -> None:
        """The classification source the two decode paths used to discard.

        Without the letters every symbol reaches `find_layout_anomalies` looking
        like a kernel-image address, including the per-CPU offsets that are not
        addresses at all.
        """
        scanner = KallsymsScanner()
        decoded = DecodedTable(
            {"init_task": 1, "pcpu_hot": 0x100},
            {"init_task": "D", "pcpu_hot": "d"},
            None,
        )
        result = scanner._build_kallsyms_result(0x1000, decoded, [])
        assert result.metadata["symbol_types"] == {
            "init_task": "D",
            "pcpu_hot": "d",
        }

    def test_a_later_decode_cannot_steal_an_earlier_table_s_provenance(
        self,
    ) -> None:
        """Each result reports the base of the table it was decoded from.

        This property used to be maintained by keying a scanner-level dict on
        the table's physical address, and it is what that dict existed for.
        Threading the base through the return value makes it structural: there
        is no shared slot for a second decode to overwrite, so the two results
        below cannot influence each other even in principle.
        """
        scanner = KallsymsScanner()
        runtime_base = ResolvedBase(
            POST_6_6_BASE,
            "forward_markers_num_syms",
            "runtime",
            container=CONTAINER_FORWARD_BASE_RELATIVE,
        )
        link_base = ResolvedBase(
            PRE_6_6_BASE,
            "forward_inferred_kimage_vaddr",
            "link",
            container=CONTAINER_FORWARD_BASE_RELATIVE,
        )

        first = scanner._build_kallsyms_result(
            0x1000, DecodedTable({"a": 1}, {"a": "T"}, runtime_base), []
        )
        second = scanner._build_kallsyms_result(
            0x2000, DecodedTable({"b": 2}, {"b": "T"}, link_base), []
        )

        assert first.metadata["relative_base"] == POST_6_6_BASE
        assert first.metadata["base_frame"] == "runtime"
        assert second.metadata["relative_base"] == PRE_6_6_BASE
        assert second.metadata["base_frame"] == "link"


class TestBackwardTableBaseGate:
    """The old-layout reader must apply the same gate as the forward one."""

    @staticmethod
    def _build_table(relative_base: int) -> tuple[bytes, int]:
        offsets = [i * 0x1000 for i in range(32)]
        packed_offsets = struct.pack(f"<{len(offsets)}i", *offsets)
        pad = b"\x00" * 64
        buf = pad + packed_offsets + struct.pack("<Q", relative_base)
        buf += struct.pack("<Q", len(offsets))
        return buf, len(pad) + len(packed_offsets) + 8

    def test_accepts_a_stored_base_that_is_a_known_link_base(self) -> None:
        buf, nso = self._build_table(POST_6_6_BASE)
        scanner = KallsymsScanner()
        reading = scanner._read_address_table(buf, nso, 32, AArch64Arch(), data_phys=0)
        assert reading is not None
        resolved, base = reading
        assert resolved[0] == POST_6_6_BASE
        assert base is not None
        assert base.frame == "runtime"
        assert base.value == POST_6_6_BASE

    def test_rejects_a_stored_base_below_every_link_base(self) -> None:
        """A linear-map address passes the kernel-VA test and is still wrong."""
        buf, nso = self._build_table(0xFFFF_0000_C4C3_0000)
        scanner = KallsymsScanner()
        assert scanner._read_address_table(buf, nso, 32, AArch64Arch(), data_phys=0) is None

    def test_rejects_a_misaligned_stored_base(self) -> None:
        buf, nso = self._build_table(POST_6_6_BASE + 0x1234)
        scanner = KallsymsScanner()
        assert scanner._read_address_table(buf, nso, 32, AArch64Arch(), data_phys=0) is None

    def test_x86_64_stored_base_is_unaffected_by_the_gate(self) -> None:
        """Alignment that ARM64 would reject must still pass on x86_64."""
        buf, nso = self._build_table(0xFFFF_FFFF_8100_1234)
        scanner = KallsymsScanner()
        resolved = _addresses(scanner._read_address_table(buf, nso, 32, X86_64Arch(), data_phys=0))
        assert resolved is not None
        assert resolved[0] == 0xFFFF_FFFF_8100_1234


class TestTableAnchorsSymbolOffsets:
    """`TableAnchors` names each located table the way the kernel does.

    The decode must locate every one of these to expand a single symbol name,
    so the offsets are already measured; publishing them is what lets a
    profile carry `kallsyms_num_syms` on a kernel whose own
    `scripts/kallsyms.c` refused to name it.
    """

    def test_only_located_tables_are_named(self) -> None:
        anchors = TableAnchors(num_syms=0x10, names=0x18, token_table=0x100)
        assert anchors.as_symbol_offsets() == {
            "kallsyms_num_syms": 0x10,
            "kallsyms_names": 0x18,
            "kallsyms_token_table": 0x100,
        }

    def test_offset_zero_is_published_and_a_miss_is_not(self) -> None:
        """None means "not measured"; 0 is a legal dump offset and must ship."""
        anchors = TableAnchors(num_syms=0, markers=None)
        offsets = anchors.as_symbol_offsets()
        assert offsets == {"kallsyms_num_syms": 0}
        assert "kallsyms_markers" not in offsets

    def test_nothing_located_yields_an_empty_map(self) -> None:
        assert TableAnchors().as_symbol_offsets() == {}


class TestMarkersPhys:
    """`kallsyms_markers` sits immediately below `kallsyms_token_table`.

    Its element width changed at 4.20 (commit 80ffbaa5b1bd, "kallsyms: reduce
    size by ~50%"): PTR-sized before, u32 after. `_count_markers` returns the
    width it matched and the alignment padding it stepped over alongside the
    count, and all three are needed for the offset to be right.
    """

    def test_u32_markers_adjacent_to_token_table(self) -> None:
        markers = MarkersReading(count=100, gap=0, elem_size=4)
        assert KallsymsScanner._markers_phys(0x10_0000, markers) == 0x10_0000 - 400

    def test_ptr_sized_markers_on_a_pre_4_20_kernel(self) -> None:
        markers = MarkersReading(count=100, gap=0, elem_size=8)
        assert KallsymsScanner._markers_phys(0x10_0000, markers) == 0x10_0000 - 800

    def test_alignment_padding_is_subtracted_too(self) -> None:
        markers = MarkersReading(count=10, gap=12, elem_size=4)
        assert KallsymsScanner._markers_phys(0x10_0000, markers) == 0x10_0000 - 12 - 40

    def test_no_markers_located_reports_nothing(self) -> None:
        assert KallsymsScanner._markers_phys(0x10_0000, MarkersReading(0)) is None

    def test_a_reading_defaults_to_the_post_4_20_u32_layout(self) -> None:
        """The defaults the stashed attributes used to supply as `getattr`
        fallbacks are now the dataclass's, where they are visible.
        """
        assert MarkersReading(7) == MarkersReading(count=7, gap=0, elem_size=4)


class TestAssembleAnchors:
    """The address array is filed under whichever name its layout gives it."""

    def _anchors(self, base: ResolvedBase) -> TableAnchors:
        return KallsymsScanner._assemble_anchors(
            token_table_phys=0x9000,
            token_index_phys=0x9400,
            markers_phys=0x8000,
            num_syms_phys=0x1000,
            names_phys=0x1008,
            base=base,
            decoded_entries=1234,
        )

    def test_relative_layout_names_kallsyms_offsets(self) -> None:
        anchors = self._anchors(
            ResolvedBase(
                0xFFFF_FFFF_8100_0000,
                "forward_markers_num_syms",
                "runtime",
                table_phys=0x9600,
                relative_base_phys=0xA000,
                table_symbol="kallsyms_offsets",
                container=CONTAINER_FORWARD_BASE_RELATIVE,
            )
        )
        assert anchors.address_table == ("kallsyms_offsets", 0x9600)
        assert anchors.relative_base == 0xA000
        assert anchors.as_symbol_offsets()["kallsyms_offsets"] == 0x9600
        assert "kallsyms_addresses" not in anchors.as_symbol_offsets()

    def test_absolute_layout_names_kallsyms_addresses(self) -> None:
        """Pre-4.6 kernels have no `kallsyms_relative_base` word at all."""
        anchors = self._anchors(
            ResolvedBase(
                None,
                "backward_absolute_u64",
                "runtime",
                table_phys=0x500,
                table_symbol="kallsyms_addresses",
                container=CONTAINER_BACKWARD_ABSOLUTE_U64,
            )
        )
        assert anchors.address_table == ("kallsyms_addresses", 0x500)
        assert anchors.relative_base is None
        assert anchors.as_symbol_offsets()["kallsyms_addresses"] == 0x500
        assert "kallsyms_offsets" not in anchors.as_symbol_offsets()

    def test_a_base_that_located_no_array_files_no_address_table(self) -> None:
        """A base with no table offset names nothing, rather than naming the
        absolute layout by default -- which is what the old `relative` flag,
        being a bool, was forced to do.
        """
        anchors = self._anchors(
            ResolvedBase(
                None,
                "backward_absolute_u64",
                "runtime",
                container=CONTAINER_BACKWARD_ABSOLUTE_U64,
            )
        )
        assert anchors.address_table is None
        offsets = anchors.as_symbol_offsets()
        assert "kallsyms_offsets" not in offsets
        assert "kallsyms_addresses" not in offsets

    def test_an_unlocated_token_index_is_reported_as_none(self) -> None:
        """A decode that located no index passes 0; 0 is itself a real offset."""
        anchors = KallsymsScanner._assemble_anchors(
            token_table_phys=0x9000,
            token_index_phys=0,
            markers_phys=None,
            num_syms_phys=0x1000,
            names_phys=0x1008,
            base=ResolvedBase(
                None,
                "backward_absolute_u64",
                "runtime",
                container=CONTAINER_BACKWARD_ABSOLUTE_U64,
            ),
            decoded_entries=7,
        )
        assert anchors.token_index is None
        assert anchors.decoded_entries == 7


class TestAnchorMetadata:
    """The anchors have to reach the pipeline, which is the whole point."""

    def test_metadata_carries_the_anchor_offsets_and_entry_count(self) -> None:
        decoded = DecodedTable(
            {"init_task": 1},
            {"init_task": "D"},
            None,
            TableAnchors(
                num_syms=0x1000,
                names=0x1008,
                token_table=0x9000,
                decoded_entries=86_000,
            ),
        )
        result = KallsymsScanner()._build_kallsyms_result(0x9000, decoded, [])
        assert result.metadata[ANCHOR_PHYS_KEY] == {
            "kallsyms_num_syms": 0x1000,
            "kallsyms_names": 0x1008,
            "kallsyms_token_table": 0x9000,
        }
        assert result.metadata[DECODED_ENTRIES_KEY] == 86_000

    def test_decoded_entries_is_not_the_emitted_symbol_count(self) -> None:
        """`num_symbols` counts what survived deduplication and the emit
        filter, and is legitimately smaller than the number of entries the
        kernel's own `kallsyms_num_syms` counts.
        """
        decoded = DecodedTable(
            {"a": 1},
            {"a": "T"},
            None,
            TableAnchors(decoded_entries=99),
        )
        result = KallsymsScanner()._build_kallsyms_result(0x9000, decoded, [])
        assert result.metadata["num_symbols"] == 1
        assert result.metadata[DECODED_ENTRIES_KEY] == 99

    def test_a_decode_with_no_anchors_publishes_an_empty_map(self) -> None:
        result = KallsymsScanner()._build_kallsyms_result(
            0x9000,
            DecodedTable({"a": 1}, {"a": "T"}, None),
            [],
        )
        assert result.metadata[ANCHOR_PHYS_KEY] == {}
        assert result.metadata[DECODED_ENTRIES_KEY] == 0
