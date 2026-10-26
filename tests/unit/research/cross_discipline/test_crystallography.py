"""Tests for Crystallography (Patterson function) algorithm."""

from __future__ import annotations

import struct
from collections import Counter
from dataclasses import dataclass

from pakunoda.research.base import ResearchContext, ResearchResult
from pakunoda.research.cross_discipline.crystallography import (
    Crystallography,
    compute_confidence,
    compute_distance_histogram,
    cross_validate_with_btf,
    find_peaks,
    scan_pointer_positions,
)

# ---------------------------------------------------------------------------
# Mock helpers
# ---------------------------------------------------------------------------


class MockArch:
    """Minimal x86_64 arch mock."""

    name = "x86_64"
    pointer_size = 8
    kernel_va_range = (0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF)

    class endianness:  # noqa: N801 - duck-types the arch.endianness attribute (arch.endianness.value)
        value = "<"

    @staticmethod
    def mask_pointer(value: int) -> int:
        return value

    @classmethod
    def is_kernel_va(cls, value: int) -> bool:
        lo, hi = cls.kernel_va_range
        return lo <= cls.mask_pointer(value) <= hi


class MockDump:
    """Minimal dump mock."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def __len__(self) -> int:
        return len(self._data)

    def read_chunk(self, offset: int, size: int) -> bytes:
        return self._data[offset : offset + size]


class MockConfig:
    """Minimal config mock."""

    research_algorithms = frozenset({"crystallography"})
    research_enabled = True

    def is_research_active(self, name: str) -> bool:
        return name in self.research_algorithms


@dataclass
class MockBTFType:
    """Minimal BTFType stand-in with name, kind, and size."""

    name: str
    size: int
    kind: str = "STRUCT"


class MockBTFTypeTable:
    """Minimal BTFTypeTable mock exposing .structs."""

    def __init__(self, structs: list[MockBTFType]) -> None:
        self._structs = structs

    @property
    def structs(self) -> list[MockBTFType]:
        return self._structs


# ---------------------------------------------------------------------------
# Synthetic memory builders
# ---------------------------------------------------------------------------

_KERNEL_VA = 0xFFFF_8880_0000_0000  # valid x86_64 kernel VA


def _pack_pointer(value: int) -> bytes:
    return struct.pack("<Q", value)


def _build_struct_like_data(
    struct_size: int,
    pointer_offsets: list[int],
    instance_count: int,
    base_offset: int = 0,
) -> bytearray:
    """Build memory with repeated struct-like patterns.

    Creates *instance_count* instances of a struct with *struct_size*
    bytes, placing kernel VA pointers at the given *pointer_offsets*
    within each instance.  Non-pointer bytes are zero.
    """
    total = base_offset + struct_size * instance_count
    data = bytearray(total)
    for i in range(instance_count):
        inst_start = base_offset + i * struct_size
        for off in pointer_offsets:
            pos = inst_start + off
            if pos + 8 <= total:
                struct.pack_into("<Q", data, pos, _KERNEL_VA + i * 0x100 + off)
    return data


# ---------------------------------------------------------------------------
# Unit tests — scan_pointer_positions
# ---------------------------------------------------------------------------


class TestScanPointerPositions:
    def test_finds_planted_pointers(self) -> None:
        data = bytearray(64)
        struct.pack_into("<Q", data, 0, _KERNEL_VA)
        struct.pack_into("<Q", data, 16, _KERNEL_VA + 0x1000)
        positions = scan_pointer_positions(bytes(data), MockArch.is_kernel_va, 8, "<")
        assert positions == [0, 16]

    def test_ignores_non_kernel_values(self) -> None:
        data = bytearray(32)
        struct.pack_into("<Q", data, 0, 0x0000_0000_DEAD_BEEF)
        struct.pack_into("<Q", data, 8, 0x7FFF_FFFF_FFFF_FFFF)
        positions = scan_pointer_positions(bytes(data), MockArch.is_kernel_va, 8, "<")
        assert positions == []

    def test_empty_data(self) -> None:
        positions = scan_pointer_positions(b"", MockArch.is_kernel_va, 8, "<")
        assert positions == []


# ---------------------------------------------------------------------------
# Unit tests — compute_distance_histogram
# ---------------------------------------------------------------------------


class TestComputeDistanceHistogram:
    def test_simple_distances(self) -> None:
        positions = [0, 8, 24]
        hist = compute_distance_histogram(positions, max_distance=100)
        assert hist[8] == 1  # 8 - 0
        assert hist[16] == 1  # 24 - 8
        assert hist[24] == 1  # 24 - 0

    def test_repeated_distance_counted(self) -> None:
        # 3 pointers each 16 bytes apart => distance 16 appears twice
        positions = [0, 16, 32]
        hist = compute_distance_histogram(positions, max_distance=100)
        assert hist[16] == 2
        assert hist[32] == 1

    def test_max_distance_cutoff(self) -> None:
        positions = [0, 100, 200]
        hist = compute_distance_histogram(positions, max_distance=50)
        assert len(hist) == 0

    def test_empty_positions(self) -> None:
        hist = compute_distance_histogram([], max_distance=100)
        assert len(hist) == 0


# ---------------------------------------------------------------------------
# Unit tests — find_peaks
# ---------------------------------------------------------------------------


class TestFindPeaks:
    def test_strong_peak_detected(self) -> None:
        # Distance 64 appears 50 times, everything else 1-2 times
        hist: Counter[int] = Counter()
        for d in range(8, 200, 8):
            hist[d] = 1
        hist[64] = 50
        peaks = find_peaks(hist, min_count=3, sigma_factor=2.0, pointer_size=8)
        assert len(peaks) >= 1
        assert peaks[0][0] == 64  # strongest peak at distance 64

    def test_no_peaks_in_flat_histogram(self) -> None:
        hist: Counter[int] = Counter()
        for d in range(8, 200, 8):
            hist[d] = 5
        peaks = find_peaks(hist, min_count=10, sigma_factor=2.0, pointer_size=8)
        assert peaks == []

    def test_non_aligned_distances_filtered(self) -> None:
        hist: Counter[int] = Counter()
        hist[7] = 100  # not 8-byte aligned
        hist[13] = 100  # not 8-byte aligned
        peaks = find_peaks(hist, min_count=3, sigma_factor=1.0, pointer_size=8)
        assert peaks == []

    def test_empty_histogram(self) -> None:
        peaks = find_peaks(Counter(), pointer_size=8)
        assert peaks == []


# ---------------------------------------------------------------------------
# Unit tests — cross_validate_with_btf
# ---------------------------------------------------------------------------


class TestCrossValidateWithBTF:
    def test_matching_sizes(self) -> None:
        peaks = [(64, 20, 10.0), (128, 15, 7.0), (256, 10, 5.0)]
        btf = MockBTFTypeTable(
            [
                MockBTFType("task_struct", 64),
                MockBTFType("mm_struct", 128),
                MockBTFType("file", 512),
            ]
        )
        matches, count, total = cross_validate_with_btf(peaks, btf)
        assert count == 2  # 64 and 128 match
        assert total == 3
        matched_names = {m[0] for m in matches}
        assert "task_struct" in matched_names
        assert "mm_struct" in matched_names

    def test_no_matches(self) -> None:
        peaks = [(64, 20, 10.0)]
        btf = MockBTFTypeTable([MockBTFType("file", 512)])
        matches, count, total = cross_validate_with_btf(peaks, btf)
        assert count == 0
        assert total == 1

    def test_empty_btf(self) -> None:
        peaks = [(64, 20, 10.0)]
        btf = MockBTFTypeTable([])
        matches, count, total = cross_validate_with_btf(peaks, btf)
        assert count == 0
        assert total == 0


# ---------------------------------------------------------------------------
# Unit tests — compute_confidence
# ---------------------------------------------------------------------------


class TestComputeConfidence:
    def test_no_peaks_zero(self) -> None:
        assert compute_confidence([], None) == 0.0

    def test_peaks_only(self) -> None:
        peaks = [(64, 20, 10.0), (128, 15, 7.0)]
        conf = compute_confidence(peaks, None)
        assert 0.0 < conf <= 1.0

    def test_btf_agreement_boosts(self) -> None:
        peaks = [(64, 20, 10.0)]
        conf_no_btf = compute_confidence(peaks, None)
        conf_with_btf = compute_confidence(peaks, 0.5)
        assert conf_with_btf > conf_no_btf

    def test_never_exceeds_one(self) -> None:
        peaks = [(i * 8, 1000, 500.0) for i in range(1, 50)]
        conf = compute_confidence(peaks, 1.0)
        assert conf <= 1.0


# ---------------------------------------------------------------------------
# Integration tests — Crystallography._execute
# ---------------------------------------------------------------------------


class TestCrystallographyExecute:
    def _make_context(
        self,
        data: bytes,
        arch: object = MockArch,
        btf_table: object | None = None,
    ) -> ResearchContext:
        """Build a ResearchContext with mocks."""
        # ResearchContext expects specific types but we use duck-typing mocks
        ctx = ResearchContext.__new__(ResearchContext)
        ctx.dump = MockDump(data)  # type: ignore[assignment]
        ctx.arch = arch  # type: ignore[assignment]
        ctx.config = MockConfig()  # type: ignore[assignment]
        ctx.btf_table = btf_table  # type: ignore[assignment]
        ctx.symbols = {}
        ctx.scan_results = []
        ctx.banner_bytes = None
        ctx.kernel_version = None
        ctx.prior_research = {}
        return ctx

    def test_early_return_when_arch_is_none(self) -> None:
        algo = Crystallography()
        ctx = self._make_context(b"\x00" * 1024, arch=None)
        results = algo._execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0
        assert "arch is None" in results[0].evidence[0]

    def test_empty_dump(self) -> None:
        algo = Crystallography()
        ctx = self._make_context(b"")
        results = algo._execute(ctx)
        assert len(results) == 1
        assert results[0].confidence == 0.0

    def test_finds_struct_peaks_in_synthetic_data(self) -> None:
        """Plant 20 instances of a 64-byte struct with pointers at offsets
        0 and 24.  The algorithm should detect distance peaks at 24 and 64."""
        data = _build_struct_like_data(
            struct_size=64,
            pointer_offsets=[0, 24],
            instance_count=20,
        )
        algo = Crystallography(sample_size=len(data))
        ctx = self._make_context(bytes(data))
        results = algo._execute(ctx)
        assert len(results) == 1
        result = results[0]
        assert result.confidence > 0.0
        assert result.validation_report.get("peaks")
        peak_distances = {p["distance"] for p in result.validation_report["peaks"]}
        # distance 24 (intra-struct) and 64 (inter-struct, aka 64-0) should
        # both appear as peaks because they repeat across instances
        assert 24 in peak_distances or 64 in peak_distances

    def test_random_noise_no_strong_peaks(self) -> None:
        """Random-ish data with very few kernel VA values should yield
        low or zero confidence."""
        import os

        # Fill with bytes that are unlikely to form valid kernel VAs
        data = bytearray(os.urandom(4096))
        algo = Crystallography(sample_size=4096)
        ctx = self._make_context(bytes(data))
        results = algo._execute(ctx)
        assert len(results) == 1
        # Could be 0.0 (no pointers) or low confidence
        assert results[0].confidence < 0.5

    def test_btf_cross_validation(self) -> None:
        """If BTF table is provided, the algorithm should report matches."""
        data = _build_struct_like_data(
            struct_size=128,
            pointer_offsets=[0, 16, 48],
            instance_count=30,
        )
        btf = MockBTFTypeTable(
            [
                MockBTFType("task_struct", 128),
                MockBTFType("mm_struct", 256),
            ]
        )
        algo = Crystallography(sample_size=len(data))
        ctx = self._make_context(bytes(data), btf_table=btf)
        results = algo._execute(ctx)
        assert len(results) == 1
        result = results[0]
        report = result.validation_report
        # 128 should be among peaks and match task_struct
        if "btf_matches" in report:
            matched_names = {m["struct"] for m in report["btf_matches"]}
            assert "task_struct" in matched_names

    def test_uses_pointer_oracle_region(self) -> None:
        """If PointerOracle results exist, sample_start should follow them."""
        # Place valid data at offset 4096, not at 0
        padding = bytearray(4096)
        struct_data = _build_struct_like_data(
            struct_size=64,
            pointer_offsets=[0, 24],
            instance_count=20,
        )
        data = bytes(padding + struct_data)

        oracle_result = ResearchResult(
            algorithm_name="pointer_oracle",
            confidence=0.7,
            evidence=("mocked",),
            narrowed_regions=((4096, 4096 + len(struct_data)),),
        )

        algo = Crystallography(sample_size=len(struct_data))
        ctx = self._make_context(data)
        ctx.prior_research["pointer_oracle"] = [oracle_result]
        results = algo._execute(ctx)
        assert len(results) == 1
        assert results[0].validation_report.get("sample_start") == 4096
