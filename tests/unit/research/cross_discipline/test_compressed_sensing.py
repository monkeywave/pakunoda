"""Tests for CompressedSensing algorithm."""

from __future__ import annotations

import struct

import pytest

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.research.base import ResearchContext, ResearchResult
from pakunoda.research.cross_discipline.compressed_sensing import (
    CompressedSensing,
    TraversalStats,
    _build_result,
    _compute_confidence,
    _find_pointer_members,
    _read_pointer,
    _validate_struct_pointers,
)

# page_offset_base used by tests: VAs = page_offset_base + phys_offset
_TEST_PAGE_OFFSET_BASE = 0xFFFF_8880_0000_0000


def _make_prior_research_with_dm(
    page_offset_base: int = _TEST_PAGE_OFFSET_BASE,
) -> dict[str, list[ResearchResult]]:
    """Build a prior_research dict with direct_mapping result."""
    return {
        "direct_mapping": [
            ResearchResult(
                algorithm_name="direct_mapping",
                confidence=0.9,
                evidence=("mock",),
                discovered_symbols={"page_offset_base": page_offset_base},
            ),
        ],
    }


# ---------------------------------------------------------------------------
# Mocks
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

    def struct_format(self, fmt: str) -> str:
        return f"<{fmt}"

    @property
    def pointer_format(self) -> str:
        """Mirrors `ArchDefinition.pointer_format`, which this mock stands in for.

        A hand-rolled stub only tracks the real class when someone remembers to
        update it, so the mock reproduces the derivation rather than hardcoding
        ``"<Q"`` -- that way a future 32-bit variant of this mock stays honest.
        """
        return self.struct_format("Q" if self.pointer_size == 8 else "I")


class MockDump:
    """In-memory dump mock."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def __len__(self) -> int:
        return len(self._data)

    def read_chunk(self, offset: int, size: int) -> bytes:
        return self._data[offset : offset + size]


class MockConfig:
    """Minimal config mock."""

    research_algorithms = frozenset({"compressed_sensing"})
    research_enabled = True

    def is_research_active(self, name: str) -> bool:
        return name in self.research_algorithms


# ---------------------------------------------------------------------------
# BTF fixture helpers
# ---------------------------------------------------------------------------


def _make_void() -> BTFType:
    return BTFType(id=0, kind=BTFKind.VOID, name="")


def _make_int_type(type_id: int, name: str, size: int) -> BTFType:
    return BTFType(id=type_id, kind=BTFKind.INT, name=name, size=size)


def _make_ptr_type(type_id: int, target_id: int) -> BTFType:
    return BTFType(id=type_id, kind=BTFKind.PTR, name="", type_id=target_id)


def _make_struct_type(
    type_id: int,
    name: str,
    size: int,
    members: list[BTFMember],
) -> BTFType:
    return BTFType(
        id=type_id,
        kind=BTFKind.STRUCT,
        name=name,
        size=size,
        members=members,
    )


def _build_simple_btf() -> BTFTypeTable:
    """Build a BTF table with task_struct containing pointer fields.

    Layout:
      id=0: void
      id=1: int (4 bytes)
      id=2: ptr -> id=4 (mm_struct)
      id=3: task_struct { pid: int @0, mm: ptr @64 }
      id=4: mm_struct { pgd: ptr @0 } (size 8)
      id=5: ptr -> id=3 (task_struct, for self-referencing)
      id=6: list_head { next: ptr @0 } (size 16)
      id=7: ptr -> id=6 (list_head)
    """
    types = [
        _make_void(),
        _make_int_type(1, "int", 4),
        _make_ptr_type(2, 4),  # ptr -> mm_struct
        _make_struct_type(
            3,
            "task_struct",
            16,
            [
                BTFMember(name="pid", type_id=1, bit_offset=0),
                BTFMember(name="mm", type_id=2, bit_offset=64),  # byte offset 8
            ],
        ),
        _make_struct_type(
            4,
            "mm_struct",
            8,
            [
                BTFMember(name="pgd", type_id=2, bit_offset=0),  # ptr to mm_struct
            ],
        ),
        _make_ptr_type(5, 3),  # ptr -> task_struct
        _make_struct_type(
            6,
            "list_head",
            16,
            [
                BTFMember(name="next", type_id=7, bit_offset=0),
                BTFMember(name="prev", type_id=7, bit_offset=64),
            ],
        ),
        _make_ptr_type(7, 6),  # ptr -> list_head
    ]
    return BTFTypeTable(types)


def _build_dump_with_valid_pointers() -> bytes:
    """Build a 4KB dump where init_task is at offset 0.

    task_struct at phys 0:
      - pid (int) at byte 0: value 1
      - mm (ptr) at byte 8: valid kernel VA
    """
    data = bytearray(4096)
    valid_va = 0xFFFF_8880_0001_0000
    # pid = 1
    struct.pack_into("<I", data, 0, 1)
    # mm pointer = valid kernel VA
    struct.pack_into("<Q", data, 8, valid_va)
    return bytes(data)


def _build_dump_with_broken_pointers() -> bytes:
    """Build a dump where pointer fields contain non-kernel VAs."""
    data = bytearray(4096)
    struct.pack_into("<I", data, 0, 1)  # pid = 1
    struct.pack_into("<Q", data, 8, 0x0000_1234_5678_9ABC)  # bad VA
    return bytes(data)


def _build_dump_with_null_pointers() -> bytes:
    """Build a dump where pointer fields are NULL."""
    return bytes(4096)  # all zeros


# ---------------------------------------------------------------------------
# Unit tests for helper functions
# ---------------------------------------------------------------------------


class TestReadPointer:
    def test_reads_le_pointer(self) -> None:
        arch = MockArch()
        data = struct.pack("<Q", 0xDEAD_BEEF_CAFE_BABE)
        dump = MockDump(data)
        result = _read_pointer(dump, 0, arch)  # type: ignore[arg-type]
        assert result == 0xDEAD_BEEF_CAFE_BABE

    def test_returns_none_for_truncated(self) -> None:
        arch = MockArch()
        dump = MockDump(b"\x00\x01")  # too short
        result = _read_pointer(dump, 0, arch)  # type: ignore[arg-type]
        assert result is None

    def test_returns_none_for_out_of_bounds(self) -> None:
        arch = MockArch()
        dump = MockDump(b"\x00" * 8)
        result = _read_pointer(dump, 100, arch)  # type: ignore[arg-type]
        assert result is None


class TestFindPointerMembers:
    def test_finds_pointer_fields(self) -> None:
        btf = _build_simple_btf()
        task = btf[3]  # task_struct
        ptrs = _find_pointer_members(btf, task)
        assert len(ptrs) == 1
        assert ptrs[0][0].name == "mm"

    def test_finds_multiple_pointers(self) -> None:
        btf = _build_simple_btf()
        list_head = btf[6]
        ptrs = _find_pointer_members(btf, list_head)
        assert len(ptrs) == 2


class TestValidateStructPointers:
    def test_valid_pointers_counted(self) -> None:
        btf = _build_simple_btf()
        dump = MockDump(_build_dump_with_valid_pointers())
        arch = MockArch()
        total, valid = _validate_struct_pointers(
            dump,
            arch,
            btf,
            btf[3],
            0,  # type: ignore[arg-type]
        )
        assert total == 1  # one pointer field (mm)
        assert valid == 1  # valid kernel VA

    def test_broken_pointers_not_counted(self) -> None:
        btf = _build_simple_btf()
        dump = MockDump(_build_dump_with_broken_pointers())
        arch = MockArch()
        total, valid = _validate_struct_pointers(
            dump,
            arch,
            btf,
            btf[3],
            0,  # type: ignore[arg-type]
        )
        assert total == 1
        assert valid == 0

    def test_null_pointers_not_counted(self) -> None:
        btf = _build_simple_btf()
        dump = MockDump(_build_dump_with_null_pointers())
        arch = MockArch()
        total, valid = _validate_struct_pointers(
            dump,
            arch,
            btf,
            btf[3],
            0,  # type: ignore[arg-type]
        )
        assert total == 1
        assert valid == 0  # NULL is not counted


class TestComputeConfidence:
    def test_perfect_score(self) -> None:
        assert _compute_confidence(10, 10) == 1.0

    def test_zero_total(self) -> None:
        assert _compute_confidence(0, 0) == 0.0

    def test_partial(self) -> None:
        assert _compute_confidence(10, 5) == pytest.approx(0.5)

    def test_clamped_high(self) -> None:
        # Should never happen but tests the clamp
        assert _compute_confidence(1, 2) == 1.0


class TestBuildResult:
    def test_creates_result_with_stats(self) -> None:
        stats = TraversalStats(
            total_pointers=10,
            valid_pointers=8,
            types_discovered=frozenset({"task_struct", "mm_struct"}),
            instances_visited=3,
            entry_points_found=2,
            entry_points_total=4,
        )
        result = _build_result(stats, elapsed=1.5)
        assert result.confidence == pytest.approx(0.8)
        assert result.algorithm_name == "compressed_sensing"
        assert result.validation_report["total_pointers"] == 10
        assert result.validation_report["valid_pointers"] == 8
        assert "task_struct" in result.validation_report["types_discovered"]
        assert result.elapsed_seconds == pytest.approx(1.5)


# ---------------------------------------------------------------------------
# Integration tests for the full algorithm
# ---------------------------------------------------------------------------


class TestCompressedSensing:
    def test_name_and_mode(self) -> None:
        algo = CompressedSensing()
        assert algo.name == "compressed_sensing"
        assert algo.mode.value == "parallel"

    def test_early_return_no_btf(self) -> None:
        """Returns confidence 0.0 when btf_table is None."""
        dump = MockDump(bytes(4096))
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=None,
            symbols={"init_task": 0},
        )
        results = CompressedSensing()._execute(context)
        assert len(results) == 1
        assert results[0].confidence == 0.0

    def test_early_return_no_symbols(self) -> None:
        """Returns confidence 0.0 when symbols dict is empty."""
        btf = _build_simple_btf()
        dump = MockDump(bytes(4096))
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf,
            symbols={},
        )
        results = CompressedSensing()._execute(context)
        assert len(results) == 1
        assert results[0].confidence == 0.0

    def test_valid_pointer_chains(self) -> None:
        """With valid kernel VA pointers, confidence > 0."""
        btf = _build_simple_btf()
        dump = MockDump(_build_dump_with_valid_pointers())
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf,
            symbols={"init_task": _TEST_PAGE_OFFSET_BASE + 0},
            prior_research=_make_prior_research_with_dm(),
        )
        results = CompressedSensing()._execute(context)
        assert len(results) == 1
        assert results[0].confidence > 0.0
        report = results[0].validation_report
        assert report["total_pointers"] > 0
        assert report["valid_pointers"] > 0
        assert report["entry_points_found"] == 1

    def test_broken_pointer_chains(self) -> None:
        """With invalid pointers, confidence drops to 0."""
        btf = _build_simple_btf()
        dump = MockDump(_build_dump_with_broken_pointers())
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf,
            symbols={"init_task": _TEST_PAGE_OFFSET_BASE + 0},
            prior_research=_make_prior_research_with_dm(),
        )
        results = CompressedSensing()._execute(context)
        assert len(results) == 1
        assert results[0].confidence == 0.0
        report = results[0].validation_report
        assert report["total_pointers"] > 0
        assert report["valid_pointers"] == 0

    def test_unknown_symbols_skipped(self) -> None:
        """Symbols not in _ENTRY_SYMBOLS are ignored."""
        btf = _build_simple_btf()
        dump = MockDump(_build_dump_with_valid_pointers())
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf,
            symbols={"unknown_symbol": _TEST_PAGE_OFFSET_BASE + 0},
            prior_research=_make_prior_research_with_dm(),
        )
        results = CompressedSensing()._execute(context)
        assert len(results) == 1
        assert results[0].confidence == 0.0
        assert results[0].validation_report["entry_points_found"] == 0

    def test_depth_limiting(self) -> None:
        """Traversal does not exceed MAX_DEPTH instances."""
        btf = _build_simple_btf()
        dump = MockDump(_build_dump_with_valid_pointers())
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf,
            symbols={"init_task": _TEST_PAGE_OFFSET_BASE + 0},
            prior_research=_make_prior_research_with_dm(),
        )
        results = CompressedSensing()._execute(context)
        report = results[0].validation_report
        # With our simple BTF, traversal stays at depth 0 (just the entry point)
        assert report["instances_visited"] <= 1

    def test_multiple_entry_points(self) -> None:
        """Multiple valid entry points are all processed."""
        btf = _build_simple_btf()
        # Build dump with valid pointers at two locations
        data = bytearray(8192)
        valid_va = 0xFFFF_8880_0001_0000
        # init_task at offset 0
        struct.pack_into("<I", data, 0, 1)
        struct.pack_into("<Q", data, 8, valid_va)
        # modules (list_head) at offset 4096
        struct.pack_into("<Q", data, 4096, valid_va)  # next
        struct.pack_into("<Q", data, 4096 + 8, valid_va)  # prev
        dump = MockDump(bytes(data))

        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf,
            symbols={
                "init_task": _TEST_PAGE_OFFSET_BASE + 0,
                "modules": _TEST_PAGE_OFFSET_BASE + 4096,
            },
            prior_research=_make_prior_research_with_dm(),
        )
        results = CompressedSensing()._execute(context)
        report = results[0].validation_report
        assert report["entry_points_found"] == 2
        assert report["valid_pointers"] >= 2

    def test_types_discovered_populated(self) -> None:
        """Types discovered includes the entry point struct names."""
        btf = _build_simple_btf()
        dump = MockDump(_build_dump_with_valid_pointers())
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch(),  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf,
            symbols={"init_task": _TEST_PAGE_OFFSET_BASE + 0},
            prior_research=_make_prior_research_with_dm(),
        )
        results = CompressedSensing()._execute(context)
        types = results[0].validation_report["types_discovered"]
        assert "task_struct" in types
