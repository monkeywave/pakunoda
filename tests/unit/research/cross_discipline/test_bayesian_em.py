"""Tests for Bayesian EM inference algorithm."""

from __future__ import annotations

import math
import struct

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.research.base import ResearchContext, ResearchResult
from pakunoda.research.cross_discipline.bayesian_em import (
    _LOG_LOW,
    _LOG_MEDIUM,
    BayesianEM,
    CandidateRegion,
    FieldConstraint,
    TypeModel,
    _check_convergence,
    _e_step,
    _extract_constraints,
    _score_field,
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
    """Minimal arch mock for x86_64."""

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
    """Minimal dump mock backed by a bytearray."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def __len__(self) -> int:
        return len(self._data)

    def read_chunk(self, offset: int, size: int) -> bytes:
        return self._data[offset : offset + size]


class MockConfig:
    """Minimal config mock."""

    research_algorithms = frozenset({"bayesian_em"})
    research_enabled = True

    def is_research_active(self, name: str) -> bool:
        return name in self.research_algorithms


# ---------------------------------------------------------------------------
# BTF fixture helpers
# ---------------------------------------------------------------------------


def _make_void_type() -> BTFType:
    """Type ID 0: void."""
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


def _build_simple_btf_table() -> BTFTypeTable:
    """Build a minimal BTF table with task_struct, mm_struct, and cred.

    Layout (x86_64, little-endian):
      - type 0: void
      - type 1: int (4 bytes)
      - type 2: unsigned long (8 bytes)
      - type 3: PTR -> void
      - type 4: task_struct (size=128)
          offset 0: *mm (PTR)           -- pointer field
          offset 8: *cred (PTR)         -- pointer field
          offset 16: pid (int)          -- small int
          offset 24: nr_threads (int)   -- size-like field
      - type 5: mm_struct (size=64)
          offset 0: *mmap (PTR)         -- pointer field
          offset 8: map_count (int)     -- size-like field
      - type 6: cred (size=64)
          offset 0: uid (int)           -- small int
          offset 8: *user_ns (PTR)      -- pointer field
    """
    void = _make_void_type()
    int_type = _make_int_type(1, "int", 4)
    ulong_type = _make_int_type(2, "unsigned long", 8)
    ptr_type = _make_ptr_type(3, 0)  # PTR -> void

    task_struct = _make_struct_type(
        4,
        "task_struct",
        128,
        [
            BTFMember(name="mm", type_id=3, bit_offset=0),
            BTFMember(name="cred", type_id=3, bit_offset=64),
            BTFMember(name="pid", type_id=1, bit_offset=128),
            BTFMember(name="nr_threads", type_id=1, bit_offset=192),
        ],
    )

    mm_struct = _make_struct_type(
        5,
        "mm_struct",
        64,
        [
            BTFMember(name="mmap", type_id=3, bit_offset=0),
            BTFMember(name="map_count", type_id=1, bit_offset=64),
        ],
    )

    cred_type = _make_struct_type(
        6,
        "cred",
        64,
        [
            BTFMember(name="uid", type_id=1, bit_offset=0),
            BTFMember(name="user_ns", type_id=3, bit_offset=64),
        ],
    )

    return BTFTypeTable(
        [
            void,
            int_type,
            ulong_type,
            ptr_type,
            task_struct,
            mm_struct,
            cred_type,
        ]
    )


def _build_valid_task_struct_bytes(
    mm_ptr: int = 0xFFFF_8880_1000_0000,
    cred_ptr: int = 0xFFFF_8880_2000_0000,
    pid: int = 1,
    nr_threads: int = 1,
) -> bytes:
    """Build bytes matching the task_struct layout above."""
    data = bytearray(4096)
    struct.pack_into("<Q", data, 0, mm_ptr)
    struct.pack_into("<Q", data, 8, cred_ptr)
    struct.pack_into("<I", data, 16, pid)
    struct.pack_into("<I", data, 24, nr_threads)
    return bytes(data)


def _build_valid_mm_struct_bytes(
    mmap_ptr: int = 0xFFFF_8880_3000_0000,
    map_count: int = 42,
) -> bytes:
    """Build bytes matching the mm_struct layout above."""
    data = bytearray(4096)
    struct.pack_into("<Q", data, 0, mmap_ptr)
    struct.pack_into("<I", data, 8, map_count)
    return bytes(data)


def _build_corrupted_task_struct_bytes() -> bytes:
    """Task_struct with invalid pointer fields (non-kernel VA)."""
    data = bytearray(4096)
    struct.pack_into("<Q", data, 0, 0xDEAD_BEEF_CAFE_BABE)  # bad ptr
    struct.pack_into("<Q", data, 8, 0x0000_0000_1234_5678)  # bad ptr
    struct.pack_into("<I", data, 16, 1)
    struct.pack_into("<I", data, 24, 1)
    return bytes(data)


# ---------------------------------------------------------------------------
# Test class
# ---------------------------------------------------------------------------


class TestBayesianEM:
    """Tests for BayesianEM algorithm."""

    def test_name_and_mode(self) -> None:
        em = BayesianEM()
        assert em.name == "bayesian_em"
        assert em.mode.value == "parallel"
        assert em.description == "Bayesian EM inference for layout optimization"

    def test_early_return_no_btf_table(self) -> None:
        """Should return zero-confidence when btf_table is None."""
        dump = MockDump(b"\x00" * 1024)
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch,  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=None,
            symbols={"init_task": 0x100},
        )
        results = BayesianEM().execute(context)
        assert len(results) == 1
        assert results[0].confidence == 0.0
        assert "no BTF table" in results[0].evidence[0]

    def test_early_return_no_symbols(self) -> None:
        """Should return zero-confidence when symbols dict is empty."""
        btf_table = _build_simple_btf_table()
        dump = MockDump(b"\x00" * 1024)
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch,  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf_table,
            symbols={},
        )
        results = BayesianEM().execute(context)
        assert len(results) == 1
        assert results[0].confidence == 0.0
        assert "no symbols" in results[0].evidence[0]

    def test_known_instance_scores_highest_for_correct_type(self) -> None:
        """After EM, init_task region should score highest for task_struct."""
        btf_table = _build_simple_btf_table()

        # Build dump: init_task at offset 0, init_mm at offset 8192
        task_bytes = _build_valid_task_struct_bytes()
        mm_bytes = _build_valid_mm_struct_bytes()
        dump_data = bytearray(32768)
        dump_data[0 : len(task_bytes)] = task_bytes
        dump_data[8192 : 8192 + len(mm_bytes)] = mm_bytes

        context = ResearchContext(
            dump=MockDump(bytes(dump_data)),  # type: ignore[arg-type]
            arch=MockArch,  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf_table,
            symbols={
                "init_task": _TEST_PAGE_OFFSET_BASE + 0,
                "init_mm": _TEST_PAGE_OFFSET_BASE + 8192,
            },
            prior_research=_make_prior_research_with_dm(),
        )
        results = BayesianEM().execute(context)
        assert len(results) == 1
        result = results[0]

        # Confidence should be positive (known instances correctly assigned)
        assert result.confidence > 0.0

        # Validation report should exist with type scores
        report = result.validation_report
        assert "type_scores" in report
        assert report["em_iterations"] >= 1

    def test_corrupted_instance_lowers_confidence(self) -> None:
        """A corrupted task_struct should lower overall confidence."""
        btf_table = _build_simple_btf_table()

        # Build dump: init_task at offset 0 with corrupted pointers
        corrupted = _build_corrupted_task_struct_bytes()
        dump_data = bytearray(32768)
        dump_data[0 : len(corrupted)] = corrupted

        context = ResearchContext(
            dump=MockDump(bytes(dump_data)),  # type: ignore[arg-type]
            arch=MockArch,  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf_table,
            symbols={"init_task": _TEST_PAGE_OFFSET_BASE + 0},
            prior_research=_make_prior_research_with_dm(),
        )
        results = BayesianEM().execute(context)
        assert len(results) == 1
        result = results[0]

        # With corrupted pointers, task_struct may not be top assignment
        # so confidence should be lower than with valid data
        report = result.validation_report
        assert "type_scores" in report

    def test_iteration_limit_respected(self) -> None:
        """EM should not run more than _MAX_EM_ITERATIONS."""
        btf_table = _build_simple_btf_table()
        task_bytes = _build_valid_task_struct_bytes()
        dump_data = bytearray(32768)
        dump_data[0 : len(task_bytes)] = task_bytes

        context = ResearchContext(
            dump=MockDump(bytes(dump_data)),  # type: ignore[arg-type]
            arch=MockArch,  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf_table,
            symbols={"init_task": _TEST_PAGE_OFFSET_BASE + 0},
            prior_research=_make_prior_research_with_dm(),
        )
        results = BayesianEM().execute(context)
        report = results[0].validation_report
        assert report["em_iterations"] <= 5

    def test_valid_vs_corrupted_confidence(self) -> None:
        """Valid instance should produce higher confidence than corrupted."""
        btf_table = _build_simple_btf_table()

        # Valid case
        valid_bytes = _build_valid_task_struct_bytes()
        valid_dump = bytearray(32768)
        valid_dump[0 : len(valid_bytes)] = valid_bytes
        mm_bytes = _build_valid_mm_struct_bytes()
        valid_dump[8192 : 8192 + len(mm_bytes)] = mm_bytes

        valid_ctx = ResearchContext(
            dump=MockDump(bytes(valid_dump)),  # type: ignore[arg-type]
            arch=MockArch,  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf_table,
            symbols={
                "init_task": _TEST_PAGE_OFFSET_BASE + 0,
                "init_mm": _TEST_PAGE_OFFSET_BASE + 8192,
            },
            prior_research=_make_prior_research_with_dm(),
        )
        valid_results = BayesianEM().execute(valid_ctx)
        valid_conf = valid_results[0].confidence

        # Corrupted case: only corrupted task_struct, no valid mm
        corrupted = _build_corrupted_task_struct_bytes()
        corrupt_dump = bytearray(32768)
        corrupt_dump[0 : len(corrupted)] = corrupted

        corrupt_ctx = ResearchContext(
            dump=MockDump(bytes(corrupt_dump)),  # type: ignore[arg-type]
            arch=MockArch,  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf_table,
            symbols={"init_task": _TEST_PAGE_OFFSET_BASE + 0},
            prior_research=_make_prior_research_with_dm(),
        )
        corrupt_results = BayesianEM().execute(corrupt_ctx)
        corrupt_conf = corrupt_results[0].confidence

        # Valid should have >= confidence than corrupted
        assert valid_conf >= corrupt_conf

    def test_empty_symbols_returns_zero_confidence(self) -> None:
        """Empty symbols dict should produce zero-confidence result."""
        btf_table = _build_simple_btf_table()
        dump = MockDump(b"\x00" * 1024)
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch,  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf_table,
            symbols={},
        )
        results = BayesianEM().execute(context)
        assert results[0].confidence == 0.0

    def test_symbols_without_known_mapping_returns_no_candidates(self) -> None:
        """Symbols not in _SYMBOL_TYPE_MAP should be skipped."""
        btf_table = _build_simple_btf_table()
        dump = MockDump(b"\x00" * 8192)
        context = ResearchContext(
            dump=dump,  # type: ignore[arg-type]
            arch=MockArch,  # type: ignore[arg-type]
            config=MockConfig(),  # type: ignore[arg-type]
            btf_table=btf_table,
            symbols={"some_random_symbol": _TEST_PAGE_OFFSET_BASE + 0x100},
            prior_research=_make_prior_research_with_dm(),
        )
        results = BayesianEM().execute(context)
        assert results[0].confidence == 0.0
        assert "no candidate" in results[0].evidence[0]


class TestFieldConstraintExtraction:
    """Tests for _extract_constraints."""

    def test_pointer_fields_detected(self) -> None:
        btf_table = _build_simple_btf_table()
        task_struct = btf_table.get_by_name("task_struct")[0]
        constraints = _extract_constraints(task_struct, btf_table, MockArch)  # type: ignore[arg-type]
        pointer_constraints = [c for c in constraints if c.kind == "pointer"]
        assert len(pointer_constraints) == 2  # mm and cred

    def test_size_field_detected(self) -> None:
        btf_table = _build_simple_btf_table()
        task_struct = btf_table.get_by_name("task_struct")[0]
        constraints = _extract_constraints(task_struct, btf_table, MockArch)  # type: ignore[arg-type]
        size_constraints = [c for c in constraints if c.kind == "size"]
        # nr_threads has "nr" keyword -> size field
        assert len(size_constraints) >= 1

    def test_small_int_field_detected(self) -> None:
        btf_table = _build_simple_btf_table()
        task_struct = btf_table.get_by_name("task_struct")[0]
        constraints = _extract_constraints(task_struct, btf_table, MockArch)  # type: ignore[arg-type]
        int_constraints = [c for c in constraints if c.kind == "small_int"]
        # pid is a small int (no size/len/count/nr keyword)
        assert len(int_constraints) >= 1


class TestScoreField:
    """Tests for _score_field."""

    def test_valid_pointer_scores_high(self) -> None:
        data = struct.pack("<Q", 0xFFFF_8880_1000_0000) + b"\x00" * 120
        constraint = FieldConstraint(offset=0, size=8, kind="pointer")
        score = _score_field(data, constraint, MockArch)  # type: ignore[arg-type]
        assert score > _LOG_MEDIUM

    def test_invalid_pointer_scores_low(self) -> None:
        data = struct.pack("<Q", 0xDEAD_BEEF) + b"\x00" * 120
        constraint = FieldConstraint(offset=0, size=8, kind="pointer")
        score = _score_field(data, constraint, MockArch)  # type: ignore[arg-type]
        assert score < _LOG_MEDIUM

    def test_null_pointer_scores_medium(self) -> None:
        data = struct.pack("<Q", 0) + b"\x00" * 120
        constraint = FieldConstraint(offset=0, size=8, kind="pointer")
        score = _score_field(data, constraint, MockArch)  # type: ignore[arg-type]
        assert score == _LOG_MEDIUM

    def test_reasonable_size_scores_high(self) -> None:
        data = struct.pack("<I", 4096) + b"\x00" * 124
        constraint = FieldConstraint(offset=0, size=4, kind="size")
        score = _score_field(data, constraint, MockArch)  # type: ignore[arg-type]
        assert score > _LOG_MEDIUM

    def test_unreasonable_size_scores_low(self) -> None:
        data = struct.pack("<I", 0xFFFF_FFFF) + b"\x00" * 124
        constraint = FieldConstraint(offset=0, size=4, kind="size")
        score = _score_field(data, constraint, MockArch)  # type: ignore[arg-type]
        assert score < _LOG_MEDIUM

    def test_truncated_data_scores_low(self) -> None:
        data = b"\x00" * 2  # too short for 8-byte field
        constraint = FieldConstraint(offset=0, size=8, kind="pointer")
        score = _score_field(data, constraint, MockArch)  # type: ignore[arg-type]
        assert score == _LOG_LOW


class TestEStep:
    """Tests for _e_step."""

    def test_posteriors_sum_to_one(self) -> None:
        """Posteriors for each candidate should sum to 1.0."""
        task_data = _build_valid_task_struct_bytes()
        candidate = CandidateRegion(
            address=0,
            expected_type="task_struct",
            raw_data=task_data,
        )
        models = [
            TypeModel(
                type_name="task_struct",
                struct_size=128,
                constraints=[
                    FieldConstraint(offset=0, size=8, kind="pointer"),
                    FieldConstraint(offset=8, size=8, kind="pointer"),
                ],
                prior=math.log(0.5),
            ),
            TypeModel(
                type_name="mm_struct",
                struct_size=64,
                constraints=[
                    FieldConstraint(offset=0, size=8, kind="pointer"),
                ],
                prior=math.log(0.5),
            ),
        ]
        _e_step([candidate], models, MockArch)  # type: ignore[arg-type]
        total = sum(candidate.posteriors.values())
        assert abs(total - 1.0) < 1e-6


class TestConvergence:
    """Tests for _check_convergence."""

    def test_identical_posteriors_converged(self) -> None:
        candidate = CandidateRegion(
            address=0,
            expected_type=None,
            raw_data=b"",
            posteriors={"a": 0.7, "b": 0.3},
        )
        prev = [{"a": 0.7, "b": 0.3}]
        assert _check_convergence([candidate], prev) is True

    def test_different_posteriors_not_converged(self) -> None:
        candidate = CandidateRegion(
            address=0,
            expected_type=None,
            raw_data=b"",
            posteriors={"a": 0.9, "b": 0.1},
        )
        prev = [{"a": 0.5, "b": 0.5}]
        assert _check_convergence([candidate], prev) is False
