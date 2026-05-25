"""Tests for ProfileHMM complement mode (Mode C HMM supplement).

Verifies that when BTF is absent, ProfileHMM produces discovered_types
with 'size' and 'fields' keys suitable for ResearchTypeTable consumption.
"""
from __future__ import annotations

import pytest

from pakunoda.research.hmm.alphabet import FieldTypeSymbol
from pakunoda.research.hmm.profile_hmm import (
    ProfileHMM,
    _HMMHit,
    _SYMBOL_TO_FIELD_TYPE,
)
from pakunoda.research.hmm.viterbi import StateStep, StateType, ViterbiResult


# ── Helpers ───────────────────────────────────────────────────────────


def _make_viterbi_result(
    state_path: tuple[StateStep, ...],
    query_start: int = 0,
    query_end: int = 9,
    matched_positions: int = 5,
) -> ViterbiResult:
    """Build a minimal ViterbiResult for testing."""
    return ViterbiResult(
        bit_score=100.0,
        null_score=50.0,
        raw_score=150.0,
        state_path=state_path,
        query_start=query_start,
        query_end=query_end,
        model_start=1,
        model_end=10,
        matched_positions=matched_positions,
    )


def _make_hit(
    viterbi_result: ViterbiResult,
    struct_type: str = "task_struct",
    phys_offset: int = 0x1000,
) -> _HMMHit:
    """Build a minimal _HMMHit for testing."""
    return _HMMHit(
        struct_type=struct_type,
        phys_offset=phys_offset,
        bit_score=100.0,
        evalue=1e-10,
        confidence=0.95,
        viterbi_result=viterbi_result,
    )


# ── _estimate_size tests ─────────────────────────────────────────────


class TestEstimateSize:
    """Tests for ProfileHMM._estimate_size."""

    def test_basic_size_calculation(self) -> None:
        """Size is (query_end - query_start + 1) * 8 bytes."""
        vr = _make_viterbi_result(state_path=(), query_start=0, query_end=9)
        hit = _make_hit(vr)
        assert ProfileHMM._estimate_size(hit) == 80  # 10 positions * 8 bytes

    def test_single_position(self) -> None:
        """A single-position match yields 8 bytes."""
        vr = _make_viterbi_result(state_path=(), query_start=5, query_end=5)
        hit = _make_hit(vr)
        assert ProfileHMM._estimate_size(hit) == 8

    def test_large_span(self) -> None:
        """A 456-position span yields 3648 bytes (task_struct sized)."""
        vr = _make_viterbi_result(state_path=(), query_start=0, query_end=455)
        hit = _make_hit(vr)
        assert ProfileHMM._estimate_size(hit) == 3648


# ── _extract_fields tests ────────────────────────────────────────────


class TestExtractFields:
    """Tests for ProfileHMM._extract_fields."""

    def test_match_states_only(self) -> None:
        """Only MATCH states contribute fields; DELETE/INSERT are skipped."""
        path = (
            StateStep(StateType.MATCH, 1, 0, FieldTypeSymbol.PTR, 10.0),
            StateStep(StateType.DELETE, 2, -1, None, 9.0),
            StateStep(StateType.INSERT, 2, 1, FieldTypeSymbol.INT32, 8.0),
            StateStep(StateType.MATCH, 3, 2, FieldTypeSymbol.INT32, 12.0),
        )
        vr = _make_viterbi_result(state_path=path)
        hit = _make_hit(vr)
        fields = ProfileHMM._extract_fields(hit)
        # Only positions 0 and 2 (MATCH states)
        assert fields == {0: "pointer", 16: "u32"}

    def test_skips_unknown_symbols(self) -> None:
        """Fields classified as 'unknown' are not included."""
        path = (
            StateStep(StateType.MATCH, 1, 0, FieldTypeSymbol.PTR, 10.0),
            StateStep(StateType.MATCH, 2, 1, FieldTypeSymbol.EMBEDDED_STRUCT, 9.0),
            StateStep(StateType.MATCH, 3, 2, FieldTypeSymbol.INT16, 8.0),
        )
        vr = _make_viterbi_result(state_path=path)
        hit = _make_hit(vr)
        fields = ProfileHMM._extract_fields(hit)
        # EMBEDDED_STRUCT maps to "unknown" -> skipped
        assert fields == {0: "pointer", 16: "u16"}

    def test_empty_state_path(self) -> None:
        """Empty state path yields empty fields dict."""
        vr = _make_viterbi_result(state_path=())
        hit = _make_hit(vr)
        assert ProfileHMM._extract_fields(hit) == {}

    def test_symbol_mapping_completeness(self) -> None:
        """All known field types map correctly."""
        path = (
            StateStep(StateType.MATCH, 1, 0, FieldTypeSymbol.PTR, 10.0),
            StateStep(StateType.MATCH, 2, 1, FieldTypeSymbol.INT8, 9.0),
            StateStep(StateType.MATCH, 3, 2, FieldTypeSymbol.INT16, 8.0),
            StateStep(StateType.MATCH, 4, 3, FieldTypeSymbol.INT32, 7.0),
            StateStep(StateType.MATCH, 5, 4, FieldTypeSymbol.INT64, 6.0),
            StateStep(StateType.MATCH, 6, 5, FieldTypeSymbol.LIST_HEAD, 5.0),
            StateStep(StateType.MATCH, 7, 6, FieldTypeSymbol.CHAR_ARRAY, 4.0),
            StateStep(StateType.MATCH, 8, 7, FieldTypeSymbol.PADDING, 3.0),
        )
        vr = _make_viterbi_result(state_path=path)
        hit = _make_hit(vr)
        fields = ProfileHMM._extract_fields(hit)
        assert fields == {
            0: "pointer",
            8: "u8",
            16: "u16",
            24: "u32",
            32: "u64",
            40: "list_head",
            48: "string",
            56: "zero",
        }


# ── _build_result complement mode tests ──────────────────────────────


class TestBuildResultComplement:
    """Tests for _build_result with complement_mode=True."""

    def test_complement_adds_size_and_fields(self) -> None:
        """In complement mode, discovered_types include size and fields."""
        path = (
            StateStep(StateType.MATCH, 1, 0, FieldTypeSymbol.PTR, 10.0),
            StateStep(StateType.MATCH, 2, 1, FieldTypeSymbol.INT32, 9.0),
        )
        vr = _make_viterbi_result(
            state_path=path, query_start=0, query_end=9,
        )
        hit = _make_hit(vr, struct_type="cred", phys_offset=0x2000)

        hmm = ProfileHMM.__new__(ProfileHMM)
        hmm._models_dir = None
        hmm._models = None
        result = hmm._build_result(
            [hit],
            [],  # models list not needed for result construction
            complement_mode=True,
        )
        dt = result.discovered_types
        key = "cred@0x2000"
        assert key in dt
        assert "size" in dt[key]
        assert "fields" in dt[key]
        assert dt[key]["size"] == 80  # (9-0+1)*8
        assert dt[key]["fields"] == {0: "pointer", 8: "u32"}

    def test_validate_mode_omits_size_and_fields(self) -> None:
        """In validate mode (default), no size/fields in discovered_types."""
        path = (
            StateStep(StateType.MATCH, 1, 0, FieldTypeSymbol.PTR, 10.0),
        )
        vr = _make_viterbi_result(state_path=path)
        hit = _make_hit(vr)

        hmm = ProfileHMM.__new__(ProfileHMM)
        hmm._models_dir = None
        hmm._models = None
        result = hmm._build_result([hit], [])
        dt = result.discovered_types
        key = "task_struct@0x1000"
        assert key in dt
        assert "size" not in dt[key]
        assert "fields" not in dt[key]


# ── ResearchTypeTable u64 support test ───────────────────────────────


class TestResearchTypeTableU64:
    """Verify u64 field type is supported in ResearchTypeTable."""

    def test_u64_field_maps_correctly(self) -> None:
        """u64 fields should map to unsigned long (64-bit)."""
        from pakunoda.research.research_type_table import ResearchTypeTable

        types = {
            "test_struct": {
                "kind": "struct",
                "size": 16,
                "fields": {0: "pointer", 8: "u64"},
            },
        }
        rtt = ResearchTypeTable(types)
        structs = rtt.structs
        assert len(structs) == 1
        members = structs[0].members
        assert len(members) == 2
        # Second member should be u64 mapped to unsigned long type
        assert members[1].name == "val_0x0008"
        assert members[1].bit_offset == 64  # 8 * 8

    def test_field_name_overrides(self) -> None:
        """field_name_overrides replace auto-generated names."""
        from pakunoda.research.research_type_table import ResearchTypeTable

        types = {
            "task_struct": {
                "kind": "struct",
                "size": 16,
                "fields": {0: "pointer", 8: "u32"},
            },
        }
        overrides = {"task_struct": {0: "stack", 8: "pid"}}
        rtt = ResearchTypeTable(types, field_name_overrides=overrides)
        structs = rtt.structs
        members = structs[0].members
        assert members[0].name == "stack"
        assert members[1].name == "pid"
