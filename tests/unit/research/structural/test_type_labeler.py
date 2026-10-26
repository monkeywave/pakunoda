"""Tests for TypeLabeler (WS8: anonymous chain -> named struct matching)."""

from __future__ import annotations

from pakunoda.research.structural.type_labeler import TypeLabeler


def _fp_type(size: int, fields: dict[int, str], **kw: object) -> dict[str, object]:
    """Build a FieldProber-style discovered_type entry."""
    return {"kind": "struct", "size": size, "fields": fields, **kw}


def _hmm_type(
    name: str,
    size: int,
    fields: dict[int, str],
    bit_score: float = 100.0,
) -> dict[str, object]:
    """Build a ProfileHMM complement-style discovered_type entry."""
    return {
        "kind": "struct",
        "name": name,
        "size": size,
        "fields": fields,
        "phys_offset": 0x1000,
        "bit_score": bit_score,
    }


class TestTypeLabelExactMatch:
    """Chain fields match HMM fields exactly -> chain gets HMM name."""

    def test_exact_overlap(self) -> None:
        fp = {"chain_0x500_10": _fp_type(80, {0: "pointer", 8: "u32", 16: "pointer"})}
        hmm = {
            "task_struct@0x1000": _hmm_type(
                "task_struct", 80, {0: "pointer", 8: "u32", 16: "pointer"}
            )
        }

        labeler = TypeLabeler()
        result = labeler.label(fp, hmm)

        assert "task_struct" in result
        assert "chain_0x500_10" not in result

    def test_labeled_keeps_chain_fields(self) -> None:
        """Labeled type uses chain's fields, not HMM's (chain is more reliable)."""
        fp_fields = {0: "pointer", 8: "u32", 16: "pointer", 24: "u8"}
        hmm_fields = {0: "pointer", 8: "u32", 16: "pointer"}
        fp = {"chain_a": _fp_type(32, fp_fields)}
        hmm = {"ts@0x1": _hmm_type("task_struct", 32, hmm_fields)}

        result = TypeLabeler().label(fp, hmm)
        # Chain had 4 fields, HMM only 3 — labeled type keeps chain's 4
        assert result["task_struct"]["fields"] == fp_fields


class TestTypeLabelNoMatch:
    """Incompatible fields -> chain keeps anonymous name."""

    def test_incompatible_fields(self) -> None:
        fp = {"chain_0x100_5": _fp_type(40, {0: "u32", 8: "u32", 16: "u32"})}
        hmm = {"cred@0x2000": _hmm_type("cred", 40, {0: "pointer", 8: "pointer", 16: "pointer"})}

        result = TypeLabeler().label(fp, hmm)
        assert "chain_0x100_5" in result
        assert "cred" in result  # HMM-only type included separately


class TestTypeLabelPartialOverlap:
    """Enough field overlap to meet threshold."""

    def test_above_threshold(self) -> None:
        """60% overlap (3/5) exceeds 0.4 threshold."""
        fp_fields = {0: "pointer", 8: "u32", 16: "pointer", 24: "u8", 32: "u16"}
        hmm_fields = {0: "pointer", 8: "u32", 16: "pointer"}
        fp = {"chain_x": _fp_type(40, fp_fields)}
        hmm = {"mod@0x1": _hmm_type("module", 40, hmm_fields)}

        result = TypeLabeler().label(fp, hmm)
        assert "module" in result

    def test_below_threshold(self) -> None:
        """Only 1/5 fields match -> below 0.4 threshold."""
        fp_fields = {0: "pointer", 8: "string", 16: "string", 24: "string", 32: "string"}
        hmm_fields = {0: "pointer", 8: "pointer", 16: "pointer", 24: "pointer", 32: "pointer"}
        fp = {"chain_y": _fp_type(40, fp_fields)}
        hmm = {"cred@0x1": _hmm_type("cred", 40, hmm_fields)}

        result = TypeLabeler().label(fp, hmm)
        assert "chain_y" in result
        assert "cred" in result  # HMM-only


class TestTypeLabelHMMOnly:
    """HMM types with no matching chain are included."""

    def test_hmm_only_types_included(self) -> None:
        fp: dict[str, dict[str, object]] = {}
        hmm = {"cred@0x2000": _hmm_type("cred", 200, {0: "pointer", 4: "u32"})}

        result = TypeLabeler().label(fp, hmm)
        assert "cred" in result
        assert result["cred"]["size"] == 200


class TestTypeLabelEmpty:
    """Empty inputs."""

    def test_both_empty(self) -> None:
        result = TypeLabeler().label({}, {})
        assert result == {}

    def test_fp_empty_hmm_present(self) -> None:
        hmm = {"ts@0x1": _hmm_type("task_struct", 80, {0: "pointer"})}
        result = TypeLabeler().label({}, hmm)
        assert "task_struct" in result
