"""Unit tests for docker/golden_diff.py — golden-diff comparator."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import sys

# docker/ is not a package — add it to sys.path so we can import golden_diff
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "docker"))

from golden_diff import (  # noqa: E402
    DiffReport,
    Mismatch,
    compare_json_files,
    compare_values,
    is_stochastic_key,
    DEFAULT_DETERMINISTIC_TOL,
    DEFAULT_STOCHASTIC_TOL,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _compare(expected, actual, path: str = "") -> tuple[list[Mismatch], list[str], int]:
    """Shorthand wrapper around compare_values with default tolerances."""
    return compare_values(
        expected,
        actual,
        path=path,
        tolerance=DEFAULT_DETERMINISTIC_TOL,
        stochastic_tol=DEFAULT_STOCHASTIC_TOL,
    )


# ---------------------------------------------------------------------------
# Integer tests
# ---------------------------------------------------------------------------


class TestIntegerComparison:
    def test_exact_integer_match(self) -> None:
        mismatches, warnings, count = _compare(42, 42)
        assert mismatches == []
        assert count == 1

    def test_integer_mismatch(self) -> None:
        mismatches, warnings, count = _compare(42, 43)
        assert len(mismatches) == 1
        assert mismatches[0].expected == 42
        assert mismatches[0].actual == 43


# ---------------------------------------------------------------------------
# Float tests
# ---------------------------------------------------------------------------


class TestFloatComparison:
    def test_float_within_deterministic_tolerance(self) -> None:
        """A difference within 1e-4 relative error should pass."""
        expected = 100.0
        # rel_err = |100.0 - 100.005| / max(1, 100) = 0.005 / 100 = 5e-5 < 1e-4
        actual = 100.005
        mismatches, _, _ = _compare(expected, actual)
        assert mismatches == []

    def test_float_outside_deterministic_tolerance(self) -> None:
        """A difference beyond 1e-4 relative error should fail."""
        expected = 100.0
        # rel_err = |100.0 - 100.02| / 100 = 0.0002 > 1e-4
        actual = 100.02
        mismatches, _, _ = _compare(expected, actual)
        assert len(mismatches) == 1
        assert mismatches[0].relative_error is not None
        assert mismatches[0].tolerance_used == DEFAULT_DETERMINISTIC_TOL

    def test_stochastic_key_wider_tolerance(self) -> None:
        """Keys containing stochastic patterns use 1e-2 tolerance."""
        expected = 100.0
        # rel_err = |100.0 - 100.5| / 100 = 0.005 < 1e-2  => pass
        actual = 100.5
        mismatches, _, _ = compare_values(
            expected,
            actual,
            path="results.bootstrap_mean",
            tolerance=DEFAULT_DETERMINISTIC_TOL,
            stochastic_tol=DEFAULT_STOCHASTIC_TOL,
        )
        assert mismatches == [], "Should pass under stochastic tolerance"

        # Same values under a deterministic path should fail
        mismatches2, _, _ = compare_values(
            expected,
            actual,
            path="results.exact_score",
            tolerance=DEFAULT_DETERMINISTIC_TOL,
            stochastic_tol=DEFAULT_STOCHASTIC_TOL,
        )
        assert len(mismatches2) == 1


# ---------------------------------------------------------------------------
# String tests
# ---------------------------------------------------------------------------


class TestStringComparison:
    def test_string_match(self) -> None:
        mismatches, _, count = _compare("hello", "hello")
        assert mismatches == []
        assert count == 1

    def test_string_mismatch(self) -> None:
        mismatches, _, _ = _compare("hello", "world")
        assert len(mismatches) == 1


# ---------------------------------------------------------------------------
# Nested dict tests
# ---------------------------------------------------------------------------


class TestNestedDictComparison:
    def test_nested_dict_comparison(self) -> None:
        expected = {"a": {"b": 1, "c": 2}}
        actual = {"a": {"b": 1, "c": 2}}
        mismatches, warnings, count = _compare(expected, actual)
        assert mismatches == []
        assert count == 2  # two leaf keys: b and c

    def test_missing_key_in_actual(self) -> None:
        expected = {"a": 1, "b": 2}
        actual = {"a": 1}
        mismatches, _, _ = _compare(expected, actual)
        assert len(mismatches) == 1
        assert mismatches[0].actual == "<missing>"

    def test_extra_key_in_actual(self) -> None:
        """Extra keys in actual produce warnings, not mismatches."""
        expected = {"a": 1}
        actual = {"a": 1, "extra": 99}
        mismatches, warnings, _ = _compare(expected, actual)
        assert mismatches == []
        assert len(warnings) == 1
        assert "Extra key" in warnings[0]


# ---------------------------------------------------------------------------
# Null handling
# ---------------------------------------------------------------------------


class TestNullHandling:
    def test_both_null(self) -> None:
        mismatches, _, count = _compare(None, None)
        assert mismatches == []
        assert count == 1

    def test_expected_null_actual_present(self) -> None:
        mismatches, _, _ = _compare(None, 42)
        assert len(mismatches) == 1

    def test_expected_present_actual_null(self) -> None:
        mismatches, _, _ = _compare(42, None)
        assert len(mismatches) == 1


# ---------------------------------------------------------------------------
# Empty dicts
# ---------------------------------------------------------------------------


class TestEmptyDicts:
    def test_empty_dicts_pass(self) -> None:
        mismatches, warnings, count = _compare({}, {})
        assert mismatches == []
        assert warnings == []
        assert count == 0


# ---------------------------------------------------------------------------
# is_stochastic_key
# ---------------------------------------------------------------------------


class TestIsStochasticKey:
    def test_bootstrap_key(self) -> None:
        assert is_stochastic_key("results.bootstrap_mean") is True

    def test_p_value_key(self) -> None:
        assert is_stochastic_key("fold.p_value") is True

    def test_permutation_key(self) -> None:
        assert is_stochastic_key("permutation_count") is True

    def test_deterministic_key(self) -> None:
        assert is_stochastic_key("results.rank") is False


# ---------------------------------------------------------------------------
# File-level comparison
# ---------------------------------------------------------------------------


class TestCompareJsonFiles:
    def test_compare_json_files_pass(self, tmp_path: Path) -> None:
        data = {"score": 42, "rate": 0.95}
        expected_path = tmp_path / "expected.json"
        actual_path = tmp_path / "actual.json"
        expected_path.write_text(json.dumps(data))
        actual_path.write_text(json.dumps(data))

        report = compare_json_files(expected_path, actual_path)
        assert report.status == "PASS"
        assert len(report.mismatches) == 0

    def test_compare_json_files_fail(self, tmp_path: Path) -> None:
        expected_path = tmp_path / "expected.json"
        actual_path = tmp_path / "actual.json"
        expected_path.write_text(json.dumps({"x": 1}))
        actual_path.write_text(json.dumps({"x": 2}))

        report = compare_json_files(expected_path, actual_path)
        assert report.status == "FAIL"
        assert len(report.mismatches) == 1
