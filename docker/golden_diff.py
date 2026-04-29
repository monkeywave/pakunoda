#!/usr/bin/env python3
"""Golden-diff comparator for reproducibility verification.

Compares two JSON files (expected vs actual paper tables) with
type-appropriate tolerances:
- Integers: byte-exact match
- Floats: relative tolerance (configurable per-key)
- Strings: exact match
- Nested structures: recursive comparison

Outputs a structured JSON report and exits 0 (pass) or 1 (fail).
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

# Keys whose JSON path contains any of these patterns get the wider
# stochastic tolerance instead of the deterministic one.
STOCHASTIC_KEY_PATTERNS: list[str] = [
    "bootstrap",
    "ci_lower",
    "ci_upper",
    "p_value",
    "permutation",
    "null_mean",
    "null_std",
]

DEFAULT_DETERMINISTIC_TOL = 1e-4
DEFAULT_STOCHASTIC_TOL = 1e-2
MAX_DETAIL_MISMATCHES = 10


# ── Data structures ─────────────────────────────────────────────────


@dataclass(frozen=True)
class Mismatch:
    """A single value mismatch between expected and actual."""

    path: str
    expected: Any
    actual: Any
    relative_error: float | None = None  # populated for float comparisons
    tolerance_used: float | None = None


@dataclass
class DiffReport:
    """Top-level comparison result."""

    status: Literal["PASS", "FAIL"]
    total_keys: int
    mismatches: list[Mismatch] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


# ── Helpers ──────────────────────────────────────────────────────────


def is_stochastic_key(path: str) -> bool:
    """Return True if *path* contains any stochastic key pattern."""
    lowered = path.lower()
    return any(pattern in lowered for pattern in STOCHASTIC_KEY_PATTERNS)


def _relative_error(expected: float, actual: float) -> float:
    """Compute the relative error between two floats.

    Uses max(1, abs(expected)) as denominator to avoid division by zero
    while still being meaningful for values near zero.
    """
    return abs(expected - actual) / max(1.0, abs(expected))


# ── Core comparison ──────────────────────────────────────────────────


def compare_values(
    expected: Any,
    actual: Any,
    path: str,
    tolerance: float,
    stochastic_tol: float,
) -> tuple[list[Mismatch], list[str], int]:
    """Recursively compare *expected* and *actual*, returning mismatches.

    Returns:
        A tuple of (mismatches, warnings, key_count).
    """
    mismatches: list[Mismatch] = []
    warnings: list[str] = []
    key_count = 0

    # --- None / null handling ---
    if expected is None and actual is None:
        key_count += 1
        return mismatches, warnings, key_count
    if expected is None or actual is None:
        key_count += 1
        mismatches.append(Mismatch(path=path, expected=expected, actual=actual))
        return mismatches, warnings, key_count

    # --- dict ---
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            key_count += 1
            mismatches.append(
                Mismatch(path=path, expected="<dict>", actual=type(actual).__name__)
            )
            return mismatches, warnings, key_count

        all_keys = sorted(set(expected.keys()) | set(actual.keys()))
        for key in all_keys:
            child_path = f"{path}.{key}" if path else key

            if key not in expected:
                warnings.append(f"Extra key in actual: {child_path}")
                continue

            if key not in actual:
                key_count += 1
                mismatches.append(
                    Mismatch(
                        path=child_path,
                        expected=expected[key],
                        actual="<missing>",
                    )
                )
                continue

            child_mm, child_warn, child_count = compare_values(
                expected[key],
                actual[key],
                child_path,
                tolerance,
                stochastic_tol,
            )
            mismatches.extend(child_mm)
            warnings.extend(child_warn)
            key_count += child_count

        return mismatches, warnings, key_count

    # --- list ---
    if isinstance(expected, list):
        if not isinstance(actual, list):
            key_count += 1
            mismatches.append(
                Mismatch(path=path, expected="<list>", actual=type(actual).__name__)
            )
            return mismatches, warnings, key_count

        if len(expected) != len(actual):
            key_count += 1
            mismatches.append(
                Mismatch(
                    path=f"{path}.<length>",
                    expected=len(expected),
                    actual=len(actual),
                )
            )
            return mismatches, warnings, key_count

        for idx, (exp_item, act_item) in enumerate(zip(expected, actual)):
            child_path = f"{path}[{idx}]"
            child_mm, child_warn, child_count = compare_values(
                exp_item, act_item, child_path, tolerance, stochastic_tol
            )
            mismatches.extend(child_mm)
            warnings.extend(child_warn)
            key_count += child_count

        return mismatches, warnings, key_count

    # --- leaf values ---
    key_count += 1

    # Float comparison with tolerance
    if isinstance(expected, float) or isinstance(actual, float):
        try:
            exp_f = float(expected)
            act_f = float(actual)
        except (TypeError, ValueError):
            mismatches.append(Mismatch(path=path, expected=expected, actual=actual))
            return mismatches, warnings, key_count

        # Both NaN → match; one NaN → mismatch
        if math.isnan(exp_f) and math.isnan(act_f):
            return mismatches, warnings, key_count
        if math.isnan(exp_f) or math.isnan(act_f):
            mismatches.append(Mismatch(path=path, expected=expected, actual=actual))
            return mismatches, warnings, key_count

        tol = stochastic_tol if is_stochastic_key(path) else tolerance
        rel_err = _relative_error(exp_f, act_f)

        if rel_err > tol:
            mismatches.append(
                Mismatch(
                    path=path,
                    expected=expected,
                    actual=actual,
                    relative_error=rel_err,
                    tolerance_used=tol,
                )
            )
        return mismatches, warnings, key_count

    # Integer / bool / string — exact match
    if expected != actual:
        mismatches.append(Mismatch(path=path, expected=expected, actual=actual))

    return mismatches, warnings, key_count


# ── File-level entry point ───────────────────────────────────────────


def compare_json_files(
    expected_path: Path,
    actual_path: Path,
    tolerance: float = DEFAULT_DETERMINISTIC_TOL,
    stochastic_tol: float = DEFAULT_STOCHASTIC_TOL,
) -> DiffReport:
    """Load two JSON files and return a structured DiffReport."""
    with open(expected_path, encoding="utf-8") as fh:
        expected = json.load(fh)

    with open(actual_path, encoding="utf-8") as fh:
        actual = json.load(fh)

    mismatches, warnings, total_keys = compare_values(
        expected, actual, path="", tolerance=tolerance, stochastic_tol=stochastic_tol
    )

    status = "PASS" if len(mismatches) == 0 else "FAIL"
    return DiffReport(
        status=status,
        total_keys=total_keys,
        mismatches=mismatches,
        warnings=warnings,
    )


# ── CLI ──────────────────────────────────────────────────────────────


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Compare expected vs actual JSON with type-aware tolerances."
    )
    parser.add_argument("expected", type=Path, help="Path to expected (golden) JSON")
    parser.add_argument("actual", type=Path, help="Path to actual (reproduced) JSON")
    parser.add_argument(
        "--deterministic-tol",
        type=float,
        default=DEFAULT_DETERMINISTIC_TOL,
        help=f"Relative tolerance for deterministic floats (default {DEFAULT_DETERMINISTIC_TOL})",
    )
    parser.add_argument(
        "--stochastic-tol",
        type=float,
        default=DEFAULT_STOCHASTIC_TOL,
        help=f"Relative tolerance for stochastic floats (default {DEFAULT_STOCHASTIC_TOL})",
    )
    parser.add_argument(
        "--report-path",
        type=Path,
        default=None,
        help="Write structured JSON report to this path",
    )
    return parser


def _print_summary(report: DiffReport) -> None:
    """Print a human-readable summary to stdout."""
    print(f"\n{'=' * 60}")
    print(f"  Golden-diff result: {report.status}")
    print(f"  Total keys compared: {report.total_keys}")
    print(f"  Mismatches: {len(report.mismatches)}")
    print(f"  Warnings: {len(report.warnings)}")
    print(f"  Timestamp: {report.timestamp}")
    print(f"{'=' * 60}\n")

    if report.warnings:
        print("Warnings:")
        for warning in report.warnings:
            print(f"  - {warning}")
        print()

    if report.mismatches:
        shown = report.mismatches[:MAX_DETAIL_MISMATCHES]
        print(f"Mismatches (showing {len(shown)}/{len(report.mismatches)}):")
        for mm in shown:
            line = f"  {mm.path}: expected={mm.expected!r}  actual={mm.actual!r}"
            if mm.relative_error is not None:
                line += f"  rel_err={mm.relative_error:.6e}  tol={mm.tolerance_used:.1e}"
            print(line)

        remaining = len(report.mismatches) - len(shown)
        if remaining > 0:
            print(f"  ... and {remaining} more mismatches (see JSON report for full list)")
        print()


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns exit code (0=PASS, 1=FAIL)."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not args.expected.exists():
        print(f"Error: expected file not found: {args.expected}", file=sys.stderr)
        return 2
    if not args.actual.exists():
        print(f"Error: actual file not found: {args.actual}", file=sys.stderr)
        return 2

    report = compare_json_files(
        expected_path=args.expected,
        actual_path=args.actual,
        tolerance=args.deterministic_tol,
        stochastic_tol=args.stochastic_tol,
    )

    _print_summary(report)

    if args.report_path:
        report_dict = asdict(report)
        with open(args.report_path, "w", encoding="utf-8") as fh:
            json.dump(report_dict, fh, indent=2, default=str)
        print(f"Report written to {args.report_path}")

    return 0 if report.status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
