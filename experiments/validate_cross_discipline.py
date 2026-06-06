#!/usr/bin/env python3
"""Validate R6 cross-discipline algorithms on real memory dumps.

Runs the four R6 algorithms (compressed_sensing, crystallography,
phylogenetics, bayesian_em) on each dump that has a ground-truth ISF,
then cross-validates results against per-algorithm thresholds and
emits a structured JSON report.

Usage::

    python experiments/validate_cross_discipline.py
    python experiments/validate_cross_discipline.py --pilot
    python experiments/validate_cross_discipline.py --max-dumps 3 -v
"""

from __future__ import annotations

import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Allow running as standalone script from repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
# Allow importing from tests/ (for conftest helpers).
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import click

from pakunoda.arch.registry import get_arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.research.base import ResearchContext, ResearchResult
from pakunoda.research.cross_discipline.isf_type_table import ISFTypeTable
from pakunoda.research.registry import GROUP_ALIASES
from pakunoda.research.runner import run_research
from tests.research.conftest import (
    DumpDescriptor,
    load_all_descriptors,
)

logger = logging.getLogger("validate_cross_discipline")

# R6 algorithm names in display order.
R6_ALGORITHMS = sorted(GROUP_ALIASES["r6"])

# Number of pilot dumps when --pilot is used.
_PILOT_COUNT = 3

# Default page_offset_base values per architecture.
_DEFAULT_PAGE_OFFSET: dict[str, int] = {
    "x86_64": 0xFFFF_8880_0000_0000,
    "aarch64": 0xFFFF_0000_0000_0000,
}

# Per-algorithm pass/fail thresholds.
_THRESHOLDS: dict[str, dict[str, float]] = {
    "compressed_sensing": {"min_valid_pointer_ratio": 0.50},
    "crystallography": {"min_gt_peaks_found": 2},
    "phylogenetics": {"min_mean_jaccard": 0.70},
    "bayesian_em": {"min_assignment_ratio": 0.60},
}


# ---------------------------------------------------------------------------
# Ground truth ISF loading
# ---------------------------------------------------------------------------


def _load_gt_isf(desc: DumpDescriptor) -> dict[str, Any] | None:
    """Load the ground-truth ISF JSON for a dump descriptor."""
    if desc.gt_isf_path is None or not desc.gt_isf_path.exists():
        return None
    try:
        return dict(json.loads(desc.gt_isf_path.read_text()))
    except (json.JSONDecodeError, OSError):
        logger.warning("Failed to load GT ISF for %s", desc.vm_name)
        return None


def _extract_gt_symbols(gt: dict[str, Any]) -> dict[str, int]:
    """Extract symbol addresses from a GT ISF JSON."""
    symbols: dict[str, int] = {}
    raw_symbols = gt.get("symbols", {})
    for name, entry in raw_symbols.items():
        addr = entry.get("address")
        if addr is not None:
            symbols[name] = addr if isinstance(addr, int) else int(str(addr), 16)
    return symbols


def _extract_gt_struct_sizes(gt: dict[str, Any]) -> dict[str, int]:
    """Extract struct name -> size mapping from GT ISF user_types."""
    sizes: dict[str, int] = {}
    user_types = gt.get("user_types", {})
    for name, entry in user_types.items():
        size = entry.get("size")
        if size is not None:
            sizes[name] = size
    return sizes


# ---------------------------------------------------------------------------
# Per-algorithm metric extraction
# ---------------------------------------------------------------------------


def _extract_algorithm_metrics(
    results: list[ResearchResult],
) -> dict[str, dict[str, Any]]:
    """Group ResearchResults by algorithm and extract key metrics."""
    by_algo: dict[str, list[ResearchResult]] = {}
    for r in results:
        by_algo.setdefault(r.algorithm_name, []).append(r)

    metrics: dict[str, dict[str, Any]] = {}
    for algo_name in R6_ALGORITHMS:
        algo_results = by_algo.get(algo_name, [])
        if not algo_results:
            metrics[algo_name] = {
                "confidence": 0.0,
                "elapsed_s": 0.0,
                "ran": False,
            }
            continue

        best = max(algo_results, key=lambda r: r.confidence)
        total_elapsed = sum(r.elapsed_seconds for r in algo_results)
        entry: dict[str, Any] = {
            "confidence": round(best.confidence, 4),
            "elapsed_s": round(total_elapsed, 3),
            "ran": True,
        }

        _enrich_metrics(algo_name, best, entry)
        metrics[algo_name] = entry

    return metrics


def _enrich_metrics(
    algo_name: str,
    best: ResearchResult,
    entry: dict[str, Any],
) -> None:
    """Add algorithm-specific fields to the metrics entry."""
    vr = best.validation_report

    if algo_name == "compressed_sensing":
        entry["valid_pointers"] = vr.get("valid_pointers", 0)
        entry["total_pointers"] = vr.get("total_pointers", 0)

    elif algo_name == "crystallography":
        peaks = vr.get("peaks", [])
        entry["peak_count"] = len(peaks)
        entry["peak_distances"] = [p.get("distance", 0) for p in peaks][:10]

    elif algo_name == "phylogenetics":
        per_struct = vr.get("per_struct", {})
        jaccards = [s.get("jaccard_score", 0.0) for s in per_struct.values()]
        entry["struct_count"] = len(per_struct)
        entry["mean_jaccard"] = round(sum(jaccards) / max(len(jaccards), 1), 4)

    elif algo_name == "bayesian_em":
        entry["correctly_assigned"] = vr.get("correctly_assigned", 0)
        entry["total_known_instances"] = vr.get("total_known_instances", 0)


# ---------------------------------------------------------------------------
# Per-algorithm pass/fail evaluation
# ---------------------------------------------------------------------------


def _evaluate_pass_fail(
    metrics: dict[str, dict[str, Any]],
    gt_struct_sizes: dict[str, int],
) -> dict[str, dict[str, Any]]:
    """Evaluate each algorithm against its pass/fail threshold."""
    verdicts: dict[str, dict[str, Any]] = {}

    for algo_name in R6_ALGORITHMS:
        m = metrics.get(algo_name, {})
        if not m.get("ran"):
            verdicts[algo_name] = {"passed": False, "reason": "did not run"}
            continue

        passed = False
        reason = ""

        if algo_name == "compressed_sensing":
            total = m.get("total_pointers", 0)
            valid = m.get("valid_pointers", 0)
            ratio = valid / max(total, 1)
            threshold = _THRESHOLDS["compressed_sensing"]["min_valid_pointer_ratio"]
            passed = ratio >= threshold
            reason = f"valid_ratio={ratio:.3f} (threshold={threshold})"

        elif algo_name == "crystallography":
            peak_distances = m.get("peak_distances", [])
            gt_sizes = set(gt_struct_sizes.values())
            matched = sum(1 for d in peak_distances if d in gt_sizes)
            threshold = int(_THRESHOLDS["crystallography"]["min_gt_peaks_found"])
            passed = matched >= threshold
            reason = f"gt_peaks_matched={matched} (threshold={threshold})"

        elif algo_name == "phylogenetics":
            mean_j = m.get("mean_jaccard", 0.0)
            threshold = _THRESHOLDS["phylogenetics"]["min_mean_jaccard"]
            passed = mean_j >= threshold
            reason = f"mean_jaccard={mean_j:.4f} (threshold={threshold})"

        elif algo_name == "bayesian_em":
            correct = m.get("correctly_assigned", 0)
            total = m.get("total_known_instances", 0)
            ratio = correct / max(total, 1)
            threshold = _THRESHOLDS["bayesian_em"]["min_assignment_ratio"]
            passed = ratio >= threshold
            reason = f"assignment_ratio={ratio:.3f} (threshold={threshold})"

        verdicts[algo_name] = {"passed": passed, "reason": reason}

    return verdicts


# ---------------------------------------------------------------------------
# Single-dump processing
# ---------------------------------------------------------------------------


def _process_dump(desc: DumpDescriptor) -> dict[str, Any]:
    """Run the R6 cross-discipline pipeline on one dump."""
    logger.info(
        "Processing %s (%s, %s)",
        desc.vm_name, desc.architecture, desc.kernel_version,
    )

    # Load ground-truth ISF.
    gt_isf = _load_gt_isf(desc)
    if gt_isf is None:
        logger.warning("No GT ISF for %s; skipping", desc.vm_name)
        return _error_result(desc, "No ground-truth ISF available")

    # Normalize architecture name.
    arch_name = desc.architecture
    if arch_name == "arm64":
        arch_name = "aarch64"

    arch = get_arch(arch_name)
    if arch is None:
        logger.error(
            "Unknown architecture %r for %s; skipping",
            desc.architecture, desc.vm_name,
        )
        return _error_result(desc, f"Unknown architecture: {desc.architecture}")

    # Build ISFTypeTable from GT user_types.
    user_types = gt_isf.get("user_types", {})
    btf_table = ISFTypeTable(user_types)

    # Extract GT symbols.
    gt_symbols = _extract_gt_symbols(gt_isf)

    # Extract GT struct sizes for crystallography validation.
    gt_struct_sizes = _extract_gt_struct_sizes(gt_isf)

    # Build config with only R6 algorithms.
    config = PakunodaConfig(
        arch=arch_name,
        research_algorithms=frozenset(GROUP_ALIASES["r6"]),
    )

    dump_size_mb = round(desc.dump_size_bytes / (1024 * 1024), 1)
    start = time.monotonic()
    all_results: list[ResearchResult] = []

    try:
        with MemoryDump(desc.dump_path) as dump:
            context = ResearchContext(
                dump=dump,
                arch=arch,
                config=config,
                btf_table=btf_table,
                symbols=gt_symbols,
                kernel_version=desc.kernel_version,
            )

            # Inject synthetic direct_mapping result so R6 algorithms
            # that depend on it can run.
            page_offset = _DEFAULT_PAGE_OFFSET.get(arch_name, 0xFFFF_8880_0000_0000)
            synthetic_dm = ResearchResult(
                algorithm_name="direct_mapping",
                confidence=1.0,
                evidence=("synthetic from GT for R6 validation",),
                discovered_symbols={"page_offset_base": page_offset},
            )
            context.prior_research["direct_mapping"] = [synthetic_dm]

            all_results = run_research(context)
    except Exception:
        logger.exception("Pipeline failed for %s", desc.vm_name)
        return _error_result(desc, "Pipeline exception (see logs)")

    elapsed = time.monotonic() - start
    logger.info(
        "  Completed %s in %.1fs (%d results)",
        desc.vm_name, elapsed, len(all_results),
    )

    # Extract per-algorithm metrics.
    algo_metrics = _extract_algorithm_metrics(all_results)

    # Evaluate pass/fail against thresholds.
    verdicts = _evaluate_pass_fail(algo_metrics, gt_struct_sizes)

    return {
        "vm_name": desc.vm_name,
        "architecture": desc.architecture,
        "kernel_version": desc.kernel_version,
        "dump_size_mb": dump_size_mb,
        "total_elapsed_s": round(elapsed, 2),
        "algorithms_ran": sum(1 for m in algo_metrics.values() if m.get("ran")),
        "algorithms": algo_metrics,
        "verdicts": verdicts,
        "all_passed": all(v["passed"] for v in verdicts.values()),
    }


def _error_result(desc: DumpDescriptor, error_msg: str) -> dict[str, Any]:
    """Return a minimal result dict for a dump that could not be processed."""
    return {
        "vm_name": desc.vm_name,
        "architecture": desc.architecture,
        "kernel_version": desc.kernel_version,
        "dump_size_mb": round(desc.dump_size_bytes / (1024 * 1024), 1),
        "total_elapsed_s": 0.0,
        "algorithms_ran": 0,
        "algorithms": {},
        "verdicts": {},
        "all_passed": False,
        "error": error_msg,
    }


# ---------------------------------------------------------------------------
# Summary printer
# ---------------------------------------------------------------------------


def _print_summary(results: list[dict[str, Any]]) -> None:
    """Print a compact summary table to stdout."""
    print()
    header = (
        f"{'VM Name':<40} {'Arch':<8} {'Time':>7} "
        f"{'CS':>4} {'CRY':>4} {'PHY':>4} {'BEM':>4} {'Result':>8}"
    )
    print(header)
    print("-" * len(header))

    for r in results:
        if "error" in r:
            print(f"{r['vm_name']:<40} {r['architecture']:<8} {'--':>7} "
                  f"{'--':>4} {'--':>4} {'--':>4} {'--':>4} {'ERROR':>8}")
            continue

        verdicts = r.get("verdicts", {})
        cs = _verdict_char(verdicts.get("compressed_sensing", {}))
        cry = _verdict_char(verdicts.get("crystallography", {}))
        phy = _verdict_char(verdicts.get("phylogenetics", {}))
        bem = _verdict_char(verdicts.get("bayesian_em", {}))
        overall = "PASS" if r.get("all_passed") else "FAIL"

        print(
            f"{r['vm_name']:<40} {r['architecture']:<8} "
            f"{r['total_elapsed_s']:>6.1f}s "
            f"{cs:>4} {cry:>4} {phy:>4} {bem:>4} {overall:>8}"
        )

    # Totals.
    total = len(results)
    passed = sum(1 for r in results if r.get("all_passed"))
    errors = sum(1 for r in results if "error" in r)
    print()
    print(f"Total: {total}  Passed: {passed}  Failed: {total - passed - errors}  Errors: {errors}")
    print()


def _verdict_char(verdict: dict[str, Any]) -> str:
    """Return a short pass/fail indicator for one algorithm."""
    if not verdict:
        return "--"
    return "OK" if verdict.get("passed") else "X"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


@click.command()
@click.option(
    "--dumps-dir",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Directory containing dumps (default: experiments/dumps/acquired/).",
)
@click.option(
    "--output",
    type=click.Path(path_type=Path),
    default=None,
    help="Output JSON path (default: experiments/tier1_results/cross_discipline_validation.json).",
)
@click.option(
    "--pilot",
    is_flag=True,
    default=False,
    help=f"Run on {_PILOT_COUNT} pilot dumps only.",
)
@click.option(
    "--max-dumps",
    type=int,
    default=0,
    help="Limit number of dumps (0=all).",
)
@click.option(
    "-v", "--verbose",
    is_flag=True,
    default=False,
    help="Enable verbose (DEBUG) logging.",
)
def main(
    dumps_dir: Path | None,
    output: Path | None,
    pilot: bool,
    max_dumps: int,
    verbose: bool,
) -> None:
    """Run R6 cross-discipline algorithms on real dumps and collect metrics."""
    project_root = Path(__file__).resolve().parent.parent
    if output is None:
        output = (
            project_root / "experiments" / "tier1_results"
            / "cross_discipline_validation.json"
        )

    # Configure logging.
    log_level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    # Load dump descriptors.
    all_descriptors = load_all_descriptors()
    if not all_descriptors:
        logger.error(
            "No dump descriptors found. Check experiments/dumps/acquired/*.meta.json"
        )
        sys.exit(1)

    # Filter to dumps that have a ground-truth ISF.
    descriptors = [d for d in all_descriptors if d.has_ground_truth_isf]
    logger.info(
        "Found %d dumps total, %d with GT ISF",
        len(all_descriptors), len(descriptors),
    )

    if not descriptors:
        logger.error("No dumps with ground-truth ISF found; nothing to validate")
        sys.exit(1)

    # Apply --pilot flag.
    if pilot:
        descriptors = descriptors[:_PILOT_COUNT]

    # Apply --max-dumps limit.
    if max_dumps > 0:
        descriptors = descriptors[:max_dumps]

    logger.info("Will process %d dump(s)", len(descriptors))

    # Process each dump.
    results: list[dict[str, Any]] = []
    for desc in descriptors:
        try:
            result = _process_dump(desc)
        except Exception:
            logger.exception("Unhandled error processing %s", desc.vm_name)
            result = _error_result(desc, "Unhandled exception (see logs)")
        results.append(result)

    # Build output document.
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dumps_processed": len(results),
        "r6_algorithms": R6_ALGORITHMS,
        "thresholds": _THRESHOLDS,
        "results": results,
    }

    # Ensure output directory exists and write.
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, default=str) + "\n")
    logger.info("Results written to %s", output)

    # Print summary table to stdout.
    _print_summary(results)


if __name__ == "__main__":
    main()
