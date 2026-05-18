#!/usr/bin/env python3
"""Validate R3 structural pipeline on real memory dumps with ground truth.

Runs all R3 research algorithms (pointer_oracle, direct_mapping, offset_graph,
chain_classifier, container_of_recovery, field_prober, init_task_finder,
ssl_signatures, slab_validator, structural_validator) on each dump that has
a paired ground-truth ISF, then cross-validates results and emits a
structured JSON report.

Usage::

    python experiments/validate_structural_pipeline.py
    python experiments/validate_structural_pipeline.py --single debian-11_5.10.0-36-amd64
    python experiments/validate_structural_pipeline.py --max-dumps 3 -v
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
from pakunoda.research.registry import GROUP_ALIASES
from pakunoda.research.runner import run_research
from tests.research.conftest import (
    DumpDescriptor,
    load_all_descriptors,
    load_ground_truth,
)

logger = logging.getLogger("validate_structural_pipeline")

# R3 algorithm names in display order.
R3_ALGORITHMS = sorted(GROUP_ALIASES["r3"])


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
    for algo_name in R3_ALGORITHMS:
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

        # Algorithm-specific extras from metadata / discovered data.
        _enrich_metrics(algo_name, algo_results, entry)
        metrics[algo_name] = entry

    return metrics


def _enrich_metrics(
    algo_name: str,
    results: list[ResearchResult],
    entry: dict[str, Any],
) -> None:
    """Add algorithm-specific fields to the metrics entry."""
    best = max(results, key=lambda r: r.confidence)
    md = best.metadata

    if algo_name == "pointer_oracle":
        entry["total_pointers"] = md.get("total_pointers", 0)
        entry["dense_pages"] = md.get("dense_pages", 0)

    elif algo_name == "direct_mapping":
        pob = best.discovered_symbols.get("page_offset_base")
        entry["page_offset_base"] = hex(pob) if pob is not None else None

    elif algo_name == "offset_graph":
        entry["significant_offsets"] = md.get("significant_offsets", 0)

    elif algo_name == "chain_classifier":
        entry["chain_count"] = md.get("chain_count", 0)
        entry["longest_chain"] = md.get("longest_chain", 0)

    elif algo_name == "container_of_recovery":
        entry["adjusted_chains"] = md.get("adjusted_chains", 0)

    elif algo_name == "field_prober":
        entry["types_discovered"] = len(best.discovered_types)
        entry["total_fields"] = sum(
            len(t.get("fields", {})) for t in best.discovered_types.values()
        )

    elif algo_name == "init_task_finder":
        entry["candidates_found"] = md.get("candidates_found", 0)

    elif algo_name == "ssl_signatures":
        entry["matched_signatures"] = md.get("matched_signatures", 0)

    elif algo_name == "slab_validator":
        entry["caches_found"] = md.get("caches_found", 0)


# ---------------------------------------------------------------------------
# Ground truth cross-validation
# ---------------------------------------------------------------------------


def _cross_validate(
    results: list[ResearchResult],
    gt: dict[str, Any],
) -> dict[str, Any]:
    """Compare pipeline results against pre-computed ground truth."""
    comparison: dict[str, Any] = {}

    # 1. page_offset_base match (from direct_mapping).
    gt_pob_str = gt.get("page_offset_base")
    dm_results = [r for r in results if r.algorithm_name == "direct_mapping"]
    if dm_results and gt_pob_str:
        found_pob = dm_results[0].discovered_symbols.get("page_offset_base")
        gt_pob = int(gt_pob_str, 16)
        comparison["page_offset_base_match"] = found_pob == gt_pob if found_pob else False
        comparison["page_offset_base_found"] = hex(found_pob) if found_pob else None
        comparison["page_offset_base_gt"] = gt_pob_str
    else:
        comparison["page_offset_base_match"] = None

    # 2. Chain stride vs GT task_struct size (from chain_classifier).
    gt_layouts = gt.get("struct_layouts", {})
    gt_task = gt_layouts.get("task_struct", {})
    gt_task_size = gt_task.get("size")

    cc_results = [r for r in results if r.algorithm_name == "chain_classifier"]
    if cc_results and gt_task_size:
        cc_best = max(cc_results, key=lambda r: r.confidence)
        stride = cc_best.metadata.get("stride") or cc_best.metadata.get("longest_chain_stride")
        comparison["chain_stride_vs_gt_task_size"] = {
            "stride": stride,
            "gt_size": gt_task_size,
            "match": stride == gt_task_size if stride else False,
        }
    else:
        comparison["chain_stride_vs_gt_task_size"] = None

    # 3. Field overlap (from field_prober vs GT task_struct fields).
    fp_results = [r for r in results if r.algorithm_name == "field_prober"]
    gt_fields = set(gt_task.get("fields", {}).keys())
    if fp_results and gt_fields:
        fp_best = max(fp_results, key=lambda r: r.confidence)
        discovered_task = fp_best.discovered_types.get("task_struct", {})
        discovered_fields = set(discovered_task.get("fields", {}).keys())
        overlap = discovered_fields & gt_fields
        comparison["field_overlap_count"] = len(overlap)
        comparison["field_overlap_fraction"] = (
            round(len(overlap) / len(gt_fields), 4) if gt_fields else 0.0
        )
        comparison["discovered_field_count"] = len(discovered_fields)
        comparison["gt_field_count"] = len(gt_fields)
    else:
        comparison["field_overlap_count"] = None
        comparison["field_overlap_fraction"] = None

    # 4. init_task_finder plausibility.
    it_results = [r for r in results if r.algorithm_name == "init_task_finder"]
    if it_results:
        it_best = max(it_results, key=lambda r: r.confidence)
        init_addr = it_best.discovered_symbols.get("init_task")
        comparison["init_task_found"] = init_addr is not None
        comparison["init_task_address"] = hex(init_addr) if init_addr else None
        comparison["init_task_confidence"] = round(it_best.confidence, 4)
    else:
        comparison["init_task_found"] = None

    return comparison


# ---------------------------------------------------------------------------
# Single-dump processing
# ---------------------------------------------------------------------------


def _process_dump(desc: DumpDescriptor) -> dict[str, Any]:
    """Run the full R3 pipeline on one dump and return its result dict."""
    logger.info("Processing %s (%s, %s)", desc.vm_name, desc.architecture, desc.kernel_version)

    arch_name = desc.architecture
    # Normalize arm64 -> aarch64 for the arch registry.
    if arch_name == "arm64":
        arch_name = "aarch64"

    arch = get_arch(arch_name)
    if arch is None:
        logger.error("Unknown architecture %r for %s; skipping", desc.architecture, desc.vm_name)
        return _error_result(desc, f"Unknown architecture: {desc.architecture}")

    config = PakunodaConfig(
        arch=arch_name,
        research_algorithms=frozenset(GROUP_ALIASES["r3"]),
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
            )
            all_results = run_research(context)
    except Exception:
        logger.exception("Pipeline failed for %s", desc.vm_name)
        return _error_result(desc, "Pipeline exception (see logs)")

    elapsed = time.monotonic() - start
    logger.info("  Completed %s in %.1fs (%d results)", desc.vm_name, elapsed, len(all_results))

    # Extract per-algorithm metrics.
    algo_metrics = _extract_algorithm_metrics(all_results)

    # Cross-validate against ground truth if available.
    gt = load_ground_truth(desc)
    gt_comparison = _cross_validate(all_results, gt) if gt else None

    return {
        "vm_name": desc.vm_name,
        "architecture": desc.architecture,
        "kernel_version": desc.kernel_version,
        "dump_size_mb": dump_size_mb,
        "total_elapsed_s": round(elapsed, 2),
        "algorithms_ran": sum(1 for m in algo_metrics.values() if m.get("ran")),
        "algorithms": algo_metrics,
        "ground_truth_comparison": gt_comparison,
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
        "ground_truth_comparison": None,
        "error": error_msg,
    }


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
    help="Output JSON path (default: experiments/tier1_results/structural_validation.json).",
)
@click.option(
    "--single",
    type=str,
    default=None,
    help="Process a single dump by vm_name.",
)
@click.option(
    "--max-dumps",
    type=int,
    default=None,
    help="Limit number of dumps to process.",
)
@click.option(
    "-v",
    "--verbose",
    is_flag=True,
    default=False,
    help="Enable verbose (DEBUG) logging.",
)
def main(
    dumps_dir: Path | None,
    output: Path | None,
    single: str | None,
    max_dumps: int | None,
    verbose: bool,
) -> None:
    """Run the full R3 structural pipeline on real dumps and collect metrics."""
    # Resolve defaults relative to project root.
    project_root = Path(__file__).resolve().parent.parent
    if output is None:
        output = project_root / "experiments" / "tier1_results" / "structural_validation.json"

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
        logger.error("No dump descriptors found. Check experiments/dumps/acquired/*.meta.json")
        sys.exit(1)

    # Filter to dumps that have ground truth.
    descriptors = [d for d in all_descriptors if d.has_precomputed_gt]
    logger.info(
        "Found %d dumps total, %d with ground truth",
        len(all_descriptors),
        len(descriptors),
    )

    # Apply --single filter.
    if single:
        descriptors = [d for d in descriptors if d.vm_name == single]
        if not descriptors:
            # Fall back to matching all descriptors (not just GT ones).
            descriptors = [d for d in all_descriptors if d.vm_name == single]
            if not descriptors:
                logger.error("No dump found with vm_name=%r", single)
                sys.exit(1)
            logger.warning(
                "Dump %r has no ground truth; pipeline will run but cross-validation skipped",
                single,
            )

    # Apply --max-dumps limit.
    if max_dumps is not None and max_dumps > 0:
        descriptors = descriptors[:max_dumps]

    logger.info("Will process %d dump(s)", len(descriptors))

    # Process each dump.
    results: list[dict[str, Any]] = []
    for desc in descriptors:
        result = _process_dump(desc)
        results.append(result)

    # Build output document.
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dumps_processed": len(results),
        "r3_algorithms": R3_ALGORITHMS,
        "results": results,
    }

    # Ensure output directory exists.
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, default=str) + "\n")
    logger.info("Results written to %s", output)

    # Print summary table to stdout.
    _print_summary(results)


def _print_summary(results: list[dict[str, Any]]) -> None:
    """Print a compact summary table to stdout."""
    print()
    print(f"{'VM Name':<45} {'Arch':<8} {'Time':>7} {'Algos':>5} {'GT Match':>10}")
    print("-" * 80)
    for r in results:
        if "error" in r:
            status = "ERROR"
        elif r.get("ground_truth_comparison") is None:
            status = "no GT"
        else:
            gt = r["ground_truth_comparison"]
            matches = []
            if gt.get("page_offset_base_match") is True:
                matches.append("POB")
            if gt.get("chain_stride_vs_gt_task_size") and gt["chain_stride_vs_gt_task_size"].get("match"):
                matches.append("stride")
            if gt.get("init_task_found"):
                matches.append("init")
            frac = gt.get("field_overlap_fraction")
            if frac is not None and frac > 0:
                matches.append(f"f={frac:.0%}")
            status = ",".join(matches) if matches else "none"

        print(
            f"{r['vm_name']:<45} {r['architecture']:<8} "
            f"{r['total_elapsed_s']:>6.1f}s {r['algorithms_ran']:>5} "
            f"{status:>10}"
        )
    print()


if __name__ == "__main__":
    main()
