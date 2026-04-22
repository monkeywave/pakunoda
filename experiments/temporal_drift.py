#!/usr/bin/env python3
"""Temporal drift study: quantify field-set stability across kernel versions.

Computes per-struct Jaccard similarity between kernel versions to identify
stable core fields vs volatile fields. Output: CSV tables, JSON summaries,
and LaTeX table fragment for the paper.

Usage:
    python experiments/temporal_drift.py
    python experiments/temporal_drift.py --structs task_struct,cred,module,mm_struct
    python experiments/temporal_drift.py --output-dir /tmp/drift_results
"""

from __future__ import annotations

import argparse
import json
import logging
import pickle
import re
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Path setup: ensure src/ is importable
# ---------------------------------------------------------------------------

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from pakunoda.research.hmm.training.extractor import (  # noqa: E402
    StructLayout,
    TARGET_STRUCT_TYPES,
)
from train_hmm_models import (  # noqa: E402
    extract_layouts,
    load_manifest,
    select_profiles,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

LAYOUT_CACHE_PATH = Path.home() / ".cache" / "pakunoda" / "extracted_layouts.pkl"
DEFAULT_STRUCTS = ("task_struct", "cred", "module")
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "temporal_drift" / "results"

# Version regex: extract major.minor.patch from kernel version strings
_VERSION_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?")


# ---------------------------------------------------------------------------
# Version parsing
# ---------------------------------------------------------------------------


def parse_kernel_version_full(version_str: str) -> tuple[int, int, int]:
    """Extract (major, minor, patch) from a kernel version string.

    Examples:
        "6.14.0-37-generic" -> (6, 14, 0)
        "5.4.123"           -> (5, 4, 123)
        "5.4"               -> (5, 4, 0)
        ""                  -> (0, 0, 0)
    """
    if not version_str or not isinstance(version_str, str):
        return (0, 0, 0)
    match = _VERSION_RE.match(version_str.strip())
    if not match:
        return (0, 0, 0)
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) is not None else 0
    return (major, minor, patch)


def parse_kernel_version(version_str: str) -> tuple[int, int]:
    """Extract (major, minor) from a kernel version string.

    Thin wrapper for compatibility with cross_validate_hmm.py convention.
    """
    major, minor, _ = parse_kernel_version_full(version_str)
    return (major, minor)


# ---------------------------------------------------------------------------
# Layout loading (reuses cross_validate_hmm cache)
# ---------------------------------------------------------------------------


def load_cached_layouts() -> dict[str, list[StructLayout]]:
    """Load pre-extracted layouts from the pickle cache.

    Returns dict mapping struct_name -> list of StructLayout.
    Raises FileNotFoundError if cache does not exist.
    """
    if not LAYOUT_CACHE_PATH.exists():
        raise FileNotFoundError(
            f"Layout cache not found at {LAYOUT_CACHE_PATH}. "
            "Run cross_validate_hmm.py or train_hmm_models.py first to populate it."
        )
    logger.info("Loading cached layouts from %s", LAYOUT_CACHE_PATH)
    t0 = time.monotonic()
    with open(LAYOUT_CACHE_PATH, "rb") as fh:
        cached = pickle.load(fh)
    layouts: dict[str, list[StructLayout]] = cached["layouts"]
    elapsed = time.monotonic() - t0
    logger.info(
        "Loaded %d struct types (%d total layouts) in %.1fs",
        len(layouts),
        sum(len(v) for v in layouts.values()),
        elapsed,
    )
    return layouts


# ---------------------------------------------------------------------------
# Grouping
# ---------------------------------------------------------------------------


def group_layouts_by_version(
    all_layouts: dict[str, list[StructLayout]],
    struct_name: str,
) -> dict[tuple[int, int], set[str]]:
    """Group field names by (major, minor), union across distros.

    Excludes version (0, 0) and layouts where the struct has no fields.

    Returns:
        Sorted dict mapping (major, minor) -> set of field names present
        in any distro for that version.
    """
    version_fields: dict[tuple[int, int], set[str]] = defaultdict(set)
    layouts = all_layouts.get(struct_name, [])

    for layout in layouts:
        ver = parse_kernel_version(layout.kernel_version)
        if ver == (0, 0):
            continue
        if not layout.fields:
            continue
        field_names = {
            f.name for f in layout.fields if f.name != "__padding"
        }
        if field_names:
            version_fields[ver].update(field_names)

    # Return sorted by version tuple
    return dict(sorted(version_fields.items()))


# ---------------------------------------------------------------------------
# Jaccard similarity
# ---------------------------------------------------------------------------


def jaccard(a: set[str], b: set[str]) -> float:
    """Compute Jaccard similarity between two sets.

    Returns 1.0 if both sets are empty (vacuously identical).
    """
    if not a and not b:
        return 1.0
    intersection = len(a & b)
    union = len(a | b)
    return intersection / union if union > 0 else 0.0


# ---------------------------------------------------------------------------
# Pairwise consecutive Jaccard
# ---------------------------------------------------------------------------


def pairwise_consecutive_jaccard(
    groups: dict[tuple[int, int], set[str]],
) -> list[dict[str, Any]]:
    """Compute Jaccard similarity between each pair of adjacent versions.

    Returns list of dicts with keys: version_a, version_b, jaccard, fields_added,
    fields_removed, fields_shared.
    """
    versions = sorted(groups.keys())
    results: list[dict[str, Any]] = []

    for i in range(len(versions) - 1):
        va, vb = versions[i], versions[i + 1]
        fa, fb = groups[va], groups[vb]
        j = jaccard(fa, fb)
        results.append({
            "version_a": f"{va[0]}.{va[1]}",
            "version_b": f"{vb[0]}.{vb[1]}",
            "jaccard": round(j, 6),
            "fields_added": sorted(fb - fa),
            "fields_removed": sorted(fa - fb),
            "fields_shared": len(fa & fb),
            "fields_total_union": len(fa | fb),
        })

    return results


# ---------------------------------------------------------------------------
# Distance vs Jaccard (all pairs)
# ---------------------------------------------------------------------------


def distance_vs_jaccard(
    groups: dict[tuple[int, int], set[str]],
) -> list[dict[str, Any]]:
    """Compute Jaccard for all version pairs, with version-index gap as distance.

    Returns list of dicts with keys: version_a, version_b, distance, jaccard.
    """
    versions = sorted(groups.keys())
    results: list[dict[str, Any]] = []

    for i in range(len(versions)):
        for j_idx in range(i + 1, len(versions)):
            va, vb = versions[i], versions[j_idx]
            fa, fb = groups[va], groups[vb]
            j = jaccard(fa, fb)
            distance = j_idx - i
            results.append({
                "version_a": f"{va[0]}.{va[1]}",
                "version_b": f"{vb[0]}.{vb[1]}",
                "distance": distance,
                "jaccard": round(j, 6),
            })

    return results


# ---------------------------------------------------------------------------
# Stable core fields
# ---------------------------------------------------------------------------


def stable_core_fields(
    groups: dict[tuple[int, int], set[str]],
) -> set[str]:
    """Find fields present in ALL versions (intersection across all).

    Returns the set of field names that appear in every version group.
    Returns empty set if no versions exist.
    """
    if not groups:
        return set()
    sets = list(groups.values())
    return sets[0].intersection(*sets[1:]) if len(sets) > 1 else sets[0].copy()


# ---------------------------------------------------------------------------
# Decay rate (linear fit)
# ---------------------------------------------------------------------------


def per_struct_decay_rate(
    pairs: list[dict[str, Any]],
) -> float | None:
    """Compute slope of linear fit of Jaccard vs consecutive pair index.

    Uses numpy.polyfit degree-1. Returns the slope (negative = decay).
    Returns None if fewer than 2 data points.
    """
    if len(pairs) < 2:
        return None
    try:
        import numpy as np
    except ImportError:
        logger.warning("numpy not available; skipping decay rate computation")
        return None

    x = list(range(len(pairs)))
    y = [p["jaccard"] for p in pairs]
    slope, _ = np.polyfit(x, y, 1)
    return round(float(slope), 8)


# ---------------------------------------------------------------------------
# Summary statistics
# ---------------------------------------------------------------------------


def compute_summary(
    struct_name: str,
    groups: dict[tuple[int, int], set[str]],
    consecutive: list[dict[str, Any]],
    core_fields: set[str],
    decay_rate: float | None,
) -> dict[str, Any]:
    """Build summary statistics for one struct type."""
    jaccard_values = [p["jaccard"] for p in consecutive]
    all_field_counts = [len(fs) for fs in groups.values()]

    summary: dict[str, Any] = {
        "struct_name": struct_name,
        "num_versions": len(groups),
        "version_range": (
            f"{min(groups)[0]}.{min(groups)[1]}"
            f" - {max(groups)[0]}.{max(groups)[1]}"
            if groups else "N/A"
        ),
        "field_count_min": min(all_field_counts) if all_field_counts else 0,
        "field_count_max": max(all_field_counts) if all_field_counts else 0,
        "field_count_mean": (
            round(sum(all_field_counts) / len(all_field_counts), 1)
            if all_field_counts else 0
        ),
        "core_field_count": len(core_fields),
        "core_fields": sorted(core_fields),
        "consecutive_jaccard_mean": (
            round(sum(jaccard_values) / len(jaccard_values), 6)
            if jaccard_values else None
        ),
        "consecutive_jaccard_min": (
            round(min(jaccard_values), 6)
            if jaccard_values else None
        ),
        "consecutive_jaccard_max": (
            round(max(jaccard_values), 6)
            if jaccard_values else None
        ),
        "decay_rate": decay_rate,
    }
    return summary


# ---------------------------------------------------------------------------
# LaTeX table generation
# ---------------------------------------------------------------------------


def generate_latex_table(summaries: list[dict[str, Any]]) -> str:
    """Generate a LaTeX table fragment summarizing temporal drift.

    Columns: Struct, Versions, Fields (range), Core Fields, Mean Jaccard, Decay Rate.
    """
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Temporal drift of kernel struct field sets across versions.}",
        r"\label{tab:temporal-drift}",
        r"\begin{tabular}{lrrrrr}",
        r"\toprule",
        r"Struct & Versions & Fields & Core & $\bar{J}$ & Decay \\",
        r"\midrule",
    ]

    for s in summaries:
        name = s["struct_name"].replace("_", r"\_")
        versions = s["num_versions"]
        fields = f"{s['field_count_min']}--{s['field_count_max']}"
        core = s["core_field_count"]
        mean_j = (
            f"{s['consecutive_jaccard_mean']:.3f}"
            if s["consecutive_jaccard_mean"] is not None else "---"
        )
        decay = (
            f"{s['decay_rate']:.5f}"
            if s["decay_rate"] is not None else "---"
        )
        lines.append(
            f"  {name} & {versions} & {fields} & {core} & {mean_j} & {decay} \\\\"
        )

    lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
    ])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main orchestration
# ---------------------------------------------------------------------------


def run_temporal_drift(
    struct_names: list[str],
    cache_dir: Path,
    output_dir: Path,
) -> dict[str, Any]:
    """Run the full temporal drift study.

    Returns the aggregate results dict.
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    # Load layouts from cache
    global LAYOUT_CACHE_PATH
    LAYOUT_CACHE_PATH = cache_dir / "extracted_layouts.pkl"
    layouts = load_cached_layouts()

    all_consecutive: dict[str, list[dict[str, Any]]] = {}
    all_core_fields: dict[str, list[str]] = {}
    all_decay_rates: dict[str, float | None] = {}
    all_summaries: list[dict[str, Any]] = []
    all_distance_data: dict[str, list[dict[str, Any]]] = {}

    for struct_name in struct_names:
        logger.info("Processing struct: %s", struct_name)

        groups = group_layouts_by_version(layouts, struct_name)
        if not groups:
            logger.warning(
                "No layouts found for struct %s — skipping", struct_name,
            )
            continue

        logger.info(
            "  %d versions, %d-%d fields per version",
            len(groups),
            min(len(fs) for fs in groups.values()),
            max(len(fs) for fs in groups.values()),
        )

        # Consecutive Jaccard
        consecutive = pairwise_consecutive_jaccard(groups)
        all_consecutive[struct_name] = consecutive

        # All-pairs distance vs Jaccard
        dist_data = distance_vs_jaccard(groups)
        all_distance_data[struct_name] = dist_data

        # Stable core
        core = stable_core_fields(groups)
        all_core_fields[struct_name] = sorted(core)

        # Decay rate
        decay = per_struct_decay_rate(consecutive)
        all_decay_rates[struct_name] = decay

        # Summary
        summary = compute_summary(struct_name, groups, consecutive, core, decay)
        all_summaries.append(summary)

        logger.info(
            "  core fields: %d, mean Jaccard: %s, decay: %s",
            len(core),
            f"{summary['consecutive_jaccard_mean']:.4f}"
            if summary["consecutive_jaccard_mean"] is not None else "N/A",
            f"{decay:.6f}" if decay is not None else "N/A",
        )

    # -----------------------------------------------------------------------
    # Write outputs
    # -----------------------------------------------------------------------

    # 1. Consecutive Jaccard
    consecutive_path = output_dir / "jaccard_consecutive.json"
    with open(consecutive_path, "w", encoding="utf-8") as fh:
        json.dump(all_consecutive, fh, indent=2)
    logger.info("Wrote %s", consecutive_path)

    # 2. Stable core fields
    core_path = output_dir / "stable_core_fields.json"
    with open(core_path, "w", encoding="utf-8") as fh:
        json.dump(all_core_fields, fh, indent=2)
    logger.info("Wrote %s", core_path)

    # 3. Decay rates
    decay_path = output_dir / "decay_rates.json"
    with open(decay_path, "w", encoding="utf-8") as fh:
        json.dump(all_decay_rates, fh, indent=2)
    logger.info("Wrote %s", decay_path)

    # 4. Distance vs Jaccard (for scatter plots)
    distance_path = output_dir / "distance_vs_jaccard.json"
    with open(distance_path, "w", encoding="utf-8") as fh:
        json.dump(all_distance_data, fh, indent=2)
    logger.info("Wrote %s", distance_path)

    # 5. Summary
    aggregate: dict[str, Any] = {
        "total_struct_types": len(all_summaries),
        "total_profiles_in_cache": sum(
            len(v) for v in layouts.values()
        ),
        "per_struct": all_summaries,
    }
    summary_path = output_dir / "summary.json"
    with open(summary_path, "w", encoding="utf-8") as fh:
        json.dump(aggregate, fh, indent=2)
    logger.info("Wrote %s", summary_path)

    # 6. LaTeX table
    latex = generate_latex_table(all_summaries)
    latex_path = output_dir / "drift_table.tex"
    with open(latex_path, "w", encoding="utf-8") as fh:
        fh.write(latex)
    logger.info("Wrote %s", latex_path)

    return aggregate


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        description="Temporal drift study: field-set stability across kernel versions",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=Path.home() / ".cache" / "pakunoda",
        help="Directory containing extracted_layouts.pkl (default: ~/.cache/pakunoda)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Output directory for results (default: experiments/temporal_drift/results/)",
    )
    parser.add_argument(
        "--structs",
        type=str,
        default=",".join(DEFAULT_STRUCTS),
        help=(
            "Comma-separated list of struct names to analyse "
            f"(default: {','.join(DEFAULT_STRUCTS)})"
        ),
    )
    parser.add_argument(
        "--all-structs",
        action="store_true",
        help=f"Analyse all {len(TARGET_STRUCT_TYPES)} target struct types",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable debug logging",
    )
    return parser


def main() -> None:
    """Entry point for temporal drift study."""
    parser = build_parser()
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    if args.all_structs:
        struct_names = list(TARGET_STRUCT_TYPES)
    else:
        struct_names = [s.strip() for s in args.structs.split(",") if s.strip()]

    if not struct_names:
        parser.error("No struct names specified")

    logger.info(
        "Temporal drift study: %d structs: %s",
        len(struct_names),
        ", ".join(struct_names),
    )

    t0 = time.monotonic()
    results = run_temporal_drift(
        struct_names=struct_names,
        cache_dir=args.cache_dir,
        output_dir=args.output_dir,
    )
    elapsed = time.monotonic() - t0

    # Print summary to stdout
    print(f"\nTemporal drift study complete in {elapsed:.1f}s")
    print(f"Analysed {results['total_struct_types']} struct types "
          f"from {results['total_profiles_in_cache']} total layouts")
    print(f"Results written to: {args.output_dir}\n")

    for s in results["per_struct"]:
        mean_j = s["consecutive_jaccard_mean"]
        print(
            f"  {s['struct_name']:20s}  "
            f"versions={s['num_versions']:3d}  "
            f"core_fields={s['core_field_count']:3d}  "
            f"mean_J={mean_j:.4f}" if mean_j is not None else
            f"  {s['struct_name']:20s}  "
            f"versions={s['num_versions']:3d}  "
            f"core_fields={s['core_field_count']:3d}  "
            f"mean_J=N/A"
        )


if __name__ == "__main__":
    main()
