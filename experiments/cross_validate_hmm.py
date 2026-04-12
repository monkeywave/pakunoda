#!/usr/bin/env python3
"""Leave-One-Version-Out (LOVO) cross-validation and temporal splits for Profile HMM.

Research finding: random k-fold CV leaks data because profiles cluster by kernel
version. LOVO groups by major.minor, holds out one version at a time.

Extraction (~3,236s) is cached via pickle; MSA+training (~346s/fold) runs fresh.
"""

from __future__ import annotations

import argparse
import json
import logging
import pickle
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from train_hmm_models import (  # noqa: E402
    build_msas,
    extract_layouts,
    load_manifest,
    select_profiles,
    train_models,
)

logger = logging.getLogger(__name__)

LAYOUT_CACHE_PATH = Path.home() / ".cache" / "pakunoda" / "extracted_layouts.pkl"


# ---------------------------------------------------------------------------
# Version parsing
# ---------------------------------------------------------------------------

def parse_kernel_version(version_str: str) -> tuple[int, int]:
    """Extract (major, minor) from a kernel version string.

    Examples:
        "6.14.0-37-generic" -> (6, 14)
        "5.4.123"           -> (5, 4)
        ""                  -> (0, 0)
    """
    if not version_str or not isinstance(version_str, str):
        return (0, 0)
    parts = version_str.strip().split(".")
    try:
        major = int(parts[0]) if len(parts) > 0 else 0
        minor = int(parts[1]) if len(parts) > 1 else 0
    except (ValueError, IndexError):
        return (0, 0)
    return (major, minor)


# ---------------------------------------------------------------------------
# Layout splitting
# ---------------------------------------------------------------------------

def split_by_version(
    all_layouts: dict[str, list],
    profiles: list[dict],
    held_out_version: tuple[int, int],
) -> tuple[dict[str, list], dict[str, list]]:
    """Partition layouts into train/test by major.minor version.

    Each profile's layouts are indexed positionally in all_layouts lists.
    """
    train_indices: set[int] = set()
    test_indices: set[int] = set()

    for i, profile in enumerate(profiles):
        version = profile.get("version", "")
        parsed = parse_kernel_version(version)
        if parsed == held_out_version:
            test_indices.add(i)
        else:
            train_indices.add(i)

    train_layouts: dict[str, list] = {}
    test_layouts: dict[str, list] = {}

    for struct_name, layouts in all_layouts.items():
        train_layouts[struct_name] = [
            layouts[i] for i in sorted(train_indices) if i < len(layouts)
        ]
        test_layouts[struct_name] = [
            layouts[i] for i in sorted(test_indices) if i < len(layouts)
        ]

    return train_layouts, test_layouts


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def compute_fold_metrics(
    fold_name: str,
    train_layouts: dict[str, list],
    test_layouts: dict[str, list],
    models: dict,
    msas: dict,
) -> dict:
    """Compute per-fold metrics: counts, model widths, discrimination scores."""
    train_count = max(
        (len(v) for v in train_layouts.values()), default=0
    )
    test_count = max(
        (len(v) for v in test_layouts.values()), default=0
    )

    model_widths = {}
    discrimination_scores = {}

    for struct_name, model in models.items():
        msa = msas.get(struct_name)
        if msa is not None and hasattr(msa, "width"):
            model_widths[struct_name] = msa.width

        # Discrimination: score held-out layouts vs. wrong-struct layouts
        correct_scores = []
        wrong_scores = []

        test_for_struct = test_layouts.get(struct_name, [])
        if hasattr(model, "score") and test_for_struct:
            for layout in test_for_struct:
                try:
                    correct_scores.append(model.score(layout))
                except Exception:
                    pass

            # Score layouts from a different struct as negatives
            for other_name, other_layouts in test_layouts.items():
                if other_name == struct_name or not other_layouts:
                    continue
                for layout in other_layouts[:3]:  # sample a few
                    try:
                        wrong_scores.append(model.score(layout))
                    except Exception:
                        pass
                break  # one other struct is enough

        if correct_scores and wrong_scores:
            avg_correct = sum(correct_scores) / len(correct_scores)
            avg_wrong = sum(wrong_scores) / len(wrong_scores)
            discrimination_scores[struct_name] = {
                "avg_correct_score": avg_correct,
                "avg_wrong_score": avg_wrong,
                "gap": avg_correct - avg_wrong,
            }

    return {
        "fold": fold_name,
        "train_profiles": train_count,
        "test_profiles": test_count,
        "model_widths": model_widths,
        "discrimination": discrimination_scores,
        "num_structs_trained": len(models),
    }


# ---------------------------------------------------------------------------
# LOVO experiment
# ---------------------------------------------------------------------------

def run_lovo(
    all_layouts: dict[str, list],
    profiles: list[dict],
    output_dir: Path,
    calibrate: bool = False,
) -> list[dict]:
    """Leave-One-Version-Out: hold out each major.minor with >= 5 profiles."""
    version_groups: dict[tuple[int, int], list[int]] = defaultdict(list)
    for i, p in enumerate(profiles):
        ver = parse_kernel_version(p.get("version", ""))
        version_groups[ver].append(i)

    eligible = {
        v: idxs for v, idxs in version_groups.items()
        if len(idxs) >= 5 and v != (0, 0)
    }
    logger.info("LOVO: %d eligible versions out of %d total", len(eligible), len(version_groups))

    results = []
    for version in sorted(eligible):
        fold_name = f"{version[0]}.{version[1]}"
        logger.info("=== LOVO fold: hold out %s (%d profiles) ===", fold_name, len(eligible[version]))

        train_layouts, test_layouts = split_by_version(all_layouts, profiles, version)

        t0 = time.monotonic()
        msas = build_msas(train_layouts)
        models = train_models(msas, output_dir / f"lovo_{fold_name}", calibrate, samples=500, seed=42)
        elapsed = time.monotonic() - t0

        metrics = compute_fold_metrics(fold_name, train_layouts, test_layouts, models, msas)
        metrics["train_time_s"] = round(elapsed, 1)
        results.append(metrics)
        logger.info("Fold %s done in %.1fs", fold_name, elapsed)

    return results


# ---------------------------------------------------------------------------
# Temporal split
# ---------------------------------------------------------------------------

def run_temporal_split(
    all_layouts: dict[str, list],
    profiles: list[dict],
    train_max_major: int,
    output_dir: Path,
    calibrate: bool = False,
) -> dict:
    """Train on profiles with major version <= threshold, test on the rest."""
    train_indices: set[int] = set()
    test_indices: set[int] = set()

    for i, p in enumerate(profiles):
        major, _ = parse_kernel_version(p.get("version", ""))
        if major <= train_max_major and major > 0:
            train_indices.add(i)
        elif major > train_max_major:
            test_indices.add(i)

    logger.info(
        "Temporal split: train on <= %d.x (%d profiles), test on > %d.x (%d profiles)",
        train_max_major, len(train_indices), train_max_major, len(test_indices),
    )

    if not train_indices or not test_indices:
        logger.warning("Empty train or test set — aborting temporal split")
        return {"error": "empty_partition", "train": len(train_indices), "test": len(test_indices)}

    train_layouts: dict[str, list] = {}
    test_layouts: dict[str, list] = {}
    for struct_name, layouts in all_layouts.items():
        train_layouts[struct_name] = [layouts[i] for i in sorted(train_indices) if i < len(layouts)]
        test_layouts[struct_name] = [layouts[i] for i in sorted(test_indices) if i < len(layouts)]

    t0 = time.monotonic()
    msas = build_msas(train_layouts)
    models = train_models(msas, output_dir / "temporal", calibrate, samples=500, seed=42)
    elapsed = time.monotonic() - t0

    metrics = compute_fold_metrics(
        f"temporal_le{train_max_major}", train_layouts, test_layouts, models, msas,
    )
    metrics["train_time_s"] = round(elapsed, 1)
    metrics["split_at_major"] = train_max_major
    return metrics


# ---------------------------------------------------------------------------
# Layout caching
# ---------------------------------------------------------------------------

def load_or_extract_layouts(
    profiles: list[dict],
) -> tuple[dict[str, list], list]:
    """Load cached layouts or extract fresh, then cache."""
    if LAYOUT_CACHE_PATH.exists():
        logger.info("Loading cached layouts from %s", LAYOUT_CACHE_PATH)
        with open(LAYOUT_CACHE_PATH, "rb") as f:
            cached = pickle.load(f)
        return cached["layouts"], cached["failures"]

    logger.info("Extracting layouts (this takes ~3,200s)...")
    t0 = time.monotonic()
    layouts, failures = extract_layouts(profiles)
    elapsed = time.monotonic() - t0
    logger.info("Extraction done in %.1fs (%d failures)", elapsed, len(failures))

    LAYOUT_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(LAYOUT_CACHE_PATH, "wb") as f:
        pickle.dump({"layouts": layouts, "failures": failures}, f, protocol=5)
    logger.info("Cached layouts to %s", LAYOUT_CACHE_PATH)

    return layouts, failures


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="LOVO cross-validation and temporal splits for Profile HMM",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path.home() / ".cache" / "pakunoda" / "profile_manifest.json",
        help="Path to profile manifest JSON",
    )
    parser.add_argument("--tier", default="full", help="Profile tier (default: full)")
    parser.add_argument(
        "--experiment",
        choices=["lovo", "temporal", "all"],
        default="all",
        help="Which experiment to run (default: all)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "tier1_results" / "cv",
        help="Directory for output models and results",
    )
    parser.add_argument(
        "--temporal-split-at",
        type=int,
        default=5,
        help="Train on major versions <= N, test on > N (default: 5)",
    )
    parser.add_argument(
        "--skip-calibration",
        action="store_true",
        help="Skip null-model calibration for faster iteration",
    )
    return parser


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    args = build_parser().parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    calibrate = not args.skip_calibration

    logger.info("Loading manifest from %s", args.manifest)
    manifest = load_manifest(args.manifest)
    profiles = select_profiles(manifest, args.tier)
    logger.info("Selected %d profiles (tier=%s)", len(profiles), args.tier)

    all_layouts, failures = load_or_extract_layouts(profiles)
    if failures:
        logger.warning("%d profiles failed extraction", len(failures))

    results: dict = {"tier": args.tier, "num_profiles": len(profiles)}

    if args.experiment in ("lovo", "all"):
        lovo_results = run_lovo(all_layouts, profiles, args.output_dir, calibrate)
        results["lovo"] = lovo_results

    if args.experiment in ("temporal", "all"):
        temporal_result = run_temporal_split(
            all_layouts, profiles, args.temporal_split_at, args.output_dir, calibrate,
        )
        results["temporal"] = temporal_result

    out_path = args.output_dir / "cv_results.json"
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    logger.info("Results written to %s", out_path)


if __name__ == "__main__":
    main()
