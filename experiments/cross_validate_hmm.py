#!/usr/bin/env python3
"""Leave-One-Version-Out (LOVO) cross-validation and temporal splits for Profile HMM.

Research finding: random k-fold CV leaks data because profiles cluster by kernel
version. LOVO groups by major.minor, holds out one version at a time.

Extraction (~3,236s) is cached via pickle; MSA+training (~346s/fold) runs fresh.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import pickle
import statistics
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
from pakunoda.research.hmm.alphabet import FieldTypeSymbol  # noqa: E402
from pakunoda.research.hmm.model import ProfileHMMModel  # noqa: E402
from pakunoda.research.hmm.training.extractor import StructLayout  # noqa: E402
from pakunoda.research.hmm.viterbi import viterbi  # noqa: E402

PADDING_SYMBOL = FieldTypeSymbol.PADDING
DISCRIMINATION_STRUCTS = ("task_struct", "cred", "module")
MAX_CORRECT_SAMPLES = 50

logger = logging.getLogger(__name__)

LAYOUT_CACHE_PATH = Path.home() / ".cache" / "pakunoda" / "extracted_layouts.pkl"
LAYOUT_FINGERPRINT_PATH = LAYOUT_CACHE_PATH.with_suffix(
    LAYOUT_CACHE_PATH.suffix + ".fingerprint"
)
LAYOUT_EXTRACTOR_VERSION = "1"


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
        version = profile.get("kernel_version", "")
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

def _layout_to_symbols(layout: StructLayout, max_length: int) -> list[FieldTypeSymbol]:
    """Extract non-padding symbols from a layout, truncated to model length."""
    symbols = [rec.symbol for rec in layout.fields if rec.symbol != PADDING_SYMBOL]
    return symbols[:max_length]


def _discriminate_struct(
    model: ProfileHMMModel,
    sampled_layouts: list[StructLayout],
) -> dict[str, float] | None:
    """Score sampled layouts against model vs all-INT32 null query of same length."""
    null_cache: dict[int, float] = {}
    correct_scores: list[float] = []
    wrong_scores: list[float] = []
    for layout in sampled_layouts:
        query = _layout_to_symbols(layout, model.length)
        if not query:
            continue
        correct_scores.append(viterbi(query, model).bit_score)
        n = len(query)
        cached = null_cache.get(n)
        if cached is None:
            cached = viterbi([FieldTypeSymbol.INT32] * n, model).bit_score
            null_cache[n] = cached
        wrong_scores.append(cached)

    if not correct_scores or not wrong_scores:
        return None

    avg_correct = sum(correct_scores) / len(correct_scores)
    avg_wrong = sum(wrong_scores) / len(wrong_scores)
    per_sample_gaps = [c - w for c, w in zip(correct_scores, wrong_scores)]
    return {
        "avg_correct_score": avg_correct,
        "avg_wrong_score": avg_wrong,
        "gap": avg_correct - avg_wrong,
        "median_per_sample_gap": statistics.median(per_sample_gaps),
        "num_samples": len(correct_scores),
        "pass_rate": sum(1 for g in per_sample_gaps if g > 0) / len(per_sample_gaps),
    }


def compute_fold_metrics(
    fold_name: str,
    train_layouts: dict[str, list],
    test_layouts: dict[str, list],
    models: dict,
    msas: dict,
) -> dict:
    """Per-fold metrics: counts, model widths, and discrimination vs null query."""
    train_count = max((len(v) for v in train_layouts.values()), default=0)
    test_count = max((len(v) for v in test_layouts.values()), default=0)

    model_widths: dict[str, int] = {}
    for struct_name, _model in models.items():
        msa = msas.get(struct_name)
        if msa is not None and hasattr(msa, "width"):
            model_widths[struct_name] = msa.width

    discrimination_scores: dict[str, dict[str, float]] = {}
    for struct_name in DISCRIMINATION_STRUCTS:
        model = models.get(struct_name)
        if model is None:
            continue
        sampled = test_layouts.get(struct_name, [])[:MAX_CORRECT_SAMPLES]
        result = _discriminate_struct(model, sampled)
        if result is not None:
            discrimination_scores[struct_name] = result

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
    min_fold_size: int = 5,
) -> list[dict]:
    """Leave-One-Version-Out: hold out each major.minor with >= min_fold_size profiles."""
    version_groups: dict[tuple[int, int], list[int]] = defaultdict(list)
    for i, p in enumerate(profiles):
        ver = parse_kernel_version(p.get("kernel_version", ""))
        version_groups[ver].append(i)

    eligible = {
        v: idxs for v, idxs in version_groups.items()
        if len(idxs) >= min_fold_size and v != (0, 0)
    }
    logger.info(
        "LOVO: %d eligible versions out of %d total (min_fold_size=%d)",
        len(eligible), len(version_groups), min_fold_size,
    )

    if len(profiles) >= 100 and not eligible:
        observed = {f"{v[0]}.{v[1]}": len(idxs) for v, idxs in version_groups.items()}
        raise RuntimeError(
            f"LOVO: 0 eligible version buckets from {len(profiles)} profiles. "
            f"Observed buckets={observed}. "
            "Check that profiles[*]['kernel_version'] is populated and "
            "min_fold_size is reasonable."
        )

    results = []
    for version in sorted(eligible):
        fold_name = f"{version[0]}.{version[1]}"
        logger.info("=== LOVO fold: hold out %s (%d profiles) ===", fold_name, len(eligible[version]))

        train_layouts, test_layouts = split_by_version(all_layouts, profiles, version)

        t0 = time.monotonic()
        msas = build_msas(train_layouts)
        models = train_models(msas, output_dir / f"lovo_{fold_name}", calibrate, calibration_samples=500, seed=42)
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
        major, _ = parse_kernel_version(p.get("kernel_version", ""))
        if major <= train_max_major and major > 0:
            train_indices.add(i)
        elif major > train_max_major:
            test_indices.add(i)

    logger.info(
        "Temporal split: train on <= %d.x (%d profiles), test on > %d.x (%d profiles)",
        train_max_major, len(train_indices), train_max_major, len(test_indices),
    )

    if not train_indices or not test_indices:
        if len(profiles) >= 100:
            raise RuntimeError(
                f"Temporal split: empty partition from {len(profiles)} profiles "
                f"(train={len(train_indices)}, test={len(test_indices)}, "
                f"split_at_major={train_max_major}). "
                "Check that profiles[*]['kernel_version'] is populated."
            )
        logger.warning("Empty train or test set — aborting temporal split")
        return {"error": "empty_partition", "train": len(train_indices), "test": len(test_indices)}

    train_layouts: dict[str, list] = {}
    test_layouts: dict[str, list] = {}
    for struct_name, layouts in all_layouts.items():
        train_layouts[struct_name] = [layouts[i] for i in sorted(train_indices) if i < len(layouts)]
        test_layouts[struct_name] = [layouts[i] for i in sorted(test_indices) if i < len(layouts)]

    t0 = time.monotonic()
    msas = build_msas(train_layouts)
    models = train_models(msas, output_dir / "temporal", calibrate, calibration_samples=500, seed=42)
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

def compute_layout_fingerprint(profiles: list[dict]) -> str:
    """SHA256 over sorted profile paths + extractor version."""
    paths = sorted(str(p.get("path", "")) for p in profiles)
    payload = (
        b"\n".join(p.encode("utf-8") for p in paths)
        + b"\n"
        + LAYOUT_EXTRACTOR_VERSION.encode("utf-8")
    )
    return hashlib.sha256(payload).hexdigest()


def _read_cache_fingerprint() -> str | None:
    """Return stripped sidecar contents, or None if missing/unreadable."""
    try:
        return LAYOUT_FINGERPRINT_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _load_cached_layouts() -> tuple[dict[str, list], list]:
    """Open the layout cache pickle. Caller must validate fingerprint first."""
    logger.info("Loading cached layouts from %s", LAYOUT_CACHE_PATH)
    with open(LAYOUT_CACHE_PATH, "rb") as f:
        cached = pickle.load(f)
    return cached["layouts"], cached["failures"]


def _write_cached_layouts(
    layouts: dict[str, list], failures: list, fingerprint: str
) -> None:
    """Persist layouts pickle plus fingerprint sidecar."""
    LAYOUT_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(LAYOUT_CACHE_PATH, "wb") as f:
        pickle.dump({"layouts": layouts, "failures": failures}, f, protocol=5)
    logger.info("Cached layouts to %s", LAYOUT_CACHE_PATH)
    LAYOUT_FINGERPRINT_PATH.write_text(fingerprint + "\n", encoding="utf-8")
    logger.info("Wrote fingerprint sidecar to %s", LAYOUT_FINGERPRINT_PATH)


def load_or_extract_layouts(
    profiles: list[dict],
) -> tuple[dict[str, list], list]:
    """Load cached layouts if fingerprint matches, else extract fresh and cache."""
    expected = compute_layout_fingerprint(profiles)
    if LAYOUT_CACHE_PATH.exists():
        actual = _read_cache_fingerprint()
        if actual == expected:
            return _load_cached_layouts()
        if actual is None:
            logger.warning(
                "Layout cache sidecar missing at %s — re-extracting",
                LAYOUT_FINGERPRINT_PATH,
            )
        else:
            logger.warning(
                "Layout cache fingerprint mismatch (expected=%s, got=%s) — re-extracting",
                expected, actual,
            )

    logger.info("Extracting layouts (this takes ~3,200s)...")
    t0 = time.monotonic()
    layouts, failures = extract_layouts(profiles)
    elapsed = time.monotonic() - t0
    logger.info("Extraction done in %.1fs (%d failures)", elapsed, len(failures))

    _write_cached_layouts(layouts, failures, expected)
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
    parser.add_argument(
        "--min-fold-size",
        type=int,
        default=5,
        help=(
            "Minimum profile count per LOVO fold (default: 5). "
            "Raise to 100+ for faster runs with tighter test-set statistics."
        ),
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
        lovo_results = run_lovo(
            all_layouts, profiles, args.output_dir, calibrate,
            min_fold_size=args.min_fold_size,
        )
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
